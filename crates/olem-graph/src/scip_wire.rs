use olem_proto::{EdgeKind, EdgeSource, GrammarId, Lock, SemanticEdge};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use crate::outline::extract_outline;

pub const SCIP_ROLE_DEFINITION: i32 = 0x1;
pub const SCIP_ROLE_IMPORT: i32 = 0x2;

#[derive(Debug, Clone, Default)]
pub struct ScipIndex {
    pub documents: Vec<ScipDocument>,
}

#[derive(Debug, Clone, Default)]
pub struct ScipDocument {
    pub relative_path: String,
    pub language: String,
    pub occurrences: Vec<ScipOccurrence>,
    pub symbols: Vec<ScipSymbolInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct ScipOccurrence {
    pub range: Vec<i32>,
    pub symbol: String,
    pub symbol_roles: i32,
}

impl ScipOccurrence {
    pub fn start_line_1based(&self) -> usize {
        self.range.first().copied().unwrap_or(0).max(0) as usize + 1
    }

    pub fn is_definition(&self) -> bool {
        (self.symbol_roles & SCIP_ROLE_DEFINITION) != 0
    }

    pub fn is_import(&self) -> bool {
        (self.symbol_roles & SCIP_ROLE_IMPORT) != 0
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScipSymbolInfo {
    pub symbol: String,
    pub relationships: Vec<ScipRelationship>,
}

#[derive(Debug, Clone, Default)]
pub struct ScipRelationship {
    pub symbol: String,
    pub is_reference: bool,
    pub is_implementation: bool,
    pub is_type_definition: bool,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn skip_field(buf: &[u8], pos: &mut usize, wire: u64) -> bool {
    match wire {
        0 => read_varint(buf, pos).is_some(),
        1 => {
            if *pos + 8 <= buf.len() {
                *pos += 8;
                true
            } else {
                false
            }
        }
        2 => {
            let Some(len) = read_varint(buf, pos) else {
                return false;
            };
            let len = len as usize;
            if *pos + len <= buf.len() {
                *pos += len;
                true
            } else {
                false
            }
        }
        5 if *pos + 4 <= buf.len() => {
            *pos += 4;
            true
        }
        _ => false,
    }
}

pub fn decode_scip_index(buf: &[u8]) -> ScipIndex {
    let mut out = ScipIndex::default();
    let mut pos = 0;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 7;
        if field == 2 && wire == 2 {
            let Some(len) = read_varint(buf, &mut pos) else {
                break;
            };
            let len = len as usize;
            if pos + len > buf.len() {
                break;
            }
            out.documents.push(decode_document(&buf[pos..pos + len]));
            pos += len;
        } else if !skip_field(buf, &mut pos, wire) {
            break;
        }
    }
    out
}

fn decode_document(buf: &[u8]) -> ScipDocument {
    let mut doc = ScipDocument::default();
    let mut pos = 0;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        doc.relative_path =
                            String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (2, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        doc.occurrences
                            .push(decode_occurrence(&buf[pos..pos + len]));
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (3, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        doc.symbols.push(decode_symbol_info(&buf[pos..pos + len]));
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (4, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        doc.language = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            _ => {
                if !skip_field(buf, &mut pos, wire) {
                    break;
                }
            }
        }
    }
    doc
}

fn decode_occurrence(buf: &[u8]) -> ScipOccurrence {
    let mut occ = ScipOccurrence::default();
    let mut pos = 0;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => {
                if let Some(v) = read_varint(buf, &mut pos) {
                    occ.range.push(v as i32);
                } else {
                    break;
                }
            }
            (1, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        let sub = &buf[pos..pos + len];
                        let mut sp = 0;
                        while sp < sub.len() {
                            if let Some(v) = read_varint(sub, &mut sp) {
                                occ.range.push(v as i32);
                            } else {
                                break;
                            }
                        }
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (2, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        occ.symbol = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (3, 0) => {
                if let Some(v) = read_varint(buf, &mut pos) {
                    occ.symbol_roles = v as i32;
                } else {
                    break;
                }
            }
            _ => {
                if !skip_field(buf, &mut pos, wire) {
                    break;
                }
            }
        }
    }
    occ
}

fn decode_symbol_info(buf: &[u8]) -> ScipSymbolInfo {
    let mut info = ScipSymbolInfo::default();
    let mut pos = 0;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        info.symbol = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (4, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        info.relationships
                            .push(decode_relationship(&buf[pos..pos + len]));
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            _ => {
                if !skip_field(buf, &mut pos, wire) {
                    break;
                }
            }
        }
    }
    info
}

fn decode_relationship(buf: &[u8]) -> ScipRelationship {
    let mut rel = ScipRelationship::default();
    let mut pos = 0;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 2) => {
                if let Some(len) = read_varint(buf, &mut pos) {
                    let len = len as usize;
                    if pos + len <= buf.len() {
                        rel.symbol = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                        pos += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (2, 0) => {
                if let Some(v) = read_varint(buf, &mut pos) {
                    rel.is_reference = v != 0;
                } else {
                    break;
                }
            }
            (3, 0) => {
                if let Some(v) = read_varint(buf, &mut pos) {
                    rel.is_implementation = v != 0;
                } else {
                    break;
                }
            }
            (4, 0) => {
                if let Some(v) = read_varint(buf, &mut pos) {
                    rel.is_type_definition = v != 0;
                } else {
                    break;
                }
            }
            _ => {
                if !skip_field(buf, &mut pos, wire) {
                    break;
                }
            }
        }
    }
    rel
}

fn write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn write_bytes_field(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    write_varint(out, (field << 3) | 2);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn write_varint_field(out: &mut Vec<u8>, field: u64, val: u64) {
    if val == 0 {
        return;
    }
    write_varint(out, field << 3);
    write_varint(out, val);
}

/// Encodes a `ScipIndex` into canonical SCIP protobuf wire bytes (used for tests & fixtures).
#[doc(hidden)]
pub fn encode_scip_index(index: &ScipIndex) -> Vec<u8> {
    let mut out = Vec::new();
    for doc in &index.documents {
        let mut dbuf = Vec::new();
        write_bytes_field(&mut dbuf, 1, doc.relative_path.as_bytes());
        for occ in &doc.occurrences {
            let mut obuf = Vec::new();
            if !occ.range.is_empty() {
                let mut rbuf = Vec::new();
                for &r in &occ.range {
                    write_varint(&mut rbuf, r.max(0) as u64);
                }
                write_bytes_field(&mut obuf, 1, &rbuf);
            }
            write_bytes_field(&mut obuf, 2, occ.symbol.as_bytes());
            write_varint_field(&mut obuf, 3, occ.symbol_roles.max(0) as u64);
            write_bytes_field(&mut dbuf, 2, &obuf);
        }
        for sym in &doc.symbols {
            let mut sbuf = Vec::new();
            write_bytes_field(&mut sbuf, 1, sym.symbol.as_bytes());
            for rel in &sym.relationships {
                let mut relbuf = Vec::new();
                write_bytes_field(&mut relbuf, 1, rel.symbol.as_bytes());
                if rel.is_reference {
                    write_varint_field(&mut relbuf, 2, 1);
                }
                if rel.is_implementation {
                    write_varint_field(&mut relbuf, 3, 1);
                }
                if rel.is_type_definition {
                    write_varint_field(&mut relbuf, 4, 1);
                }
                write_bytes_field(&mut sbuf, 4, &relbuf);
            }
            write_bytes_field(&mut dbuf, 3, &sbuf);
        }
        write_bytes_field(&mut dbuf, 4, doc.language.as_bytes());
        write_bytes_field(&mut out, 2, &dbuf);
    }
    out
}

/// Extracts a concise symbol name from a SCIP symbol descriptor such as
/// `rust-analyzer cargo pkg 0.1.0 mod/Struct#method().` -> `Struct::method` or `func`.
pub fn short_scip_symbol_name(scip_sym: &str) -> String {
    let trimmed = scip_sym.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Descriptor is the last whitespace-separated token in SCIP symbol syntax.
    let desc = trimmed.split_whitespace().last().unwrap_or(trimmed);
    let parts: Vec<&str> = desc.split('/').filter(|s| !s.is_empty()).collect();
    let tail = parts.last().copied().unwrap_or(desc);

    tail.trim_end_matches("().")
        .trim_end_matches('.')
        .trim_end_matches('#')
        .replace('#', "::")
        .replace('`', "")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ScipDocState {
    Fresh,
    Stale,
    Missing,
}

pub(crate) fn scip_doc_state(
    worktree_root: &Path,
    rel: &str,
    index_mtime: Option<SystemTime>,
) -> ScipDocState {
    let full = worktree_root.join(rel);
    if !full.is_file() {
        return ScipDocState::Missing;
    }
    let Some(index_mtime) = index_mtime else {
        return ScipDocState::Fresh;
    };
    match std::fs::metadata(&full).and_then(|m| m.modified()) {
        Ok(t) if t <= index_mtime => ScipDocState::Fresh,
        _ => ScipDocState::Stale,
    }
}

fn normalize_symbol_separators(name: &str) -> String {
    name.replace("::", ".")
}

fn resolve_stale_def_line(
    spans: &[(usize, usize, String)],
    short: &str,
    scip_line: usize,
) -> Option<usize> {
    let want = normalize_symbol_separators(short);
    let want_last = want.rsplit('.').next().unwrap_or(&want);
    let pick = |matches: &dyn Fn(&str) -> bool| {
        spans
            .iter()
            .filter(|(_, _, name)| matches(&normalize_symbol_separators(name)))
            .map(|(s, _, _)| *s)
            .min_by_key(|s| (s.abs_diff(scip_line), *s))
    };
    pick(&|n| n == want).or_else(|| pick(&|n| n.rsplit('.').next() == Some(want_last)))
}

/// Extracts cross-file `SemanticEdge`s from a decoded `ScipIndex`, scoped to documents
/// belonging to `lang_filter` (`"rust"` or `"typescript"`) whose paths exist in `worktree_root`.
/// Documents modified after `index_mtime` only contribute re-resolved definitions; their
/// occurrences and relationships are dropped as stale.
pub fn extract_edges_from_scip(
    worktree_root: &Path,
    index: &ScipIndex,
    lang_filter: &str,
    source: EdgeSource,
    index_mtime: Option<SystemTime>,
) -> Option<Vec<SemanticEdge>> {
    let mut matching_docs: Vec<(&ScipDocument, ScipDocState)> = Vec::new();
    for doc in &index.documents {
        let norm_rel = doc.relative_path.replace('\\', "/");
        if norm_rel.is_empty() {
            continue;
        }
        let lang_match = match lang_filter {
            "rust" => doc.language.eq_ignore_ascii_case("rust") || norm_rel.ends_with(".rs"),
            "typescript" => {
                doc.language.eq_ignore_ascii_case("typescript")
                    || doc.language.eq_ignore_ascii_case("typescriptreact")
                    || doc.language.eq_ignore_ascii_case("javascript")
                    || norm_rel.ends_with(".ts")
                    || norm_rel.ends_with(".tsx")
                    || norm_rel.ends_with(".js")
                    || norm_rel.ends_with(".jsx")
            }
            _ => true,
        };
        if !lang_match {
            continue;
        }
        let state = scip_doc_state(worktree_root, &norm_rel, index_mtime);
        if state == ScipDocState::Missing {
            continue;
        }
        matching_docs.push((doc, state));
    }

    if matching_docs.is_empty() {
        return None;
    }

    // Map SCIP symbol -> (rel_path, def_line, short_name)
    let mut defs: HashMap<String, (String, usize, String)> = HashMap::new();
    let doc_rels: Vec<String> = matching_docs
        .iter()
        .map(|(doc, _)| {
            if doc.relative_path.contains('\\') {
                doc.relative_path.replace('\\', "/")
            } else {
                doc.relative_path.clone()
            }
        })
        .collect();

    type DocEnclosingSpans = (String, Vec<(usize, usize, String)>);
    let extracted_spans: Vec<DocEnclosingSpans> = doc_rels
        .par_iter()
        .filter_map(|rel| {
            let full = worktree_root.join(rel);
            let src_arc = crate::search::load_cached_search_text(&full)
                .or_else(|| std::fs::read_to_string(&full).ok().map(Arc::<str>::from))?;
            let grammar = GrammarId::from_path(Path::new(rel));
            let outline = extract_outline(rel, grammar, &src_arc);
            let mut spans: Vec<(usize, usize, String)> = outline
                .symbols
                .into_iter()
                .map(|s| (s.start_line, s.end_line, s.name))
                .collect();
            spans.sort_by_key(|(s, e, _)| (*s, std::cmp::Reverse(*e)));
            Some((rel.clone(), spans))
        })
        .collect();

    let mut file_enclosing: HashMap<String, Vec<(usize, usize, String)>> =
        HashMap::with_capacity(matching_docs.len());
    for (rel, spans) in extracted_spans {
        file_enclosing.insert(rel, spans);
    }

    for ((doc, state), rel) in matching_docs.iter().zip(&doc_rels) {
        for occ in &doc.occurrences {
            if occ.is_definition() && !occ.symbol.is_empty() && !occ.symbol.starts_with("local ") {
                let short = short_scip_symbol_name(&occ.symbol);
                let line = if *state == ScipDocState::Fresh {
                    occ.start_line_1based()
                } else {
                    let Some(line) = file_enclosing.get(rel).and_then(|spans| {
                        resolve_stale_def_line(spans, &short, occ.start_line_1based())
                    }) else {
                        continue;
                    };
                    line
                };
                defs.entry(occ.symbol.clone())
                    .or_insert_with(|| (rel.clone(), line, short));
            }
        }
    }

    let find_enclosing = |rel: &str, line: usize| -> String {
        if let Some(spans) = file_enclosing.get(rel) {
            // Spans are sorted by `start_line` ascending; binary-search upper bound where `start <= line`.
            let upper = spans.partition_point(|(s, _, _)| *s <= line);
            let mut best: Option<(usize, &str)> = None;
            for (s, e, name) in spans[..upper].iter().rev() {
                if *e >= line {
                    let width = e.saturating_sub(*s);
                    if best.is_none_or(|(bw, _)| width <= bw) {
                        best = Some((width, name.as_str()));
                    }
                }
            }
            if let Some((_, name)) = best {
                return name.to_string();
            }
        }
        "<module>".to_string()
    };

    let mut edges = Vec::new();
    let mut seen = HashSet::new();

    let fresh_files: HashSet<&str> = matching_docs
        .iter()
        .zip(&doc_rels)
        .filter(|((_, state), _)| *state == ScipDocState::Fresh)
        .map(|(_, rel)| rel.as_str())
        .collect();

    for (doc, state) in &matching_docs {
        if *state != ScipDocState::Fresh {
            continue;
        }
        let rel = doc.relative_path.replace('\\', "/");
        for occ in &doc.occurrences {
            if occ.is_definition() || occ.symbol.is_empty() || occ.symbol.starts_with("local ") {
                continue;
            }
            let Some((to_file, to_line, to_sym)) = defs.get(&occ.symbol) else {
                continue;
            };
            let from_line = occ.start_line_1based();
            let from_sym = find_enclosing(&rel, from_line);
            if *to_file == rel && *to_sym == from_sym {
                continue;
            }
            let kind = if occ.is_import() {
                EdgeKind::Imports
            } else if occ.symbol.ends_with("().") {
                EdgeKind::Calls
            } else {
                EdgeKind::References
            };
            let key = (
                rel.clone(),
                from_sym.clone(),
                from_line,
                to_file.clone(),
                to_sym.clone(),
                kind.as_str().to_string(),
            );
            if seen.insert(key) {
                edges.push(SemanticEdge {
                    from_file: rel.clone(),
                    from_symbol: from_sym,
                    from_line,
                    to_file: to_file.clone(),
                    to_symbol: to_sym.clone(),
                    to_line: *to_line,
                    kind,
                    source,
                    detail: format!("scip:{}", occ.symbol),
                });
            }
        }

        for sym_info in &doc.symbols {
            let Some((from_file, from_line, from_sym)) = defs.get(&sym_info.symbol) else {
                continue;
            };
            if !fresh_files.contains(from_file.as_str()) {
                continue;
            }
            for rel_item in &sym_info.relationships {
                let Some((to_file, to_line, to_sym)) = defs.get(&rel_item.symbol) else {
                    continue;
                };
                let kind = if rel_item.is_implementation {
                    EdgeKind::ImplementsTrait
                } else if rel_item.is_type_definition {
                    EdgeKind::TypeRef
                } else {
                    EdgeKind::References
                };
                let key = (
                    from_file.clone(),
                    from_sym.clone(),
                    *from_line,
                    to_file.clone(),
                    to_sym.clone(),
                    kind.as_str().to_string(),
                );
                if seen.insert(key) {
                    edges.push(SemanticEdge {
                        from_file: from_file.clone(),
                        from_symbol: from_sym.clone(),
                        from_line: *from_line,
                        to_file: to_file.clone(),
                        to_symbol: to_sym.clone(),
                        to_line: *to_line,
                        kind,
                        source,
                        detail: format!("scip_rel:{}->{}", sym_info.symbol, rel_item.symbol),
                    });
                }
            }
        }
    }

    Some(edges)
}

pub const SCIP_OVERLAY_VERSION: &str = "scip-overlay-v2";

fn resolve_scip_index_path(root: &Path) -> Option<std::path::PathBuf> {
    if let Ok(env_path) = std::env::var("OLEM_SCIP_PATH")
        && !env_path.trim().is_empty()
    {
        let p = std::path::PathBuf::from(env_path);
        return p.is_file().then_some(p);
    }
    let default_p = root.join("index.scip");
    default_p.is_file().then_some(default_p)
}

/// Computes `(config_hash, tree_stamp)` for an external SCIP index (`OLEM_SCIP_PATH` or `<root>/index.scip`),
/// returning `empty_hash` as `tree_stamp` when no SCIP file is present.
pub fn compute_scip_stamps(root: &Path) -> (String, String) {
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut cfg = blake3::Hasher::new();
    cfg.update(SCIP_OVERLAY_VERSION.as_bytes());
    let Some(scip_path) = resolve_scip_index_path(&canon_root) else {
        return (
            cfg.finalize().to_hex().to_string(),
            crate::semantic_common::empty_tree_stamp(),
        );
    };
    cfg.update(b"\0");
    cfg.update(scip_path.to_string_lossy().as_bytes());
    let Some(file_hash) = crate::search::cached_file_blake3(&scip_path) else {
        return (
            cfg.finalize().to_hex().to_string(),
            crate::semantic_common::empty_tree_stamp(),
        );
    };
    let file_hex = blake3::Hash::from_bytes(file_hash).to_hex().to_string();
    let stamp = match load_scip_index_memoized(&scip_path) {
        Some(idx) => {
            let index_mtime = scip_index_mtime(&scip_path);
            let mut states: Vec<(String, u8)> = idx
                .documents
                .par_iter()
                .map(|doc| {
                    let rel = doc.relative_path.replace('\\', "/");
                    let state = scip_doc_state(&canon_root, &rel, index_mtime);
                    (rel, state as u8)
                })
                .collect();
            states.sort();
            let mut tree = blake3::Hasher::new();
            tree.update(file_hex.as_bytes());
            for (rel, state) in &states {
                tree.update(rel.as_bytes());
                tree.update(b"\0");
                tree.update(&[*state]);
                tree.update(b"\n");
            }
            tree.finalize().to_hex().to_string()
        }
        None => file_hex,
    };
    (cfg.finalize().to_hex().to_string(), stamp)
}

pub(crate) fn scip_index_mtime(scip_path: &Path) -> Option<SystemTime> {
    std::fs::metadata(scip_path).and_then(|m| m.modified()).ok()
}

const SCIP_MEMO_CAP: usize = 4;

/// Loads and protobuf-decodes `scip_path`, reusing a BLAKE3-validated in-memory `Arc<ScipIndex>`
/// so Rust, TypeScript, and multi-language SCIP passes share one decode per index cycle.
pub(crate) fn load_scip_index_memoized(scip_path: &Path) -> Option<Arc<ScipIndex>> {
    type ScipMemoEntry = (PathBuf, [u8; 32], Arc<ScipIndex>);
    static MEMO: OnceLock<Lock<Vec<ScipMemoEntry>>> = OnceLock::new();
    let hash = crate::search::cached_file_blake3(scip_path)?;
    let memo = MEMO.get_or_init(|| Lock::new(Vec::new()));
    {
        let mut guard = memo.lock();
        if let Some(pos) = guard
            .iter()
            .position(|(p, h, _)| p == scip_path && *h == hash)
        {
            let entry = guard.remove(pos);
            let idx = Arc::clone(&entry.2);
            guard.push(entry);
            return Some(idx);
        }
    }
    let bytes = std::fs::read(scip_path).ok()?;
    let decoded = Arc::new(decode_scip_index(&bytes));
    {
        let mut guard = memo.lock();
        guard.retain(|(p, _, _)| p != scip_path);
        if guard.len() >= SCIP_MEMO_CAP {
            guard.remove(0);
        }
        guard.push((scip_path.to_path_buf(), hash, Arc::clone(&decoded)));
    }
    Some(decoded)
}

/// Loads `EdgeSource::Scip` exact edges from an external SCIP index across ALL languages in the worktree
/// (Go, Java, Python, C/C++, Rust, TypeScript/JS).
pub fn index_external_scip_worktree(
    root: &Path,
    worktree_id: &str,
) -> anyhow::Result<Option<olem_proto::SemanticIndexSnapshot>> {
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (config_hash, tree_stamp) = compute_scip_stamps(&canon_root);
    if tree_stamp == crate::semantic_common::empty_tree_stamp() {
        return Ok(None);
    }
    let Some(scip_path) = resolve_scip_index_path(&canon_root) else {
        return Ok(None);
    };
    let Some(idx) = load_scip_index_memoized(&scip_path) else {
        return Ok(None);
    };
    let Some(edges) = extract_edges_from_scip(
        &canon_root,
        &idx,
        "all",
        EdgeSource::Scip,
        scip_index_mtime(&scip_path),
    ) else {
        return Ok(None);
    };
    if edges.is_empty() {
        return Ok(None);
    }
    Ok(Some(olem_proto::SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "scip".to_string(),
        config_hash,
        tree_stamp,
        edges,
        exports: Vec::new(),
    }))
}

#[cfg(test)]
mod scip_memo_tests {
    use super::*;

    #[test]
    fn scip_memo_reuses_arc_and_invalidates_when_index_changes() {
        let dir = tempfile::tempdir().unwrap();
        let scip_file = dir.path().join("index.scip");
        let raw1 = encode_scip_index(&ScipIndex {
            documents: vec![ScipDocument {
                relative_path: "src/a.rs".into(),
                language: "rust".into(),
                occurrences: vec![],
                symbols: vec![],
            }],
        });
        std::fs::write(&scip_file, &raw1).unwrap();
        let a1 = load_scip_index_memoized(&scip_file).unwrap();
        let a2 = load_scip_index_memoized(&scip_file).unwrap();
        assert!(
            Arc::ptr_eq(&a1, &a2),
            "unchanged index.scip must reuse memoized Arc"
        );

        let raw2 = encode_scip_index(&ScipIndex {
            documents: vec![
                ScipDocument {
                    relative_path: "src/a.rs".into(),
                    language: "rust".into(),
                    occurrences: vec![],
                    symbols: vec![],
                },
                ScipDocument {
                    relative_path: "src/b.rs".into(),
                    language: "rust".into(),
                    occurrences: vec![],
                    symbols: vec![],
                },
            ],
        });
        std::fs::write(&scip_file, &raw2).unwrap();
        let a3 = load_scip_index_memoized(&scip_file).unwrap();
        assert!(!Arc::ptr_eq(&a1, &a3));
        assert_eq!(a3.documents.len(), 2);
    }
}

#[cfg(test)]
mod scip_freshness_tests {
    use super::*;
    use std::time::Duration;

    const CALLEE_SYM: &str = "rust-analyzer cargo demo 0.1.0 callee().";
    const CALLER_SYM: &str = "rust-analyzer cargo demo 0.1.0 caller().";

    fn set_mtime(path: &Path, t: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    fn occ(line: i32, symbol: &str, roles: i32) -> ScipOccurrence {
        ScipOccurrence {
            range: vec![line, 0, 5],
            symbol: symbol.into(),
            symbol_roles: roles,
        }
    }

    fn doc(rel: &str, occurrences: Vec<ScipOccurrence>) -> ScipDocument {
        ScipDocument {
            relative_path: rel.into(),
            language: "rust".into(),
            occurrences,
            symbols: vec![],
        }
    }

    fn index() -> ScipIndex {
        ScipIndex {
            documents: vec![
                doc(
                    "caller.rs",
                    vec![
                        occ(0, CALLER_SYM, SCIP_ROLE_DEFINITION),
                        occ(1, CALLEE_SYM, 0),
                    ],
                ),
                doc("callee.rs", vec![occ(0, CALLEE_SYM, SCIP_ROLE_DEFINITION)]),
            ],
        }
    }

    const CALLER_SRC: &str = "fn caller() {\n    callee();\n}\n";
    const CALLEE_SRC: &str = "pub fn callee() {}\n";

    fn setup() -> (tempfile::TempDir, SystemTime) {
        let dir = tempfile::tempdir().unwrap();
        let t = SystemTime::now() - Duration::from_secs(3600);
        std::fs::write(dir.path().join("caller.rs"), CALLER_SRC).unwrap();
        std::fs::write(dir.path().join("callee.rs"), CALLEE_SRC).unwrap();
        for f in ["caller.rs", "callee.rs"] {
            set_mtime(&dir.path().join(f), t - Duration::from_secs(60));
        }
        (dir, t)
    }

    fn make_stale(root: &Path, rel: &str, content: &str, t: SystemTime) {
        std::fs::write(root.join(rel), content).unwrap();
        set_mtime(&root.join(rel), t + Duration::from_secs(60));
    }

    fn extract(root: &Path, t: SystemTime) -> Vec<SemanticEdge> {
        extract_edges_from_scip(root, &index(), "rust", EdgeSource::Scip, Some(t)).unwrap()
    }

    #[test]
    fn fresh_docs_yield_scip_call_edge() {
        let (dir, t) = setup();
        let edges = extract(dir.path(), t);
        let e = edges
            .iter()
            .find(|e| e.kind == EdgeKind::Calls)
            .expect("call edge");
        assert_eq!(e.source, EdgeSource::Scip);
        assert_eq!(
            (e.from_file.as_str(), e.to_file.as_str()),
            ("caller.rs", "callee.rs")
        );
        assert_eq!(e.to_line, 1);
    }

    #[test]
    fn stale_caller_emits_no_scip_edges() {
        let (dir, t) = setup();
        make_stale(dir.path(), "caller.rs", CALLER_SRC, t);
        let edges = extract(dir.path(), t);
        assert!(edges.iter().all(|e| e.from_file != "caller.rs"));
    }

    #[test]
    fn stale_callee_definition_is_re_resolved_or_dropped() {
        let (dir, t) = setup();
        make_stale(dir.path(), "callee.rs", "\n\n\n\npub fn callee() {}\n", t);
        let edges = extract(dir.path(), t);
        let e = edges
            .iter()
            .find(|e| e.kind == EdgeKind::Calls)
            .expect("edge kept");
        assert_eq!(e.to_line, 5);

        let (dir, t) = setup();
        make_stale(dir.path(), "callee.rs", "pub fn renamed() {}\n", t);
        let edges = extract(dir.path(), t);
        assert!(edges.iter().all(|e| e.kind != EdgeKind::Calls));
    }

    #[test]
    fn missing_doc_does_not_reject_whole_index() {
        let (dir, t) = setup();
        std::fs::write(dir.path().join("extra.rs"), "fn x() {}\n").unwrap();
        let mut idx = index();
        idx.documents.push(doc("gone.rs", vec![]));
        let edges =
            extract_edges_from_scip(dir.path(), &idx, "rust", EdgeSource::Scip, Some(t)).unwrap();
        assert!(edges.iter().any(|e| e.kind == EdgeKind::Calls));
    }

    #[test]
    fn scip_stamps_track_document_state() {
        let (dir, _) = setup();
        let root = dir.path();
        std::fs::write(root.join("index.scip"), encode_scip_index(&index())).unwrap();
        let t = std::fs::metadata(root.join("index.scip"))
            .unwrap()
            .modified()
            .unwrap();
        for f in ["caller.rs", "callee.rs"] {
            set_mtime(&root.join(f), t - Duration::from_secs(60));
        }
        let (_, base) = compute_scip_stamps(root);
        assert_eq!(compute_scip_stamps(root).1, base);

        set_mtime(&root.join("caller.rs"), t + Duration::from_secs(60));
        let (_, stale) = compute_scip_stamps(root);
        assert_ne!(stale, base);

        std::fs::remove_file(root.join("callee.rs")).unwrap();
        let (_, missing) = compute_scip_stamps(root);
        assert_ne!(missing, stale);
        assert_ne!(missing, base);
    }
}
