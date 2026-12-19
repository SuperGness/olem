use anyhow::{Context, Result};
use olem_proto::protobuf::{
    Field::{Bytes, Number},
    read_field, read_varint,
};
use olem_proto::{EdgeKind, EdgeSource, GrammarId, Lock, SemanticEdge};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use crate::outline::{extract_outline_with_tree, walk_preorder};
use crate::semantic_common::{
    empty_tree_stamp, optional_file, report_invalid_stamp, semantic_root,
};

pub const SCIP_ROLE_DEFINITION: i32 = 0x1;
pub const SCIP_ROLE_IMPORT: i32 = 0x2;

#[derive(Debug, Clone, Default)]
pub struct ScipIndex {
    pub documents: Vec<ScipDocument>,
}

#[derive(Debug, Clone, Default)]
pub struct ScipDocument {
    pub position_encoding: u32,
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

// Direct callers can inspect complete documents before a broken record. On-disk
// indexing uses decode_index_into directly and publishes only a complete index.
pub fn decode_scip_index(buf: &[u8]) -> ScipIndex {
    let mut index = ScipIndex::default();
    if let Err(error) = decode_index_into(buf, &mut index) {
        olem_proto::log_daemon_event("warn", "scip_decode_incomplete", &format!("{error:#}"));
    }
    index
}

fn decode_index_into(mut buf: &[u8], index: &mut ScipIndex) -> Result<()> {
    while !buf.is_empty() {
        if let (2, Bytes(doc)) = read_field(&mut buf)? {
            index.documents.push(
                decode_document(doc)
                    .with_context(|| format!("document {}", index.documents.len() + 1))?,
            );
        }
    }
    Ok(())
}

fn decode_document(mut buf: &[u8]) -> Result<ScipDocument> {
    let mut doc = ScipDocument::default();
    while !buf.is_empty() {
        match read_field(&mut buf)? {
            (1, Bytes(path)) => doc.relative_path = std::str::from_utf8(path)?.to_owned(),
            (2, Bytes(data)) => doc.occurrences.push(decode_occurrence(data)?),
            (3, Bytes(data)) => doc.symbols.push(decode_symbol_info(data)?),
            (4, Bytes(lang)) => doc.language = std::str::from_utf8(lang)?.to_owned(),
            (6, Number(value)) => doc.position_encoding = value as u32,
            _ => {}
        }
    }
    Ok(doc)
}

fn decode_occurrence(mut buf: &[u8]) -> Result<ScipOccurrence> {
    let mut occ = ScipOccurrence::default();
    while !buf.is_empty() {
        match read_field(&mut buf)? {
            (1, Number(value)) => occ.range.push(value as i32),
            (1, Bytes(mut packed)) => {
                while !packed.is_empty() {
                    occ.range.push(read_varint(&mut packed)? as i32);
                }
            }
            (2, Bytes(name)) => occ.symbol = std::str::from_utf8(name)?.to_owned(),
            (3, Number(roles)) => occ.symbol_roles = roles as i32,
            _ => {}
        }
    }
    Ok(occ)
}

fn decode_symbol_info(mut buf: &[u8]) -> Result<ScipSymbolInfo> {
    let mut info = ScipSymbolInfo::default();
    while !buf.is_empty() {
        match read_field(&mut buf)? {
            (1, Bytes(name)) => info.symbol = std::str::from_utf8(name)?.to_owned(),
            (4, Bytes(data)) => info.relationships.push(decode_relationship(data)?),
            _ => {}
        }
    }
    Ok(info)
}

fn decode_relationship(mut buf: &[u8]) -> Result<ScipRelationship> {
    let mut rel = ScipRelationship::default();
    while !buf.is_empty() {
        match read_field(&mut buf)? {
            (1, Bytes(name)) => rel.symbol = std::str::from_utf8(name)?.to_owned(),
            (2, Number(v)) => rel.is_reference = v != 0,
            (3, Number(v)) => rel.is_implementation = v != 0,
            (4, Number(v)) => rel.is_type_definition = v != 0,
            _ => {}
        }
    }
    Ok(rel)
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
        if doc.position_encoding != 0 {
            write_varint_field(&mut dbuf, 6, doc.position_encoding.into());
        }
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

// A SCIP method descriptor identifies a callable, including when its value is
// returned or passed as an argument. Only the invoked operand is a call site.
type CallSite = (usize, usize, usize);

fn call_sites(tree: &tree_sitter::Tree, source: &str, encoding: u32) -> Vec<CallSite> {
    let mut sites = Vec::new();
    walk_preorder(tree.root_node(), |node, _| {
        let field = match node.kind() {
            "call" | "call_expression" | "function_call_expression" => "function",
            "method_invocation"
            | "member_call_expression"
            | "scoped_call_expression"
            | "nullsafe_member_call_expression" => "name",
            "new_expression" => "constructor",
            "object_creation_expression" => "type",
            _ => return true,
        };
        let Some(mut called) = node.child_by_field_name(field) else {
            return true;
        };
        loop {
            let part = match called.kind() {
                "member_expression" => called.child_by_field_name("property"),
                "field_expression" | "selector_expression" => called.child_by_field_name("field"),
                "attribute" => called.child_by_field_name("attribute"),
                "scoped_identifier" | "qualified_identifier" => called.child_by_field_name("name"),
                "parenthesized_expression" | "generic_function" | "non_null_expression" => {
                    called.named_child(0)
                }
                "subscript_expression" => called
                    .child_by_field_name("index")
                    .filter(|n| n.kind() == "string"),
                _ => None,
            };
            if let Some(inner) = part {
                called = inner;
            } else {
                break;
            }
        }
        if called.child_count() == 0 || called.kind() == "string" {
            let start = called.start_position();
            let end = called.end_position();
            let column = |col: usize| {
                let base = called.start_byte() - start.column;
                match encoding {
                    2 => source[base..base + col].encode_utf16().count(),
                    3 => source[base..base + col].chars().count(),
                    _ => col,
                }
            };
            if start.row == end.row {
                sites.push((start.row, column(start.column), column(end.column)));
            }
        }
        true
    });
    sites.sort_unstable();
    sites
}

fn is_call(sites: &[CallSite], occ: &ScipOccurrence) -> bool {
    let (line, start, end) = match *occ.range.as_slice() {
        [row, start, end] => (row, start, end),
        [row, start, last, end] if row == last => (row, start, end),
        _ => return false,
    };
    if start < 0 || end <= start {
        return false;
    }
    let idx =
        sites.partition_point(|&(row, _, right)| (row, right) <= (line as usize, start as usize));
    sites
        .get(idx)
        .is_some_and(|&(row, left, _)| row == line as usize && left < end as usize)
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

    type DocEnclosingSpans = (String, Vec<(usize, usize, String)>, Vec<CallSite>);
    let extracted_spans: Vec<DocEnclosingSpans> = doc_rels
        .par_iter()
        .zip(&matching_docs)
        .filter_map(|(rel, (doc, state))| {
            let full = worktree_root.join(rel);
            let src_arc = crate::search::load_cached_search_text(&full)
                .or_else(|| std::fs::read_to_string(&full).ok().map(Arc::<str>::from))?;
            let grammar = GrammarId::from_path(Path::new(rel));
            let tree = crate::parse_tree(grammar, &src_arc);
            let sites = tree
                .as_ref()
                .filter(|_| *state == ScipDocState::Fresh)
                .map(|tree| call_sites(tree, &src_arc, doc.position_encoding))
                .unwrap_or_default();
            let outline = extract_outline_with_tree(rel, grammar, &src_arc, tree.as_ref());
            let mut spans: Vec<(usize, usize, String)> = outline
                .symbols
                .into_iter()
                .map(|s| (s.start_line, s.end_line, s.name))
                .collect();
            spans.sort_by_key(|(s, e, _)| (*s, std::cmp::Reverse(*e)));
            Some((rel.clone(), spans, sites))
        })
        .collect();

    let mut file_enclosing: HashMap<String, Vec<(usize, usize, String)>> =
        HashMap::with_capacity(matching_docs.len());
    let mut sites_by_file = HashMap::new();
    for (rel, spans, sites) in extracted_spans {
        sites_by_file.insert(rel.clone(), sites);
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
            } else if sites_by_file
                .get(&rel)
                .is_some_and(|sites| is_call(sites, occ))
            {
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
                *to_line,
                kind,
            );
            if seen.insert(key) {
                edges.push(SemanticEdge::new(
                    (rel.clone(), from_sym, from_line),
                    (to_file.clone(), to_sym.clone(), *to_line),
                    kind,
                    source,
                    format!("scip:{}", occ.symbol),
                ));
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
                    *to_line,
                    kind,
                );
                if seen.insert(key) {
                    edges.push(SemanticEdge::new(
                        (from_file.clone(), from_sym.clone(), *from_line),
                        (to_file.clone(), to_sym.clone(), *to_line),
                        kind,
                        source,
                        format!("scip_rel:{}->{}", sym_info.symbol, rel_item.symbol),
                    ));
                }
            }
        }
    }

    Some(edges)
}

pub const SCIP_OVERLAY_VERSION: &str = "scip-overlay-v4";

pub(crate) struct ScipOverlay {
    pub stamps: (String, String),
    data: Option<(Arc<ScipIndex>, Option<SystemTime>)>,
}

pub(crate) fn read_scip_overlay(root: &Path) -> Result<ScipOverlay> {
    let path = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map_or_else(|| root.join("index.scip"), PathBuf::from);
    let mut cfg = blake3::Hasher::new();
    cfg.update(SCIP_OVERLAY_VERSION.as_bytes());
    if !optional_file(&path)? {
        return Ok(ScipOverlay {
            stamps: (cfg.finalize().to_hex().to_string(), empty_tree_stamp()),
            data: None,
        });
    }
    cfg.update(b"\0").update(path.to_string_lossy().as_bytes());
    let (index, hash) = load_scip_index_memoized(&path)?;
    let mtime = scip_index_mtime(&path);
    let mut states: Vec<_> = index
        .documents
        .par_iter()
        .map(|doc| {
            let rel = doc.relative_path.replace('\\', "/");
            let state = scip_doc_state(root, &rel, mtime);
            (rel, state as u8)
        })
        .collect();
    states.sort();
    let mut tree = blake3::Hasher::new();
    tree.update(blake3::Hash::from_bytes(hash).to_hex().as_bytes());
    for (rel, state) in states {
        tree.update(rel.as_bytes())
            .update(b"\0")
            .update(&[state])
            .update(b"\n");
    }
    Ok(ScipOverlay {
        stamps: (
            cfg.finalize().to_hex().to_string(),
            tree.finalize().to_hex().to_string(),
        ),
        data: Some((index, mtime)),
    })
}

/// Returns the empty-tree digest only if there is no external index.
pub fn compute_scip_stamps(root: &Path) -> (String, String) {
    semantic_root(root)
        .and_then(|root| read_scip_overlay(&root))
        .map(|overlay| overlay.stamps)
        .unwrap_or_else(report_invalid_stamp)
}

pub(crate) fn scip_index_mtime(scip_path: &Path) -> Option<SystemTime> {
    std::fs::metadata(scip_path).and_then(|m| m.modified()).ok()
}

const SCIP_MEMO_CAP: usize = 4;

/// Loads and protobuf-decodes `scip_path`, reusing a BLAKE3-validated in-memory `Arc<ScipIndex>`
/// so Rust, TypeScript, and multi-language SCIP passes share one decode per index cycle.
fn load_scip_index_memoized(scip_path: &Path) -> Result<(Arc<ScipIndex>, [u8; 32])> {
    type ScipMemoEntry = (PathBuf, [u8; 32], Arc<ScipIndex>);
    static MEMO: OnceLock<Lock<Vec<ScipMemoEntry>>> = OnceLock::new();
    let hash = crate::search::cached_file_blake3(scip_path)
        .with_context(|| format!("cannot hash SCIP index {}", scip_path.display()))?;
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
            return Ok((idx, hash));
        }
    }
    let bytes = std::fs::read(scip_path)
        .with_context(|| format!("cannot read SCIP index {}", scip_path.display()))?;
    let mut index = ScipIndex::default();
    decode_index_into(&bytes, &mut index)
        .with_context(|| format!("invalid SCIP index {}", scip_path.display()))?;
    let decoded = Arc::new(index);
    {
        let mut guard = memo.lock();
        guard.retain(|(p, _, _)| p != scip_path);
        if guard.len() >= SCIP_MEMO_CAP {
            guard.remove(0);
        }
        guard.push((scip_path.to_path_buf(), hash, Arc::clone(&decoded)));
    }
    Ok((decoded, hash))
}

pub(crate) fn compiler_scip_path(root: &Path) -> PathBuf {
    std::env::var("OLEM_SCIP_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("index.scip"))
}

pub(crate) fn compiler_scip_edges(root: &Path, language: &str) -> Result<Vec<SemanticEdge>> {
    let path = compiler_scip_path(root);
    if !optional_file(&path)? {
        return Ok(Vec::new());
    }
    let (index, _) = load_scip_index_memoized(&path)?;
    Ok(extract_edges_from_scip(
        root,
        &index,
        language,
        EdgeSource::Scip,
        scip_index_mtime(&path),
    )
    .unwrap_or_default())
}

/// Loads `EdgeSource::Scip` exact edges from an external SCIP index across ALL languages in the worktree
/// (Go, Java, Python, C/C++, Rust, TypeScript/JS).
pub fn index_external_scip_worktree(
    root: &Path,
    worktree_id: &str,
) -> anyhow::Result<Option<olem_proto::SemanticIndexSnapshot>> {
    let canon_root = semantic_root(root)?;
    let overlay = read_scip_overlay(&canon_root)?;
    let (config_hash, tree_stamp) = overlay.stamps;
    let Some((index, mtime)) = overlay.data else {
        return Ok(None);
    };
    let Some(edges) = extract_edges_from_scip(&canon_root, &index, "all", EdgeSource::Scip, mtime)
    else {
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
pub(crate) mod fixture {
    use super::*;
    use std::time::Duration;

    pub(crate) fn set_mtime(path: &Path, t: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    pub(super) fn doc(language: &str, rel: &str, occurrences: Vec<ScipOccurrence>) -> ScipDocument {
        ScipDocument {
            position_encoding: 0,
            relative_path: rel.into(),
            language: language.into(),
            occurrences,
            symbols: vec![],
        }
    }

    pub(crate) fn write_mixed_scip(
        root: &Path,
        language: &str,
        symbol: &str,
        [definition, fresh, stale]: [&str; 3],
        call_line: i32,
    ) -> SystemTime {
        let occurrence = |path, line, roles| {
            doc(
                language,
                path,
                vec![ScipOccurrence {
                    range: vec![line, 0, 6],
                    symbol: symbol.into(),
                    symbol_roles: roles,
                }],
            )
        };
        let index = ScipIndex {
            documents: vec![
                occurrence(definition, 0, SCIP_ROLE_DEFINITION),
                occurrence(fresh, call_line, 0),
                occurrence(stale, call_line, 0),
            ],
        };
        let path = root.join("index.scip");
        std::fs::write(&path, encode_scip_index(&index)).unwrap();
        let indexed = SystemTime::now() - Duration::from_secs(3600);
        let minute = Duration::from_secs(60);
        set_mtime(&path, indexed);
        set_mtime(&root.join(definition), indexed - minute);
        set_mtime(&root.join(fresh), indexed - minute);
        set_mtime(&root.join(stale), indexed + minute);
        indexed - minute
    }
}

#[cfg(test)]
mod scip_memo_tests {
    use super::fixture::doc;
    use super::*;

    #[test]
    fn rejects_damaged_scip_data_before_publishing_a_partial_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broken.scip");
        for suffix in [
            vec![0x12, 0x03, 0x0a],
            vec![0x12, 0x05, 0x12, 0x03, 0x0a, 0x01, 0x80],
            vec![
                0x12, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1,
            ],
            vec![
                0x12, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2,
            ],
        ] {
            let mut raw = vec![0x12, 0x03, 0x0a, 0x01, b'a'];
            raw.extend(suffix);
            std::fs::write(&path, raw).unwrap();
            let err = load_scip_index_memoized(&path).unwrap_err();
            assert!(err.to_string().contains("broken.scip"));
        }
    }

    #[test]
    fn scip_accepts_mixed_range_encodings_and_skips_unknown_fields() {
        let mut bytes = vec![0x08, 3, 0x0a, 2, 4, 5];
        write_varint_field(&mut bytes, 7, 42);
        write_bytes_field(&mut bytes, 8, b"skip");
        bytes.extend([0x49, 0, 0, 0, 0, 0, 0, 0, 0, 0x55, 0, 0, 0, 0]);
        write_bytes_field(&mut bytes, 2, "符号".as_bytes());
        let occurrence = decode_occurrence(&bytes).unwrap();
        assert_eq!(occurrence.range, [3, 4, 5]);
        assert_eq!(occurrence.symbol, "符号");
    }

    #[test]
    fn scip_memo_reuses_arc_and_invalidates_when_index_changes() {
        let dir = tempfile::tempdir().unwrap();
        let scip_file = dir.path().join("index.scip");
        let raw1 = encode_scip_index(&ScipIndex {
            documents: vec![doc("rust", "src/a.rs", vec![])],
        });
        std::fs::write(&scip_file, &raw1).unwrap();
        let (a1, _) = load_scip_index_memoized(&scip_file).unwrap();
        let (a2, _) = load_scip_index_memoized(&scip_file).unwrap();
        assert!(
            Arc::ptr_eq(&a1, &a2),
            "unchanged index.scip must reuse memoized Arc"
        );

        let raw2 = encode_scip_index(&ScipIndex {
            documents: vec![
                doc("rust", "src/a.rs", vec![]),
                doc("rust", "src/b.rs", vec![]),
            ],
        });
        std::fs::write(&scip_file, &raw2).unwrap();
        let (a3, _) = load_scip_index_memoized(&scip_file).unwrap();
        assert!(!Arc::ptr_eq(&a1, &a3));
        assert_eq!(a3.documents.len(), 2);
    }
}

#[cfg(test)]
mod scip_freshness_tests {
    use super::fixture::{doc, set_mtime};
    use super::*;
    use std::time::Duration;

    const CALLEE_SYM: &str = "rust-analyzer cargo demo 0.1.0 callee().";
    const CALLER_SYM: &str = "rust-analyzer cargo demo 0.1.0 caller().";

    fn occ(line: i32, symbol: &str, roles: i32) -> ScipOccurrence {
        ScipOccurrence {
            range: vec![line, 0, 5],
            symbol: symbol.into(),
            symbol_roles: roles,
        }
    }

    fn index() -> ScipIndex {
        ScipIndex {
            documents: vec![
                doc(
                    "rust",
                    "caller.rs",
                    vec![
                        occ(0, CALLER_SYM, SCIP_ROLE_DEFINITION),
                        occ(1, CALLEE_SYM, 0),
                    ],
                ),
                doc(
                    "rust",
                    "callee.rs",
                    vec![occ(0, CALLEE_SYM, SCIP_ROLE_DEFINITION)],
                ),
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
    fn scip_references_are_not_calls_even_on_the_same_line() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("lib.ts"), "export function pay() {}").unwrap();
        let src = "export function use() { const note='计费'; const cb=pay; pay(); return pay; }";
        std::fs::write(root.join("use.ts"), src).unwrap();
        let name = "scip-typescript npm demo 1 lib/pay().";
        let mut caller = doc("typescript", "use.ts", vec![]);
        caller.position_encoding = 2;
        for (i, _) in src.match_indices("pay") {
            let col = src[..i].encode_utf16().count() as i32;
            caller.occurrences.push(ScipOccurrence {
                range: vec![0, col, col + 3],
                symbol: name.into(),
                symbol_roles: 0,
            });
        }
        let idx = ScipIndex {
            documents: vec![
                caller,
                doc(
                    "typescript",
                    "lib.ts",
                    vec![occ(0, name, SCIP_ROLE_DEFINITION)],
                ),
            ],
        };
        let edges =
            extract_edges_from_scip(root, &idx, "typescript", EdgeSource::Scip, None).unwrap();
        assert_eq!(
            edges.iter().map(|e| e.kind).collect::<Vec<_>>(),
            [EdgeKind::References, EdgeKind::Calls]
        );
        let mut just_values = idx;
        just_values.documents[0].occurrences.remove(1);
        let edges =
            extract_edges_from_scip(root, &just_values, "typescript", EdgeSource::Scip, None)
                .unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].kind, EdgeKind::References);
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
        idx.documents.push(doc("rust", "gone.rs", vec![]));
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
