use anyhow::{Context, Result, anyhow};
use olem_proto::protobuf::{
    Field::{Bytes, Number},
    read_field, read_varint,
};
use olem_proto::{EdgeKind, EdgeSource, GrammarId, Lock, SemanticEdge};
use rayon::prelude::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use crate::outline::{extract_outline_with_tree, walk_preorder};
use crate::semantic_common::{
    empty_tree_stamp, join_source_path, optional_file, report_invalid_stamp, semantic_root,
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

    fn valid_range(&self) -> bool {
        match *self.range.as_slice() {
            [row, start, end] => row >= 0 && start >= 0 && start <= end,
            [row, start, last, end] => {
                row >= 0 && start >= 0 && end >= 0 && (row, start) <= (last, end)
            }
            _ => false,
        }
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
    let mut typed = false;
    while !buf.is_empty() {
        match read_field(&mut buf)? {
            (1, Number(value)) if !typed => occ.range.push(value as i32),
            (1, Bytes(mut packed)) if !typed => {
                while !packed.is_empty() {
                    occ.range.push(read_varint(&mut packed)? as i32);
                }
            }
            // SCIP typed_range takes precedence over field 1 in either wire order.
            // Repeated messages of the same oneof member merge their coordinates.
            (kind @ (8 | 9), Bytes(mut data)) => {
                let len = if kind == 8 { 3 } else { 4 };
                if !typed || occ.range.len() != len {
                    occ.range.clear();
                    occ.range.resize(len, 0);
                    typed = true;
                }
                while !data.is_empty() {
                    if let (field, Number(value)) = read_field(&mut data)?
                        && let Some(coord) = occ.range.get_mut(field as usize - 1)
                    {
                        *coord = value as i32;
                    }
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
enum ScipDocState {
    Fresh,
    Stale,
}

impl ScipDocument {
    fn source_metadata(
        &self,
        root: &Path,
        index_mtime: Option<SystemTime>,
    ) -> Result<Option<(String, ScipDocState, std::fs::Metadata)>> {
        let rel = join_source_path("", &self.relative_path)
            .filter(|path| !path.is_empty())
            .with_context(|| {
                format!(
                    "stage=scip_source_path root={} path={}",
                    root.display(),
                    self.relative_path
                )
            })?;
        let full = root.join(&rel);
        let context = || format!("stage=scip_source_stat path={}", full.display());
        let meta = match std::fs::metadata(&full) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => return Ok(None),
            Err(error) => match error.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => {
                    return Ok(None);
                }
                _ => return Err(error).with_context(context),
            },
        };
        let state = match index_mtime {
            Some(t) if meta.modified().with_context(context)? > t => ScipDocState::Stale,
            _ => ScipDocState::Fresh,
        };
        Ok(Some((rel, state, meta)))
    }
    fn matches_language(&self, language: &str) -> bool {
        match language {
            "rust" => {
                self.language.eq_ignore_ascii_case("rust") || self.relative_path.ends_with(".rs")
            }
            "typescript" => {
                self.language.eq_ignore_ascii_case("typescript")
                    || self.language.eq_ignore_ascii_case("typescriptreact")
                    || crate::semantic_ts::is_ts_source_file(&self.relative_path)
            }
            _ => true,
        }
    }
}

fn normalize_symbol_separators(name: &str) -> String {
    name.replace("::", ".")
}

type Span = (usize, usize, String);

/// The current outline is in source order. Prefer the full name, then the
/// nearest short-name match, breaking equal distances toward the earlier line.
#[derive(Default)]
struct DefinitionLines {
    full: HashMap<String, Vec<usize>>,
    short: HashMap<String, Vec<usize>>,
}

impl DefinitionLines {
    fn from_spans(spans: &[Span]) -> Self {
        let mut lines = Self::default();
        for (start, _, name) in spans {
            let full = normalize_symbol_separators(name);
            let short = full.rsplit('.').next().unwrap();
            lines.short.entry(short.into()).or_default().push(*start);
            lines.full.entry(full).or_default().push(*start);
        }
        lines
    }

    fn nearest(&self, name: &str, line: usize) -> Option<usize> {
        let name = normalize_symbol_separators(name);
        let matches = self
            .full
            .get(&name)
            .or_else(|| self.short.get(name.rsplit('.').next().unwrap()))?;
        let next = matches.partition_point(|&start| start < line);
        matches[next.saturating_sub(1)..(next + 1).min(matches.len())]
            .iter()
            .copied()
            .min_by_key(|&start| (start.abs_diff(line), start))
    }
}

/// Resolve each referenced line once, regardless of SCIP occurrence order.
/// The shortest covering span wins, with outline order as the tie-breaker.
fn enclosing_by_line(spans: &[Span], lines: impl Iterator<Item = usize>) -> BTreeMap<usize, &str> {
    let mut owners: BTreeMap<_, _> = lines.map(|line| (line, "<module>")).collect();
    let mut active = BinaryHeap::new();
    let mut next = 0;
    for (&line, owner) in &mut owners {
        while next < spans.len() && spans[next].0 <= line {
            let (start, end, _) = spans[next];
            if end >= line {
                active.push(Reverse((end - start, next)));
            }
            next += 1;
        }
        while let Some(&Reverse((_, i))) = active.peek() {
            if spans[i].1 >= line {
                *owner = spans[i].2.as_str();
                break;
            }
            active.pop();
        }
    }
    owners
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
) -> Result<Option<Vec<SemanticEdge>>> {
    let mut matching_docs = Vec::new();
    for doc in &index.documents {
        if !doc.matches_language(lang_filter) {
            continue;
        }
        if let Some((rel, state, _)) = doc.source_metadata(worktree_root, index_mtime)? {
            matching_docs.push((doc, state, rel));
        }
    }

    if matching_docs.is_empty() {
        return Ok(None);
    }
    extract_document_edges(worktree_root, matching_docs, source).map(Some)
}

fn extract_document_edges(
    worktree_root: &Path,
    matching_docs: Vec<(&ScipDocument, ScipDocState, String)>,
    source: EdgeSource,
) -> Result<Vec<SemanticEdge>> {
    // Stale files still supply current definition lines, so decode every
    // matching source before deciding whether the edge set is empty.
    let has_callers = matching_docs
        .iter()
        .any(|(_, state, _)| *state == ScipDocState::Fresh);
    let io_bucket = olem_proto::current_disk_io_bucket();
    let files: Vec<_> = matching_docs
        .par_iter()
        .map(|(doc, state, rel)| {
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            let full = worktree_root.join(rel);
            let src_arc = crate::search::try_load_search_text(&full)
                .with_context(|| format!("stage=scip_source_read path={}", full.display()))?
                .ok_or_else(|| {
                    anyhow!(
                        "stage=scip_source_decode path={} reason=unsupported_or_non_text",
                        full.display()
                    )
                })?;
            if !has_callers {
                return Ok((Vec::new(), Vec::new()));
            }
            let grammar = GrammarId::from_path(Path::new(rel));
            let tree = crate::parse_tree(grammar, &src_arc);
            let sites = tree
                .as_ref()
                .filter(|_| *state == ScipDocState::Fresh)
                .map(|tree| call_sites(tree, &src_arc, doc.position_encoding))
                .unwrap_or_default();
            let outline = extract_outline_with_tree(rel, grammar, &src_arc, tree.as_ref());
            let mut spans: Vec<Span> = outline
                .symbols
                .into_iter()
                .map(|s| (s.start_line, s.end_line, s.name))
                .collect();
            spans.sort_by_key(|(s, e, _)| (*s, Reverse(*e)));
            Ok((spans, sites))
        })
        .collect::<Result<_>>()?;
    if !has_callers {
        return Ok(Vec::new());
    }

    // Keep the first definition in document order. Only stale documents need
    // an index of the current declaration lines.
    let mut defs: HashMap<&str, (&str, usize, String)> = HashMap::new();
    let mut fresh_files = HashSet::new();
    for ((doc, state, rel), (spans, _)) in matching_docs.iter().zip(&files) {
        let rel = rel.as_str();
        let stale = if *state == ScipDocState::Fresh {
            fresh_files.insert(rel);
            None
        } else {
            Some(DefinitionLines::from_spans(spans))
        };
        for (i, occ) in doc.occurrences.iter().enumerate() {
            if (*state == ScipDocState::Fresh || occ.is_definition())
                && !occ.symbol.is_empty()
                && !occ.symbol.starts_with("local ")
                && !occ.valid_range()
            {
                anyhow::bail!("stage=scip_range path={rel} occurrence={}", i + 1);
            }
            if occ.is_definition() && !occ.symbol.is_empty() && !occ.symbol.starts_with("local ") {
                let short = short_scip_symbol_name(&occ.symbol);
                let mut line = occ.start_line_1based();
                if let Some(lines) = &stale {
                    let Some(current) = lines.nearest(&short, line) else {
                        continue;
                    };
                    line = current;
                }
                defs.entry(&occ.symbol).or_insert((rel, line, short));
            }
        }
    }

    let mut edges = Vec::new();
    let mut seen = HashSet::new();
    for ((doc, state, rel), (spans, sites)) in matching_docs.iter().zip(&files) {
        if *state != ScipDocState::Fresh {
            continue;
        }
        let rel = rel.as_str();
        let refs: Vec<_> = doc
            .occurrences
            .iter()
            .filter(|occ| !occ.is_definition())
            .filter_map(|occ| Some((occ, defs.get(occ.symbol.as_str())?)))
            .collect();
        let owners = enclosing_by_line(spans, refs.iter().map(|(occ, _)| occ.start_line_1based()));
        for (occ, &(to_file, to_line, ref to_sym)) in refs {
            let from_line = occ.start_line_1based();
            let from_sym = owners[&from_line];
            if to_file == rel && to_sym == from_sym {
                continue;
            }
            let kind = if occ.is_import() {
                EdgeKind::Imports
            } else if is_call(sites, occ) {
                EdgeKind::Calls
            } else {
                EdgeKind::References
            };
            let key = (
                rel,
                from_sym,
                from_line,
                to_file,
                to_sym.as_str(),
                to_line,
                kind,
            );
            if seen.insert(key) {
                edges.push(SemanticEdge::new(
                    (rel, from_sym, from_line),
                    (to_file, to_sym, to_line),
                    kind,
                    source,
                    format!("scip:{}", occ.symbol),
                ));
            }
        }

        for sym_info in &doc.symbols {
            let Some(&(from_file, from_line, ref from_sym)) = defs.get(sym_info.symbol.as_str())
            else {
                continue;
            };
            if !fresh_files.contains(from_file) {
                continue;
            }
            for rel_item in &sym_info.relationships {
                let Some(&(to_file, to_line, ref to_sym)) = defs.get(rel_item.symbol.as_str())
                else {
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
                    from_file,
                    from_sym.as_str(),
                    from_line,
                    to_file,
                    to_sym.as_str(),
                    to_line,
                    kind,
                );
                if seen.insert(key) {
                    edges.push(SemanticEdge::new(
                        (from_file, from_sym, from_line),
                        (to_file, to_sym, to_line),
                        kind,
                        source,
                        format!("scip_rel:{}->{}", sym_info.symbol, rel_item.symbol),
                    ));
                }
            }
        }
    }

    Ok(edges)
}

pub const SCIP_OVERLAY_VERSION: &str = "scip-overlay-v5";

struct ScipSource {
    ordinal: usize,
    rel: String,
    state: ScipDocState,
    hash: [u8; 32],
}

impl ScipSource {
    fn load(
        root: &Path,
        mtime: SystemTime,
        ordinal: usize,
        doc: &ScipDocument,
    ) -> Result<Option<Self>> {
        let Some((rel, state, meta)) = doc.source_metadata(root, Some(mtime))? else {
            return Ok(None);
        };
        // Stale files still provide current definition lines after each edit.
        let hash = crate::search::cached_file_blake3_with_meta(&root.join(&rel), &meta, false)?;
        Ok(Some(Self {
            ordinal,
            rel,
            state,
            hash,
        }))
    }
}

struct ScipInputs {
    index: Arc<ScipIndex>,
    index_hash: [u8; 32],
    sources: Vec<ScipSource>,
}

pub(crate) struct ScipOverlay {
    config_hash: String,
    inputs: Option<ScipInputs>,
}

impl ScipOverlay {
    /// A batch stamp check visits all documents once. An individual compiler
    /// visits only its own documents and reuses them when extracting edges.
    pub(crate) fn load(root: &Path, language: &str) -> Result<Self> {
        let path = std::env::var("OLEM_SCIP_PATH")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map_or_else(|| root.join("index.scip"), PathBuf::from);
        let mut cfg = blake3::Hasher::new();
        cfg.update(SCIP_OVERLAY_VERSION.as_bytes());
        if !optional_file(&path)? {
            return Ok(Self {
                config_hash: cfg.finalize().to_hex().to_string(),
                inputs: None,
            });
        }
        cfg.update(b"\0").update(path.to_string_lossy().as_bytes());
        let (index, index_hash) = load_scip_index_memoized(&path)
            .with_context(|| format!("stage=scip_overlay_load path={}", path.display()))?;
        let mtime = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .with_context(|| format!("stage=scip_mtime path={}", path.display()))?;
        let io_bucket = olem_proto::current_disk_io_bucket();
        let sources = index
            .documents
            .par_iter()
            .enumerate()
            .filter(|(_, doc)| doc.matches_language(language))
            .filter_map(|(ordinal, doc)| {
                let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                ScipSource::load(root, mtime, ordinal, doc).transpose()
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            config_hash: cfg.finalize().to_hex().to_string(),
            inputs: Some(ScipInputs {
                index,
                index_hash,
                sources,
            }),
        })
    }

    pub(crate) fn digest(&self, language: &str) -> Option<blake3::Hash> {
        let inputs = self.inputs.as_ref()?;
        let mut tree = blake3::Hasher::new();
        // Compiler snapshots also embed SCIP edges and must invalidate with the overlay.
        tree.update(SCIP_OVERLAY_VERSION.as_bytes())
            .update(&inputs.index_hash);
        let mut has_fresh_source = false;
        // The index fixes paths and document order. Include the ordinal so two
        // identical files stay distinguishable if one disappears.
        for source in &inputs.sources {
            if inputs.index.documents[source.ordinal].matches_language(language) {
                has_fresh_source |= source.state == ScipDocState::Fresh;
                tree.update(&(source.ordinal as u64).to_le_bytes())
                    .update(&[source.state as u8])
                    .update(&source.hash);
            }
        }
        // With no eligible callers the compiler uses syntax alone. Keep source
        // edits in its tree stamp so Rust can still update incrementally.
        (language == "all" || has_fresh_source).then(|| tree.finalize())
    }

    /// Use the all-language document states already collected for the stamp.
    pub(crate) fn freshness(&self, root: &Path) -> crate::IndexFreshness {
        let mut status = crate::IndexFreshness {
            watcher: crate::search::watcher_issue(root),
            ..Default::default()
        };
        if let Some(inputs) = &self.inputs {
            // Missing source files have no entry in `sources`. Both sequences
            // retain SCIP document order, so no additional file reads are needed.
            let mut sources = inputs.sources.iter().peekable();
            for (i, doc) in inputs.index.documents.iter().enumerate() {
                if let Some(source) = sources.next_if(|s| s.ordinal == i) {
                    if source.state == ScipDocState::Stale {
                        status.stale.insert(source.rel.clone());
                    }
                } else if let Some(rel) = join_source_path("", &doc.relative_path) {
                    status.stale.insert(rel);
                }
            }
        }
        status
    }

    pub(crate) fn stamps(&self) -> (String, String) {
        let tree = self
            .digest("all")
            .map_or_else(empty_tree_stamp, |h| h.to_hex().to_string());
        (self.config_hash.clone(), tree)
    }

    pub(crate) fn into_edges(self, root: &Path) -> Result<Option<Vec<SemanticEdge>>> {
        let Some(inputs) = self.inputs else {
            return Ok(None);
        };
        let docs = inputs
            .sources
            .into_iter()
            .map(|s| (&inputs.index.documents[s.ordinal], s.state, s.rel))
            .collect();
        extract_document_edges(root, docs, EdgeSource::Scip).map(Some)
    }
}

/// Returns the empty-tree digest only if there is no external index.
pub fn compute_scip_stamps(root: &Path) -> (String, String) {
    semantic_root(root)
        .and_then(|root| ScipOverlay::load(&root, "all"))
        .map(|overlay| overlay.stamps())
        .unwrap_or_else(report_invalid_stamp)
}

const SCIP_MEMO_CAP: usize = 4;

/// Loads and protobuf-decodes `scip_path`, reusing a BLAKE3-validated in-memory `Arc<ScipIndex>`
/// so Rust, TypeScript, and multi-language SCIP passes share one decode per index cycle.
fn load_scip_index_memoized(scip_path: &Path) -> Result<(Arc<ScipIndex>, [u8; 32])> {
    type ScipMemoEntry = (PathBuf, [u8; 32], Arc<ScipIndex>);
    static MEMO: OnceLock<Lock<Vec<ScipMemoEntry>>> = OnceLock::new();
    let hash = crate::search::cached_file_blake3(scip_path, false)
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
    let actual_hash = *blake3::hash(&bytes).as_bytes();
    let mut index = ScipIndex::default();
    decode_index_into(&bytes, &mut index)
        .with_context(|| format!("invalid SCIP index {}", scip_path.display()))?;
    let decoded = Arc::new(index);
    let evicted = {
        let mut guard = memo.lock();
        let mut evicted = None;
        guard.retain(|(p, _, _)| p != scip_path);
        if guard.len() >= SCIP_MEMO_CAP {
            evicted = Some(guard.remove(0));
        }
        guard.push((scip_path.to_path_buf(), actual_hash, Arc::clone(&decoded)));
        evicted
    };
    drop(evicted);
    Ok((decoded, actual_hash))
}

/// Loads `EdgeSource::Scip` exact edges from an external SCIP index across ALL languages in the worktree
/// (Go, Java, Python, C/C++, Rust, TypeScript/JS).
/// An absent index yields `None`. A valid index can have zero active edges,
/// in which case its stamps still replace the previous snapshot.
pub fn index_external_scip_worktree(
    root: &Path,
    worktree_id: &str,
) -> anyhow::Result<Option<olem_proto::SemanticIndexSnapshot>> {
    let canon_root = semantic_root(root)?;
    let overlay = ScipOverlay::load(&canon_root, "all")?;
    overlay.into_snapshot(&canon_root, worktree_id)
}

/// The standalone Code Mode worker builds its graph without a host stamp pass.
pub fn index_external_scip_with_freshness(
    root: &Path,
    worktree_id: &str,
) -> Result<(
    Option<olem_proto::SemanticIndexSnapshot>,
    crate::IndexFreshness,
)> {
    let root = semantic_root(root)?;
    let overlay = ScipOverlay::load(&root, "all")?;
    let freshness = overlay.freshness(&root);
    Ok((overlay.into_snapshot(&root, worktree_id)?, freshness))
}

impl ScipOverlay {
    fn into_snapshot(
        self,
        root: &Path,
        worktree_id: &str,
    ) -> Result<Option<olem_proto::SemanticIndexSnapshot>> {
        let (config_hash, tree_stamp) = self.stamps();
        let Some(edges) = self.into_edges(root)? else {
            return Ok(None);
        };
        Ok(Some(olem_proto::SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: worktree_id.to_string(),
            lang: "scip".to_string(),
            config_hash,
            tree_stamp,
            edges,
            exports: Vec::new(),
        }))
    }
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
        write_bytes_field(&mut bytes, 100, b"skip");
        bytes.extend([0x49, 0, 0, 0, 0, 0, 0, 0, 0, 0x55, 0, 0, 0, 0]);
        write_bytes_field(&mut bytes, 2, "符号".as_bytes());
        let occurrence = decode_occurrence(&bytes).unwrap();
        assert_eq!(occurrence.range, [3, 4, 5]);
        assert_eq!(occurrence.symbol, "符号");
    }

    #[test]
    fn scip_typed_ranges_take_precedence_in_either_field_order() {
        let legacy = [0x0a, 3, 5, 0, 7];
        let single = [0x42, 4, 0x10, 4, 0x18, 10];
        for bytes in [
            single.to_vec(),
            [legacy.as_slice(), &single].concat(),
            [single.as_slice(), &legacy].concat(),
            vec![0x42, 2, 16, 4, 0x42, 2, 24, 10],
        ] {
            let occ = decode_occurrence(&bytes).unwrap();
            assert_eq!(occ.range, [0, 4, 10]);
            assert!(is_call(&[(0, 4, 10)], &occ));
        }
        let multi = [0x4a, 8, 8, 1, 16, 4, 24, 1, 32, 10];
        let occ = decode_occurrence(&multi).unwrap();
        assert_eq!(occ.range, [1, 4, 1, 10]);
        assert!(is_call(&[(1, 4, 10)], &occ));
        let span =
            decode_occurrence(&[single.as_slice(), &[0x4a, 4, 24, 2, 32, 3]].concat()).unwrap();
        assert_eq!(span.range, [0, 0, 2, 3]);
        assert!(span.valid_range());
        assert!(decode_occurrence(&[0x42, 1, 8]).is_err());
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
        extract_edges_from_scip(root, &index(), "rust", EdgeSource::Scip, Some(t))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn stale_definition_lookup_prefers_the_full_name_then_distance_and_line() {
        let spans = [
            (2, 4, "First::run".into()),
            (5, 6, "Other.run".into()),
            (8, 9, "First.run".into()),
            (10, 11, "Other::run".into()),
            (14, 15, "run".into()),
        ];
        let index = DefinitionLines::from_spans(&spans);
        assert_eq!(index.nearest("First.run", 5), Some(2));
        assert_eq!(index.nearest("First::run", 9), Some(8));
        assert_eq!(index.nearest("Unknown.run", 6), Some(5));
        assert_eq!(index.nearest("Unknown::run", 9), Some(8));
        assert_eq!(index.nearest("run", 2), Some(14));
        assert_eq!(index.nearest("First.run", 1), Some(2));
        assert_eq!(index.nearest("Other.run", 20), Some(10));
        assert_eq!(index.nearest("gone", 1), None);
    }

    #[test]
    fn unordered_reference_lines_match_the_narrowest_span_in_outline_order() {
        let spans = [
            (2, 14, "outer".into()),
            (2, 5, "left".into()),
            (4, 7, "right".into()),
            (5, 5, "first".into()),
            (5, 5, "second".into()),
            (11, 12, "last".into()),
        ];
        let lines = [16, 5, 3, 5, 4, 9, 8, 11, 1, 7, 6, 14, 2, 12];
        let owners = enclosing_by_line(&spans, lines.into_iter());
        for line in lines {
            let expected = spans
                .iter()
                .filter(|(start, end, _)| *start <= line && line <= *end)
                .min_by_key(|(start, end, _)| end - start)
                .map_or("<module>", |(_, _, name)| name.as_str());
            assert_eq!(owners[&line], expected, "line {line}");
        }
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
        let edges = extract_edges_from_scip(root, &idx, "typescript", EdgeSource::Scip, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            edges.iter().map(|e| e.kind).collect::<Vec<_>>(),
            [EdgeKind::References, EdgeKind::Calls]
        );
        let mut just_values = idx;
        just_values.documents[0].occurrences.remove(1);
        let edges =
            extract_edges_from_scip(root, &just_values, "typescript", EdgeSource::Scip, None)
                .unwrap()
                .unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].kind, EdgeKind::References);
    }

    #[test]
    fn duplicate_documents_keep_their_own_column_encoding() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let src = "export function run() { const label='中文'; pay(); }";
        std::fs::write(root.join("use.mts"), src).unwrap();
        std::fs::write(root.join("lib.cts"), "export function pay() {}").unwrap();
        let name = "scip-typescript npm demo 1 lib/pay().";
        let col = src[..src.find("pay").unwrap()].encode_utf16().count() as i32;
        let mut caller = doc("", "use.mts", vec![occ(0, name, 0)]);
        caller.position_encoding = 2;
        caller.occurrences[0].range = vec![0, col, col + 3];
        let idx = ScipIndex {
            documents: vec![
                caller,
                doc("", "use.mts", vec![]),
                doc("", "lib.cts", vec![occ(0, name, SCIP_ROLE_DEFINITION)]),
            ],
        };
        let edges = extract_edges_from_scip(root, &idx, "typescript", EdgeSource::Scip, None)
            .unwrap()
            .unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].kind, EdgeKind::Calls);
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
        let edges = extract_edges_from_scip(dir.path(), &idx, "rust", EdgeSource::Scip, Some(t))
            .unwrap()
            .unwrap();
        assert!(edges.iter().any(|e| e.kind == EdgeKind::Calls));
    }

    #[test]
    fn source_read_failure_is_not_downgraded_to_empty_edges() {
        let (dir, t) = setup();
        let path = dir.path().join("index.scip");
        std::fs::write(&path, encode_scip_index(&index())).unwrap();
        set_mtime(&path, t);
        let overlay = ScipOverlay::load(dir.path(), "rust").unwrap();
        std::fs::remove_file(dir.path().join("caller.rs")).unwrap();
        let error = overlay.into_edges(dir.path()).unwrap_err();
        assert!(
            error.to_string().contains("stage=scip_source_read"),
            "unexpected SCIP source read error: {error:#}"
        );
    }

    #[test]
    fn unsupported_scip_source_is_reported_instead_of_dropped() {
        let (dir, t) = setup();
        let path = dir.path().join("index.scip");
        std::fs::write(&path, encode_scip_index(&index())).unwrap();
        set_mtime(&path, t);
        std::fs::write(dir.path().join("caller.rs"), [0u8]).unwrap();
        set_mtime(&dir.path().join("caller.rs"), t - Duration::from_secs(60));
        let overlay = ScipOverlay::load(dir.path(), "rust").unwrap();
        let error = overlay.into_edges(dir.path()).unwrap_err();
        assert!(
            error.to_string().contains("stage=scip_source_decode"),
            "unexpected SCIP source decode error: {error:#}"
        );
    }

    #[test]
    fn stale_only_unsupported_scip_source_is_reported_instead_of_dropped() {
        let (dir, t) = setup();
        let path = dir.path().join("index.scip");
        std::fs::write(&path, encode_scip_index(&index())).unwrap();
        set_mtime(&path, t);
        for file in ["caller.rs", "callee.rs"] {
            std::fs::write(dir.path().join(file), [0u8]).unwrap();
            set_mtime(&dir.path().join(file), t + Duration::from_secs(60));
        }
        let overlay = ScipOverlay::load(dir.path(), "rust").unwrap();
        assert_eq!(overlay.freshness(dir.path()).stale.len(), 2);
        assert!(overlay.digest("rust").is_none());
        let error = overlay.into_edges(dir.path()).unwrap_err();
        assert!(
            error.to_string().contains("stage=scip_source_decode"),
            "unexpected stale-only SCIP decode error: {error:#}"
        );
    }

    #[test]
    fn invalid_source_path_is_rejected_with_context() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.scip");
        for rel in ["../outside.rs", "", ".", "src/.."] {
            let idx = ScipIndex {
                documents: vec![doc("rust", rel, vec![])],
            };
            std::fs::write(&path, encode_scip_index(&idx)).unwrap();
            let error = match ScipOverlay::load(dir.path(), "rust") {
                Ok(_) => panic!("invalid SCIP source path was accepted: {rel}"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("stage=scip_source_path"),
                "{error:#}"
            );
            let direct = extract_edges_from_scip(dir.path(), &idx, "rust", EdgeSource::Scip, None)
                .unwrap_err();
            assert_eq!(direct.to_string(), error.to_string());
        }
    }

    #[test]
    fn malformed_ranges_do_not_create_edges_on_the_first_line() {
        let (dir, t) = setup();
        for range in [vec![], vec![-1, 0, 3], vec![1, 4, 2], vec![2, 0, 1, 5]] {
            let mut idx = index();
            idx.documents[1].occurrences[0].range = range;
            let error =
                extract_edges_from_scip(dir.path(), &idx, "rust", EdgeSource::Scip, Some(t))
                    .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("stage=scip_range path=callee.rs")
            );
        }
    }

    #[test]
    fn compiler_stamps_follow_their_own_scip_callers_when_only_mtime_changes() {
        let (dir, t) = setup();
        let root = dir.path();
        let mut mixed = index();
        let sym = "scip-typescript npm demo 1.0.0 api/charge().";
        mixed.documents.push(doc(
            "typescript",
            "cart.ts",
            vec![occ(0, sym, SCIP_ROLE_DEFINITION), occ(2, sym, 0)],
        ));
        let ts = root.join("cart.ts");
        std::fs::write(
            &ts,
            "function charge() {}\nfunction checkout() {\n  charge();\n}\n",
        )
        .unwrap();
        set_mtime(&ts, t - Duration::from_secs(60));
        let path = root.join("index.scip");
        std::fs::write(&path, encode_scip_index(&mixed)).unwrap();
        set_mtime(&path, t);
        let stamps = || crate::AllSemanticStamps::load(root).unwrap();
        let edges = |lang| {
            ScipOverlay::load(root, lang)
                .unwrap()
                .into_edges(root)
                .unwrap()
                .unwrap_or_default()
        };
        let fresh = stamps();
        assert!(!edges("rust").is_empty());
        assert!(!edges("typescript").is_empty());

        set_mtime(&root.join("caller.rs"), t + Duration::from_secs(60));
        let stale_rs = stamps();
        assert!(edges("rust").is_empty());
        assert_ne!(fresh.rust, stale_rs.rust);
        assert_eq!(fresh.ts, stale_rs.ts);
        assert_eq!(crate::compute_rust_stamps(root), stale_rs.rust);

        set_mtime(&ts, t + Duration::from_secs(60));
        let stale_ts = stamps();
        assert!(edges("typescript").is_empty());
        assert_ne!(stale_rs.ts, stale_ts.ts);
        assert_eq!(stale_rs.rust, stale_ts.rust);
        assert_eq!(crate::compute_ts_stamps(root), stale_ts.ts);

        set_mtime(&root.join("callee.rs"), t + Duration::from_secs(60));
        let all_stale = stamps();
        assert!(
            ScipOverlay::load(root, "all")
                .unwrap()
                .into_edges(root)
                .unwrap()
                .unwrap_or_default()
                .is_empty()
        );
        make_stale(root, "callee.rs", "\npub fn callee() {}\n", t);
        let edited = stamps();
        assert_eq!(all_stale.rust.0, edited.rust.0);
        assert_ne!(all_stale.rust.1, edited.rust.1);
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
