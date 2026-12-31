use crate::binary::{ByteReader, put_bytes, put_u32};
use crate::{
    EdgeKind, EdgeSource, ExportedSymbolSig, SemanticEdge, SemanticIndexSnapshot, symbol_tail_name,
};
use anyhow::{Context, Result};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

const CSR_MAGIC: &[u8; 4] = b"OCSR";
const CSR_VERSION: u32 = 2;

/// The edge de-duplication set only hashes interned integer IDs. SipHash is
/// unnecessarily expensive on this hot path, so use a small deterministic
/// integer hasher with the same collision-safe HashSet semantics.
#[derive(Default)]
pub(crate) struct EdgeIdHasher(u64);

impl Hasher for EdgeIdHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = self
                .0
                .wrapping_mul(0x100000001b3)
                .wrapping_add(u64::from(byte) + 1);
        }
    }

    #[inline]
    fn write_u32(&mut self, value: u32) {
        self.0 = self
            .0
            .wrapping_mul(0x9e3779b185ebca87)
            .wrapping_add(u64::from(value).wrapping_add(0x517cc1b727220a95));
    }
}

pub(crate) type EdgeIdBuildHasher = BuildHasherDefault<EdgeIdHasher>;
pub(crate) type EdgeSet = HashSet<(u32, u32, u32, u32, u32, u32, u16), EdgeIdBuildHasher>;

#[inline]
pub fn norm_rel_path(path: &str) -> String {
    norm_rel_path_cow(path).into_owned()
}

#[inline]
fn csr_u32(value: usize, what: &str) -> u32 {
    u32::try_from(value).unwrap_or_else(|_| panic!("CSR {what} exceeds u32 capacity: {value}"))
}

/// Canonical slash form for relative query paths, borrowing the original when possible.
pub fn norm_rel_path_cow(path: &str) -> Cow<'_, str> {
    if path.contains('\\') {
        let mut path = path.replace('\\', "/");
        let prefix_len = path.len() - path.trim_start_matches("./").len();
        path.drain(..prefix_len);
        Cow::Owned(path)
    } else {
        Cow::Borrowed(path.trim_start_matches("./"))
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymEntry {
    pub full_off: u32,
    pub full_len: u32,
    pub tail_id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactEdge {
    pub from_file: u32,
    pub from_sym: u32,
    pub to_file: u32,
    pub to_sym: u32,
    pub from_line: u32,
    pub to_line: u32,
    // Only the typed constructor and the validated CSR decoder set this field.
    pub(crate) kind_src: u16,
    pub detail_id: u32,
}

impl CompactEdge {
    #[inline]
    pub fn unresolved_call(&self, arena: &StringArena) -> bool {
        self.kind() == EdgeKind::References
            && arena.file_str(self.to_file).is_empty()
            && arena.detail_str(self.detail_id).starts_with("unresolved:")
    }

    #[inline]
    pub fn kind(&self) -> EdgeKind {
        EdgeKind::BY_CODE[(self.kind_src >> 8) as usize]
    }

    #[inline]
    pub fn source(&self) -> EdgeSource {
        EdgeSource::BY_CODE[(self.kind_src & 0xff) as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactExport {
    pub file: u32,
    pub sym: u32,
    pub kind_id: u32,
    pub sig_off: u32,
    pub sig_len: u32,
    pub hash_off: u32,
    pub hash_len: u32,
    pub line: u32,
}

/// Contiguous text arena holding normalized paths, symbols (with pre-split tail IDs), and edge details.
#[derive(Debug, Default, Clone)]
pub struct StringArena {
    pub(crate) text: String,
    pub files: Vec<(u32, u32)>,
    pub syms: Vec<SymEntry>,
    pub tails: Vec<(u32, u32)>,
    pub details: Vec<(u32, u32)>,
    pub kinds: Vec<(u32, u32)>,
    pub(crate) file_index: HashMap<String, u32>,
    pub(crate) tail_index: HashMap<String, u32>,
}

impl StringArena {
    pub fn materialize_edge(&self, e: CompactEdge) -> SemanticEdge {
        SemanticEdge::new(
            (
                self.file_str(e.from_file),
                self.sym_str(e.from_sym),
                e.from_line as usize,
            ),
            (
                self.file_str(e.to_file),
                self.sym_str(e.to_sym),
                e.to_line as usize,
            ),
            e.kind(),
            e.source(),
            self.detail_str(e.detail_id),
        )
    }

    pub(crate) fn materialize_export(&self, exp: &CompactExport) -> ExportedSymbolSig {
        ExportedSymbolSig {
            file: self.file_str(exp.file).to_string(),
            symbol: self.sym_str(exp.sym).to_string(),
            kind: self.kind_str(exp.kind_id).to_string(),
            signature: self.slice(exp.sig_off, exp.sig_len).to_string(),
            sig_hash: self.slice(exp.hash_off, exp.hash_len).to_string(),
            line: exp.line as usize,
        }
    }

    /// Expand normalized directory paths, retaining exact file lookups for ordinary requests.
    pub fn files_in_scope<'a>(&'a self, paths: &HashSet<&str>) -> Vec<&'a str> {
        self.files_in_scope_if(paths, |_| true)
    }

    pub(crate) fn files_in_scope_if<'a>(
        &'a self,
        paths: &HashSet<&str>,
        live: impl Fn(u32) -> bool,
    ) -> Vec<&'a str> {
        let mut files = Vec::new();
        let mut directories = HashSet::new();
        for &path in paths {
            if !path.is_empty()
                && let Some(id) = self.lookup_file_id(path)
                && live(id)
            {
                files.push(self.file_str(id));
            } else {
                directories.insert(path);
            }
        }
        if !directories.is_empty() {
            files.extend(self.file_index.iter().filter_map(|(file, &id)| {
                (live(id)
                    && !paths.contains(file.as_str())
                    && file
                        .match_indices('/')
                        .any(|(i, _)| directories.contains(&file[..i])))
                .then_some(file.as_str())
            }));
        }
        files
    }

    #[inline]
    pub fn slice(&self, off: u32, len: u32) -> &str {
        let start = off as usize;
        let end = start.saturating_add(len as usize);
        self.text.get(start..end).unwrap_or("")
    }

    #[inline]
    pub fn file_str(&self, id: u32) -> &str {
        self.files
            .get(id as usize)
            .map_or("", |&(o, l)| self.slice(o, l))
    }

    #[inline]
    pub fn sym_str(&self, id: u32) -> &str {
        self.syms
            .get(id as usize)
            .map_or("", |e| self.slice(e.full_off, e.full_len))
    }

    #[inline]
    pub fn sym_tail_id(&self, sym_id: u32) -> u32 {
        self.syms.get(sym_id as usize).map_or(0, |e| e.tail_id)
    }

    #[inline]
    pub fn detail_str(&self, id: u32) -> &str {
        self.details
            .get(id as usize)
            .map_or("", |&(o, l)| self.slice(o, l))
    }

    #[inline]
    pub fn kind_str(&self, id: u32) -> &str {
        self.kinds
            .get(id as usize)
            .map_or("", |&(o, l)| self.slice(o, l))
    }

    #[inline]
    pub fn lookup_file_id(&self, norm_path: &str) -> Option<u32> {
        self.file_index.get(norm_path).copied()
    }

    #[inline]
    pub fn lookup_tail_id(&self, tail: &str) -> Option<u32> {
        self.tail_index.get(tail).copied()
    }
}

#[derive(Debug, Default)]
pub(crate) struct ArenaBuilder {
    pub(crate) arena: StringArena,
    sym_index: HashMap<String, u32>,
    detail_index: HashMap<String, u32>,
    kind_index: HashMap<String, u32>,
}

impl ArenaBuilder {
    pub(crate) fn with_capacity(files: usize, syms: usize, text_bytes: usize) -> Self {
        Self {
            arena: StringArena {
                text: String::with_capacity(text_bytes),
                files: Vec::with_capacity(files),
                syms: Vec::with_capacity(syms),
                tails: Vec::with_capacity(syms),
                details: Vec::with_capacity(16),
                kinds: Vec::with_capacity(16),
                file_index: HashMap::with_capacity(files),
                tail_index: HashMap::with_capacity(syms),
            },
            sym_index: HashMap::with_capacity(syms),
            detail_index: HashMap::with_capacity(16),
            kind_index: HashMap::with_capacity(16),
        }
    }

    pub(crate) fn from_arena(arena: &StringArena) -> Self {
        let index = |spans: &[(u32, u32)]| {
            spans
                .iter()
                .enumerate()
                .map(|(i, &(off, len))| (arena.slice(off, len).to_owned(), i as u32))
                .collect()
        };
        Self {
            sym_index: arena
                .syms
                .iter()
                .enumerate()
                .map(|(i, sym)| (arena.slice(sym.full_off, sym.full_len).to_owned(), i as u32))
                .collect(),
            detail_index: index(&arena.details),
            kind_index: index(&arena.kinds),
            arena: arena.clone(),
        }
    }

    pub(crate) fn compact_edge(
        &mut self,
        file: &str,
        edge: &SemanticEdge,
        seen: &mut EdgeSet,
    ) -> Option<CompactEdge> {
        let from_file = self.intern_file(file);
        let from_sym = self.intern_sym(&edge.from_symbol);
        let to_file = self.intern_file(&edge.to_file);
        let to_sym = self.intern_sym(&edge.to_symbol);
        let from_line = csr_u32(edge.from_line, "edge source line");
        let to_line = csr_u32(edge.to_line, "edge target line");
        let kind_src = u16::from_be_bytes([edge.kind as u8, edge.source as u8]);
        if !seen.insert((
            from_file, from_sym, from_line, to_file, to_sym, to_line, kind_src,
        )) {
            return None;
        }
        Some(CompactEdge {
            from_file,
            from_sym,
            to_file,
            to_sym,
            from_line,
            kind_src,
            to_line,
            detail_id: self.intern_detail(&edge.detail),
        })
    }

    pub(crate) fn compact_export(
        &mut self,
        file: &str,
        export: &ExportedSymbolSig,
    ) -> CompactExport {
        let file = self.intern_file(file);
        let sym = self.intern_sym(&export.symbol);
        let kind_id = self.intern_kind(&export.kind);
        let (sig_off, sig_len) = self.push_raw(&export.signature);
        let (hash_off, hash_len) = self.push_raw(&export.sig_hash);
        CompactExport {
            file,
            sym,
            kind_id,
            sig_off,
            sig_len,
            hash_off,
            hash_len,
            line: csr_u32(export.line, "export line"),
        }
    }

    pub(crate) fn push_raw(&mut self, s: &str) -> (u32, u32) {
        let start = self.arena.text.len();
        let end = start
            .checked_add(s.len())
            .unwrap_or_else(|| panic!("CSR string arena length overflow: {start}+{}", s.len()));
        assert!(
            end <= u32::MAX as usize,
            "CSR string arena exceeds u32 capacity: {end} bytes"
        );
        let off = csr_u32(start, "string arena offset");
        let len = csr_u32(s.len(), "string value length");
        self.arena.text.push_str(s);
        (off, len)
    }

    pub(crate) fn intern_file(&mut self, raw_path: &str) -> u32 {
        let norm = norm_rel_path_cow(raw_path);
        if let Some(&id) = self.arena.file_index.get(norm.as_ref()) {
            return id;
        }
        let id = csr_u32(self.arena.files.len(), "file id");
        let span = self.push_raw(&norm);
        self.arena.files.push(span);
        self.arena.file_index.insert(norm.into_owned(), id);
        id
    }

    pub(crate) fn intern_tail(&mut self, tail: &str) -> u32 {
        if let Some(&id) = self.arena.tail_index.get(tail) {
            return id;
        }
        let id = csr_u32(self.arena.tails.len(), "symbol tail id");
        let span = self.push_raw(tail);
        self.arena.tails.push(span);
        self.arena.tail_index.insert(tail.to_string(), id);
        id
    }

    pub(crate) fn intern_sym(&mut self, sym: &str) -> u32 {
        if let Some(&id) = self.sym_index.get(sym) {
            return id;
        }
        let tail_key = symbol_tail_name(sym);
        let tail_id = self.intern_tail(tail_key);
        let id = csr_u32(self.arena.syms.len(), "symbol id");
        let (full_off, full_len) = self.push_raw(sym);
        self.arena.syms.push(SymEntry {
            full_off,
            full_len,
            tail_id,
        });
        self.sym_index.insert(sym.to_string(), id);
        id
    }

    pub(crate) fn intern_detail(&mut self, detail: &str) -> u32 {
        if let Some(&id) = self.detail_index.get(detail) {
            return id;
        }
        let id = csr_u32(self.arena.details.len(), "detail id");
        let span = self.push_raw(detail);
        self.arena.details.push(span);
        self.detail_index.insert(detail.to_string(), id);
        id
    }

    pub(crate) fn intern_kind(&mut self, kind: &str) -> u32 {
        if let Some(&id) = self.kind_index.get(kind) {
            return id;
        }
        let id = csr_u32(self.arena.kinds.len(), "kind id");
        let span = self.push_raw(kind);
        self.arena.kinds.push(span);
        self.kind_index.insert(kind.to_string(), id);
        id
    }
}

/// Compact CSR (Compressed Sparse Row) call & export graph built over interned `u32` IDs.
/// Eliminates per-edge `String` heap bloat and turns reverse caller lookups into `O(1)` slice indexing.
#[derive(Debug, Default, Clone)]
pub struct CsrSemanticGraph {
    /// Derived during construction, never serialized.
    pub has_implementations: bool,
    pub arena: StringArena,
    pub edges: Box<[CompactEdge]>,
    pub exports: Box<[CompactExport]>,
    pub rev_tail_offsets: Box<[u32]>,
    pub rev_tail_edge_ids: Box<[u32]>,
    pub rev_file_offsets: Box<[u32]>,
    pub rev_file_edge_ids: Box<[u32]>,
    pub rev_export_tail_offsets: Box<[u32]>,
    pub rev_export_ids: Box<[u32]>,
}

fn reverse_index<T>(
    items: &[T],
    bucket_count: usize,
    bucket: impl Fn(&T) -> Option<u32>,
) -> (Box<[u32]>, Box<[u32]>) {
    // Each item contributes at most once, so this also bounds every prefix sum.
    csr_u32(items.len(), "reverse index length");
    let mut offsets = vec![0u32; bucket_count + 1];
    for key in items.iter().filter_map(&bucket) {
        offsets[key as usize] += 1;
    }
    for i in 1..offsets.len() {
        offsets[i] += offsets[i - 1];
    }

    // Fill each bucket backwards. Its end offset becomes its start offset,
    // preserving input order without another array of write positions.
    let mut ids = vec![0; offsets[bucket_count] as usize];
    for (id, item) in items.iter().enumerate().rev() {
        if let Some(key) = bucket(item) {
            let end = &mut offsets[key as usize];
            *end -= 1;
            ids[*end as usize] = id as u32;
        }
    }
    (offsets.into_boxed_slice(), ids.into_boxed_slice())
}

impl CsrSemanticGraph {
    pub fn from_snapshots<'a, I>(snapshots: I) -> Self
    where
        I: IntoIterator<Item = &'a SemanticIndexSnapshot>,
    {
        let snapshots: Vec<&SemanticIndexSnapshot> = snapshots.into_iter().collect();
        let edge_capacity: usize = snapshots.iter().map(|s| s.edges.len()).sum();
        let export_capacity: usize = snapshots.iter().map(|s| s.exports.len()).sum();
        // Most declaration names are distinct, while calls often share both
        // endpoints. Bound the initial reservation for highly repetitive graphs.
        let names = (export_capacity + edge_capacity / 2).min(4096);
        let mut arena = ArenaBuilder::with_capacity(names / 8, names, 32 * names);
        // Reserve detail id 0 for empty string.
        let _ = arena.intern_detail("");

        let mut edges = Vec::with_capacity(edge_capacity);
        let mut exports = Vec::with_capacity(export_capacity);
        let mut seen = EdgeSet::with_capacity_and_hasher(edge_capacity, Default::default());
        for snapshot in snapshots {
            edges.extend(
                snapshot
                    .edges
                    .iter()
                    .filter_map(|edge| arena.compact_edge(&edge.from_file, edge, &mut seen)),
            );
            exports.extend(
                snapshot
                    .exports
                    .iter()
                    .map(|export| arena.compact_export(&export.file, export)),
            );
        }
        Self::build_indices(arena.arena, edges, exports)
    }

    fn build_indices(
        arena: StringArena,
        edges: Vec<CompactEdge>,
        exports: Vec<CompactExport>,
    ) -> Self {
        let has_implementations = edges.iter().any(|e| e.kind() == EdgeKind::ImplementsTrait);
        let (rev_tail_offsets, rev_tail_edge_ids) = reverse_index(&edges, arena.tails.len(), |e| {
            (!arena.sym_str(e.to_sym).trim().is_empty()).then(|| arena.sym_tail_id(e.to_sym))
        });
        let (rev_file_offsets, rev_file_edge_ids) =
            reverse_index(&edges, arena.files.len(), |e| Some(e.to_file));
        let (rev_export_tail_offsets, rev_export_ids) =
            reverse_index(&exports, arena.tails.len(), |e| {
                Some(arena.sym_tail_id(e.sym))
            });

        Self {
            has_implementations,
            arena,
            edges: edges.into_boxed_slice(),
            exports: exports.into_boxed_slice(),
            rev_tail_offsets,
            rev_tail_edge_ids,
            rev_file_offsets,
            rev_file_edge_ids,
            rev_export_tail_offsets,
            rev_export_ids,
        }
    }

    #[inline]
    pub fn rev_tail_edges_by_name(&self, tail: &str) -> &[u32] {
        let Some(tid) = self.arena.lookup_tail_id(tail) else {
            return &[];
        };
        let start = self.rev_tail_offsets[tid as usize] as usize;
        let end = self.rev_tail_offsets[tid as usize + 1] as usize;
        &self.rev_tail_edge_ids[start..end]
    }
    pub fn exports_by_tail(&self, name: &str) -> impl Iterator<Item = &CompactExport> {
        self.arena
            .lookup_tail_id(name)
            .into_iter()
            .flat_map(|id| self.rev_export_ids_by_tail(id))
            .map(|&id| &self.exports[id as usize])
    }

    #[inline]
    pub(crate) fn rev_export_ids_by_tail(&self, tail: u32) -> &[u32] {
        let start = self.rev_export_tail_offsets[tail as usize] as usize;
        let end = self.rev_export_tail_offsets[tail as usize + 1] as usize;
        &self.rev_export_ids[start..end]
    }
    #[inline]
    pub fn rev_file_edges_by_name(&self, norm_file: &str) -> &[u32] {
        let Some(fid) = self.arena.lookup_file_id(norm_file) else {
            return &[];
        };
        self.rev_file_edges(fid)
    }

    pub(crate) fn rev_file_edges(&self, fid: u32) -> &[u32] {
        let start = self.rev_file_offsets[fid as usize] as usize;
        let end = self.rev_file_offsets[fid as usize + 1] as usize;
        &self.rev_file_edge_ids[start..end]
    }

    pub fn materialize_edge(&self, idx: usize) -> SemanticEdge {
        let e = self.edges[idx];
        self.arena.materialize_edge(e)
    }

    pub fn materialize_export(&self, exp: &CompactExport) -> ExportedSymbolSig {
        self.arena.materialize_export(exp)
    }

    pub fn to_snapshot(
        &self,
        worktree_id: String,
        lang: String,
        config_hash: String,
        tree_stamp: String,
    ) -> SemanticIndexSnapshot {
        SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id,
            lang,
            config_hash,
            tree_stamp,
            edges: (0..self.edges.len())
                .map(|i| self.materialize_edge(i))
                .collect(),
            exports: self
                .exports
                .iter()
                .map(|e| self.materialize_export(e))
                .collect(),
        }
    }

    /// Encodes the CSR graph to a self-verifying binary blob (`magic + version + tables + blake3`).
    pub fn encode(&self) -> Vec<u8> {
        encode_csr_parts(&self.arena, &self.edges, &self.exports)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut parts = CsrRecords::default();
        let blob = decode_csr_parts_into(raw, &mut parts)?;
        let mut arena = StringArena {
            text: blob.text.to_owned(),
            files: parts.files,
            tails: parts.tails,
            syms: parts.syms,
            details: parts.details,
            kinds: parts.kinds,
            ..Default::default()
        };
        for (i, &(o, l)) in arena.files.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.file_index.insert(s, i as u32);
        }
        for (i, &(o, l)) in arena.tails.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.tail_index.insert(s, i as u32);
        }
        Ok(Self::build_indices(arena, parts.edges, parts.exports))
    }
}

pub(crate) fn encode_csr_parts(
    arena: &StringArena,
    edges: &[CompactEdge],
    exports: &[CompactExport],
) -> Vec<u8> {
    let tables = [&arena.files, &arena.tails, &arena.details, &arena.kinds];
    let span_count: usize = tables.iter().map(|t| t.len()).sum();
    let mut out = Vec::with_capacity(
        72 + arena.text.len()
            + span_count * 8
            + arena.syms.len() * 12
            + edges.len() * 30
            + exports.len() * 32,
    );
    out.extend_from_slice(CSR_MAGIC);
    put_u32(&mut out, CSR_VERSION);
    put_bytes(&mut out, arena.text.as_bytes());
    for spans in tables {
        put_u32(&mut out, csr_u32(spans.len(), "span count"));
        for &(offset, len) in spans {
            put_u32(&mut out, offset);
            put_u32(&mut out, len);
        }
    }

    put_u32(&mut out, csr_u32(arena.syms.len(), "symbol count"));
    for s in &arena.syms {
        put_u32(&mut out, s.full_off);
        put_u32(&mut out, s.full_len);
        put_u32(&mut out, s.tail_id);
    }

    put_u32(&mut out, csr_u32(edges.len(), "edge count"));
    for e in edges.iter() {
        put_u32(&mut out, e.from_file);
        put_u32(&mut out, e.from_sym);
        put_u32(&mut out, e.to_file);
        put_u32(&mut out, e.to_sym);
        put_u32(&mut out, e.from_line);
        put_u32(&mut out, e.to_line);
        out.extend_from_slice(&e.kind_src.to_le_bytes());
        put_u32(&mut out, e.detail_id);
    }

    put_u32(&mut out, csr_u32(exports.len(), "export count"));
    for exp in exports.iter() {
        put_u32(&mut out, exp.file);
        put_u32(&mut out, exp.sym);
        put_u32(&mut out, exp.kind_id);
        put_u32(&mut out, exp.sig_off);
        put_u32(&mut out, exp.sig_len);
        put_u32(&mut out, exp.hash_off);
        put_u32(&mut out, exp.hash_len);
        put_u32(&mut out, exp.line);
    }

    let digest = blake3::hash(&out);
    out.extend_from_slice(digest.as_bytes());
    out
}

#[derive(Default)]
pub(crate) struct CsrRecords {
    pub(crate) files: Vec<(u32, u32)>,
    pub(crate) tails: Vec<(u32, u32)>,
    pub(crate) details: Vec<(u32, u32)>,
    pub(crate) kinds: Vec<(u32, u32)>,
    pub(crate) syms: Vec<SymEntry>,
    pub(crate) edges: Vec<CompactEdge>,
    pub(crate) exports: Vec<CompactExport>,
}

pub(crate) struct BorrowedCsrParts<'a> {
    pub(crate) text: &'a str,
    pub(crate) digest: [u8; 32],
}

impl<'a> BorrowedCsrParts<'a> {
    #[inline]
    pub(crate) fn slice(&self, off: u32, len: u32) -> &'a str {
        let start = off as usize;
        let end = start.saturating_add(len as usize);
        self.text.get(start..end).unwrap_or("")
    }
}

fn read_table<T>(
    input: &mut ByteReader<'_>,
    table: &str,
    rows: &mut Vec<T>,
    width: usize,
    decode: impl Fn(&mut ByteReader<'_>) -> Option<T>,
) -> Result<()> {
    let count = input
        .count(width)
        .with_context(|| format!("CSR {table} count exceeds blob size"))?;
    rows.clear();
    rows.reserve(count);
    for _ in 0..count {
        rows.push(decode(input).with_context(|| format!("CSR {table} is truncated"))?);
    }
    Ok(())
}

pub(crate) fn decode_csr_parts_into<'a>(
    raw: &'a [u8],
    scratch: &mut CsrRecords,
) -> Result<BorrowedCsrParts<'a>> {
    anyhow::ensure!(raw.len() >= 40, "CSR blob too short");
    let (body, checksum) = raw.split_at(raw.len() - 32);
    let computed = blake3::hash(body);
    anyhow::ensure!(
        computed.as_bytes() == checksum,
        "CSR blob blake3 checksum mismatch"
    );
    anyhow::ensure!(body.get(0..4) == Some(&CSR_MAGIC[..]), "bad CSR magic");
    let mut input = ByteReader(&body[4..]);
    anyhow::ensure!(input.u32() == Some(CSR_VERSION), "unsupported CSR version");
    let bytes = input.bytes().context("CSR truncated arena bytes")?;
    let text = std::str::from_utf8(bytes).context("CSR arena is not valid UTF-8")?;

    let span_ok = |off: u32, len: u32| {
        (off as usize)
            .checked_add(len as usize)
            .is_some_and(|end| text.get(off as usize..end).is_some())
    };
    for (table, spans) in [
        ("files", &mut scratch.files),
        ("tails", &mut scratch.tails),
        ("details", &mut scratch.details),
        ("kinds", &mut scratch.kinds),
    ] {
        read_table(&mut input, table, spans, 8, |r| Some((r.u32()?, r.u32()?)))?;
        for (i, &(o, l)) in spans.iter().enumerate() {
            anyhow::ensure!(span_ok(o, l), "CSR {table}[{i}] span is outside the arena");
        }
    }
    read_table(&mut input, "syms", &mut scratch.syms, 12, |r| {
        Some(SymEntry {
            full_off: r.u32()?,
            full_len: r.u32()?,
            tail_id: r.u32()?,
        })
    })?;
    for (i, s) in scratch.syms.iter().enumerate() {
        anyhow::ensure!(
            span_ok(s.full_off, s.full_len),
            "CSR syms[{i}] span is outside the arena"
        );
        anyhow::ensure!(
            (s.tail_id as usize) < scratch.tails.len(),
            "CSR syms[{i}] tail_id out of range"
        );
    }
    read_table(&mut input, "edges", &mut scratch.edges, 30, |r| {
        Some(CompactEdge {
            from_file: r.u32()?,
            from_sym: r.u32()?,
            to_file: r.u32()?,
            to_sym: r.u32()?,
            from_line: r.u32()?,
            to_line: r.u32()?,
            kind_src: u16::from_le_bytes(r.array()?),
            detail_id: r.u32()?,
        })
    })?;
    for (i, e) in scratch.edges.iter().enumerate() {
        let [kind, source] = e.kind_src.to_be_bytes();
        anyhow::ensure!(
            (kind as usize) < EdgeKind::BY_CODE.len()
                && (source as usize) < EdgeSource::BY_CODE.len(),
            "CSR edges[{i}] unknown kind {kind} or source {source}"
        );
        anyhow::ensure!(
            (e.from_file as usize) < scratch.files.len()
                && (e.to_file as usize) < scratch.files.len(),
            "CSR edges[{i}] file id out of range"
        );
        anyhow::ensure!(
            (e.from_sym as usize) < scratch.syms.len() && (e.to_sym as usize) < scratch.syms.len(),
            "CSR edges[{i}] symbol id out of range"
        );
        anyhow::ensure!(
            (e.detail_id as usize) < scratch.details.len(),
            "CSR edges[{i}] detail id out of range"
        );
    }
    read_table(&mut input, "exports", &mut scratch.exports, 32, |r| {
        Some(CompactExport {
            file: r.u32()?,
            sym: r.u32()?,
            kind_id: r.u32()?,
            sig_off: r.u32()?,
            sig_len: r.u32()?,
            hash_off: r.u32()?,
            hash_len: r.u32()?,
            line: r.u32()?,
        })
    })?;
    anyhow::ensure!(input.0.is_empty(), "CSR has trailing bytes after exports");
    for (i, x) in scratch.exports.iter().enumerate() {
        anyhow::ensure!(
            (x.file as usize) < scratch.files.len()
                && (x.sym as usize) < scratch.syms.len()
                && (x.kind_id as usize) < scratch.kinds.len(),
            "CSR exports[{i}] id out of range"
        );
        anyhow::ensure!(
            span_ok(x.sig_off, x.sig_len) && span_ok(x.hash_off, x.hash_len),
            "CSR exports[{i}] span is outside the arena"
        );
    }

    Ok(BorrowedCsrParts {
        text,
        digest: *computed.as_bytes(),
    })
}

pub use crate::segmented_csr::{
    EncodedSegment, SegmentedDeltaPlan, SegmentedGraphBuilder, SegmentedSemanticGraph,
};

/// Returns the current process peak resident set size (RSS) in bytes when supported by the OS.
pub fn current_peak_rss_bytes() -> u64 {
    #[cfg(unix)]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: `usage` points to valid zero-initialized `libc::rusage` memory.
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
        if rc != 0 {
            return 0;
        }
        // SAFETY: `getrusage` returned 0 and initialized `usage`.
        let ru = unsafe { usage.assume_init() };
        let maxrss = ru.ru_maxrss.max(0) as u64;
        #[cfg(target_os = "macos")]
        {
            maxrss
        }
        #[cfg(not(target_os = "macos"))]
        {
            maxrss.saturating_mul(1024)
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) };
        if ok != 0 {
            pmc.PeakWorkingSetSize as u64
        } else {
            0
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        0
    }
}

/// Returns the current process live resident set size (RSS) in bytes when supported by the OS.
pub fn current_live_rss_bytes() -> u64 {
    process_rss_bytes(std::process::id()).unwrap_or(0)
}

/// Queries live resident set size (RSS) in bytes for a local OS process `pid`.
pub fn process_rss_bytes(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    unsafe {
        let mut info: libc::proc_taskinfo = std::mem::zeroed();
        let size = std::mem::size_of_val(&info) as libc::c_int;
        let read = libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo).cast(),
            size,
        );
        (read == size).then_some(info.pti_resident_size)
    }
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
        let pages = raw.split_whitespace().nth(1)?.parse::<u64>().ok()?;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        (page_size > 0).then(|| pages.saturating_mul(page_size as u64))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        };
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if pid == std::process::id() {
                let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
                return (ok != 0).then_some(pmc.WorkingSetSize as u64);
            }
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
            if h.is_null() {
                return None;
            }
            let ok = K32GetProcessMemoryInfo(h, &mut pmc, pmc.cb);
            let _ = CloseHandle(h);
            (ok != 0).then_some(pmc.WorkingSetSize as u64)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}

/// Safe RAII read-only memory mapping (`MAP_PRIVATE` on Unix, heap buffer fallback elsewhere).
pub struct ReadOnlyMmap {
    #[cfg(unix)]
    ptr: *mut libc::c_void,
    #[cfg(unix)]
    len: usize,
    #[cfg(not(unix))]
    bytes: Vec<u8>,
}

// SAFETY: Mapping is immutable (`PROT_READ | MAP_PRIVATE`) and never aliased mutably.
unsafe impl Send for ReadOnlyMmap {}
unsafe impl Sync for ReadOnlyMmap {}

impl ReadOnlyMmap {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = std::fs::File::open(path)
                .with_context(|| format!("failed to open '{}' for mmap", path.display()))?;
            let len = usize::try_from(file.metadata()?.len())
                .context("file size exceeds address space")?;
            if len == 0 {
                return Ok(Self {
                    ptr: std::ptr::null_mut(),
                    len: 0,
                });
            }
            // SAFETY: Valid open read-only fd, non-zero length, PROT_READ | MAP_PRIVATE.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("mmap failed for '{}'", path.display()));
            }
            Ok(Self { ptr, len })
        }
        #[cfg(not(unix))]
        {
            let bytes = std::fs::read(path)
                .with_context(|| format!("failed to read '{}'", path.display()))?;
            Ok(Self { bytes })
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(unix)]
        {
            if self.len == 0 || self.ptr.is_null() {
                &[]
            } else {
                // SAFETY: `ptr` points to `len` readable bytes valid until `Drop::munmap`.
                unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) }
            }
        }
        #[cfg(not(unix))]
        {
            &self.bytes
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(unix)]
impl Drop for ReadOnlyMmap {
    fn drop(&mut self) {
        if self.len > 0 && !self.ptr.is_null() {
            // SAFETY: Matches successful `libc::mmap` in `ReadOnlyMmap::open`.
            unsafe {
                let _ = libc::munmap(self.ptr, self.len);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_semantic;

    #[cfg(target_pointer_width = "64")]
    #[test]
    #[should_panic(expected = "CSR test exceeds u32 capacity")]
    fn csr_rejects_u32_overflow_before_corrupting_offsets() {
        let _ = csr_u32(u32::MAX as usize + 1, "test");
    }

    #[test]
    fn csr_roundtrip_encode_decode_and_reverse_lookup() {
        let mut snap = SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: "wt1".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "tree".into(),
            edges: vec![SemanticEdge::new(
                ("./src\\app.rs", "main", 12),
                ("src/lib.rs", "crate::calc::add", 3),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "direct",
            )],
            exports: vec![ExportedSymbolSig {
                file: "src/lib.rs".into(),
                symbol: "add".into(),
                kind: "fn".into(),
                signature: "pub fn add(a: i32, b: i32) -> i32".into(),
                sig_hash: "deadbeef".into(),
                line: 3,
            }],
        };

        let reference = SemanticEdge {
            kind: EdgeKind::References,
            ..snap.edges[0].clone()
        };
        snap.edges.push(reference);
        let csr = CsrSemanticGraph::from_snapshots([&snap, &snap]);
        assert_eq!(csr.rev_tail_edges_by_name("add"), &[0, 1]);
        let add_tail = csr.arena.lookup_tail_id("add").unwrap();
        assert_eq!(csr.rev_export_ids_by_tail(add_tail), &[0, 1]);
        assert_eq!(csr.exports_by_tail("add").count(), 2);
        assert!(csr.exports_by_tail("absent").next().is_none());
        assert_eq!(csr.rev_file_edges_by_name("src/lib.rs"), &[0, 1]);
        let blob = csr.encode();
        let decoded = CsrSemanticGraph::decode(&blob).unwrap();
        assert_eq!(decoded.rev_tail_edges_by_name("add"), &[0, 1]);
        assert_eq!(decoded.rev_export_ids_by_tail(add_tail), &[0, 1]);
        let mat = decoded.materialize_edge(0);
        assert_eq!(mat.from_file, "src/app.rs");
        assert_eq!(mat.to_symbol, "crate::calc::add");
        assert_eq!(mat.kind, EdgeKind::Calls);
        assert_eq!(decoded.materialize_edge(1).kind, EdgeKind::References);
    }

    #[test]
    fn csr_roundtrips_details_beyond_u16_capacity() {
        let boundary = u16::MAX as usize;
        let snapshot = SemanticIndexSnapshot {
            edges: (0..=boundary + 1)
                .map(|i| {
                    SemanticEdge::new(
                        ("src/impl.rs", "module::method", i + 1),
                        ("src/lib.rs", "module::target", 1),
                        EdgeKind::References,
                        EdgeSource::Scip,
                        format!("scip:detail-{i}"),
                    )
                })
                .collect(),
            ..test_semantic::rust_snapshot("tree")
        };

        let csr = CsrSemanticGraph::from_snapshots([&snapshot]);
        let decoded = CsrSemanticGraph::decode(&csr.encode()).unwrap();
        assert_eq!(decoded.edges.len(), snapshot.edges.len());
        for i in [0, boundary - 1, boundary, boundary + 1] {
            assert_eq!(decoded.materialize_edge(i), snapshot.edges[i]);
        }
    }

    #[test]
    fn csr_decode_rejects_corrupted_blob() {
        let snap = SemanticIndexSnapshot {
            edges: vec![SemanticEdge::new(
                ("src/app.rs", "main", 9),
                ("src/lib.rs", "crate::calc::run", 3),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "direct",
            )],
            exports: vec![ExportedSymbolSig {
                file: "src/lib.rs".into(),
                symbol: "run".into(),
                kind: "fn".into(),
                signature: "pub fn run()".into(),
                sig_hash: "h1".into(),
                line: 3,
            }],
            ..test_semantic::rust_snapshot("t1")
        };
        let csr = CsrSemanticGraph::from_snapshots([&snap]);
        let blob = csr.encode();
        let loaded = CsrSemanticGraph::decode(&blob).unwrap();
        assert_eq!(loaded.edges.len(), 1);
        assert_eq!(loaded.materialize_edge(0), snap.edges[0]);

        let mut bad = blob;
        bad[10] ^= 0xFF;
        assert!(CsrSemanticGraph::decode(&bad).is_err());
    }

    fn sample_graph() -> CsrSemanticGraph {
        let edge =
            |from_file: &str, from_symbol: &str, to_file: &str, to_symbol: &str, detail: &str| {
                SemanticEdge::new(
                    (from_file, from_symbol, 4),
                    (to_file, to_symbol, 8),
                    EdgeKind::Calls,
                    EdgeSource::SyntaxInferred,
                    detail,
                )
            };
        let snap = SemanticIndexSnapshot {
            edges: vec![
                edge("src/a.rs", "main", "src/b.rs", "crate::b::run", "direct"),
                edge(
                    "src/b.rs",
                    "crate::b::run",
                    "src/c.rs",
                    "crate::c::变量",
                    "详情: héllo",
                ),
                edge(
                    "src/c.rs",
                    "crate::c::变量",
                    "src/b.rs",
                    "crate::b::run",
                    "",
                ),
            ],
            exports: vec![ExportedSymbolSig {
                file: "src/c.rs".into(),
                symbol: "crate::c::变量".into(),
                kind: "fn".into(),
                signature: "pub fn 变量() -> &'static str".into(),
                sig_hash: "ünï".into(),
                line: 1,
            }],
            ..test_semantic::rust_snapshot("t")
        };
        CsrSemanticGraph::from_snapshots([&snap])
    }

    fn snapshot_of(g: &CsrSemanticGraph) -> SemanticIndexSnapshot {
        g.to_snapshot("wt".into(), "rust".into(), "cfg".into(), "t".into())
    }

    #[test]
    fn csr_decode_preserves_snapshot_and_reverse_indices_with_non_ascii() {
        let g = sample_graph();
        let d = CsrSemanticGraph::decode(&g.encode()).unwrap();
        let (ds, gs) = (snapshot_of(&d), snapshot_of(&g));
        assert_eq!(ds.edges, gs.edges);
        assert_eq!(ds.exports, gs.exports);
        assert_eq!(ds.edges.len(), 3);
        for tail in ["run", "变量", "main"] {
            assert_eq!(
                d.rev_tail_edges_by_name(tail),
                g.rev_tail_edges_by_name(tail)
            );
        }
        for file in ["src/a.rs", "src/b.rs", "src/c.rs"] {
            assert_eq!(
                d.rev_file_edges_by_name(file),
                g.rev_file_edges_by_name(file)
            );
        }
        assert!(!d.rev_tail_edges_by_name("变量").is_empty());
        assert!(!d.rev_file_edges_by_name("src/b.rs").is_empty());
    }

    #[test]
    fn csr_decode_rejects_out_of_range_ids_and_bad_spans() {
        let mut g = sample_graph();
        g.edges[0].to_sym = 9999;
        assert!(CsrSemanticGraph::decode(&g.encode()).is_err());

        let mut g = sample_graph();
        g.edges[0].to_file = 9999;
        assert!(CsrSemanticGraph::decode(&g.encode()).is_err());

        let mut g = sample_graph();
        g.arena.syms[0].full_off = g.arena.text.len() as u32;
        g.arena.syms[0].full_len = 5;
        assert!(CsrSemanticGraph::decode(&g.encode()).is_err());

        let mut g = sample_graph();
        let multibyte = g.arena.text.find('变').unwrap() as u32;
        g.arena.files[0] = (multibyte + 1, 2);
        assert!(CsrSemanticGraph::decode(&g.encode()).is_err());
    }

    #[test]
    fn csr_rejects_unknown_edge_codes_instead_of_inventing_a_reference() {
        let mut graph = sample_graph();
        // Persisted source codes 5 and 6 must remain distinct across a round trip.
        for (code, source) in [(5, EdgeSource::GitCoChange), (6, EdgeSource::SvnCoChange)] {
            graph.edges[0].kind_src = code;
            let decoded = CsrSemanticGraph::decode(&graph.encode()).unwrap();
            assert_eq!(decoded.edges[0].source(), source);
        }
        let invalid_sources = 7..=0xff;
        let invalid_kinds = (6..=0xff).map(|kind| kind << 8);
        for bits in invalid_sources.chain(invalid_kinds).chain([0xffff]) {
            graph.edges[0].kind_src = bits;
            let blob = graph.encode();
            let error = CsrSemanticGraph::decode(&blob).unwrap_err();
            assert!(error.to_string().contains("edges[0]"), "{error:#}");
        }
    }

    #[test]
    fn csr_decode_rejects_huge_count_without_allocating() {
        let mut g = sample_graph();
        g.exports = Box::new([]);
        let blob = g.encode();
        let mut body = blob[..blob.len() - 32].to_vec();
        let n = body.len();
        assert_eq!(&body[n - 4..], &0u32.to_le_bytes());
        body[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
        let digest = blake3::hash(&body);
        body.extend_from_slice(digest.as_bytes());
        let err = CsrSemanticGraph::decode(&body).unwrap_err();
        assert!(format!("{err:#}").contains("exceeds blob size"), "{err:#}");
    }

    #[test]
    fn csr_lookup_of_unknown_file_or_tail_is_empty() {
        let g = CsrSemanticGraph::decode(&sample_graph().encode()).unwrap();
        assert!(g.rev_file_edges_by_name("src/none.rs").is_empty());
        assert!(g.rev_tail_edges_by_name("none").is_empty());
    }
}
