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

#[inline]
pub fn norm_rel_path(path: &str) -> String {
    normalized_path(path).into_owned()
}

pub(crate) fn normalized_path(path: &str) -> Cow<'_, str> {
    if path.contains('\\') {
        let mut path = path.replace('\\', "/");
        let prefix_len = path.len() - path.trim_start_matches("./").len();
        path.drain(..prefix_len);
        Cow::Owned(path)
    } else {
        Cow::Borrowed(path.trim_start_matches("./"))
    }
}

#[inline]
fn encode_kind(kind: EdgeKind) -> u8 {
    match kind {
        EdgeKind::Calls => 0,
        EdgeKind::References => 1,
        EdgeKind::ImplementsTrait => 2,
        EdgeKind::Imports => 3,
        EdgeKind::ReExports => 4,
        EdgeKind::TypeRef => 5,
    }
}

#[inline]
fn decode_kind(code: u8) -> EdgeKind {
    match code {
        0 => EdgeKind::Calls,
        1 => EdgeKind::References,
        2 => EdgeKind::ImplementsTrait,
        3 => EdgeKind::Imports,
        4 => EdgeKind::ReExports,
        5 => EdgeKind::TypeRef,
        _ => EdgeKind::References,
    }
}

#[inline]
fn encode_source(source: EdgeSource) -> u8 {
    match source {
        EdgeSource::Scip => 0,
        EdgeSource::RustAnalyzer => 1,
        EdgeSource::TypeScriptCompiler => 2,
        EdgeSource::SyntaxInferred => 3,
        EdgeSource::DynamicCandidate => 4,
        EdgeSource::GitCoChange => 5,
    }
}

#[inline]
fn decode_source(code: u8) -> EdgeSource {
    match code {
        0 => EdgeSource::Scip,
        1 => EdgeSource::RustAnalyzer,
        2 => EdgeSource::TypeScriptCompiler,
        3 => EdgeSource::SyntaxInferred,
        4 => EdgeSource::DynamicCandidate,
        5 => EdgeSource::GitCoChange,
        _ => EdgeSource::SyntaxInferred,
    }
}

#[inline]
pub fn pack_kind_source(kind: EdgeKind, source: EdgeSource) -> u16 {
    ((encode_kind(kind) as u16) << 8) | (encode_source(source) as u16)
}

#[inline]
pub fn unpack_kind_source(bits: u16) -> (EdgeKind, EdgeSource) {
    (
        decode_kind((bits >> 8) as u8),
        decode_source((bits & 0xff) as u8),
    )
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
    pub kind_src: u16,
    pub detail_id: u32,
}

impl CompactEdge {
    #[inline]
    pub fn kind(&self) -> EdgeKind {
        unpack_kind_source(self.kind_src).0
    }

    #[inline]
    pub fn source(&self) -> EdgeSource {
        unpack_kind_source(self.kind_src).1
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    text: String,
    pub files: Vec<(u32, u32)>,
    pub syms: Vec<SymEntry>,
    pub tails: Vec<(u32, u32)>,
    pub details: Vec<(u32, u32)>,
    pub kinds: Vec<(u32, u32)>,
    pub(crate) file_index: HashMap<String, u32>,
    pub(crate) tail_index: HashMap<String, u32>,
}

impl StringArena {
    /// Expand normalized directory paths, retaining exact file lookups for ordinary requests.
    pub fn files_in_scope<'a>(&'a self, paths: &HashSet<&str>) -> Vec<&'a str> {
        let mut files = Vec::new();
        let mut directories = HashSet::new();
        for &path in paths {
            if !path.is_empty()
                && let Some(id) = self.lookup_file_id(path)
            {
                files.push(self.file_str(id));
            } else {
                directories.insert(path);
            }
        }
        if !directories.is_empty() {
            files.extend(self.file_index.keys().map(String::as_str).filter(|file| {
                !paths.contains(*file)
                    && file
                        .match_indices('/')
                        .any(|(i, _)| directories.contains(&file[..i]))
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

#[derive(Debug)]
pub(crate) struct ArenaBuilder {
    pub(crate) arena: StringArena,
    sym_index: HashMap<String, u32>,
    detail_index: HashMap<String, u32>,
    kind_index: HashMap<String, u32>,
}

impl ArenaBuilder {
    pub(crate) fn new() -> Self {
        Self {
            arena: StringArena::default(),
            sym_index: HashMap::new(),
            detail_index: HashMap::new(),
            kind_index: HashMap::new(),
        }
    }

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

    pub(crate) fn push_raw(&mut self, s: &str) -> (u32, u32) {
        let off = self.arena.text.len() as u32;
        self.arena.text.push_str(s);
        (off, s.len() as u32)
    }

    pub(crate) fn intern_file(&mut self, raw_path: &str) -> u32 {
        let norm = normalized_path(raw_path);
        if let Some(&id) = self.arena.file_index.get(norm.as_ref()) {
            return id;
        }
        let id = self.arena.files.len() as u32;
        let span = self.push_raw(&norm);
        self.arena.files.push(span);
        self.arena.file_index.insert(norm.into_owned(), id);
        id
    }

    pub(crate) fn intern_tail(&mut self, tail: &str) -> u32 {
        if let Some(&id) = self.arena.tail_index.get(tail) {
            return id;
        }
        let id = self.arena.tails.len() as u32;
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
        let id = self.arena.syms.len() as u32;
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
        let id = self.arena.details.len() as u32;
        let span = self.push_raw(detail);
        self.arena.details.push(span);
        self.detail_index.insert(detail.to_string(), id);
        id
    }

    pub(crate) fn intern_kind(&mut self, kind: &str) -> u32 {
        if let Some(&id) = self.kind_index.get(kind) {
            return id;
        }
        let id = self.arena.kinds.len() as u32;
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
    pub arena: StringArena,
    pub edges: Box<[CompactEdge]>,
    pub exports: Box<[CompactExport]>,
    pub rev_tail_offsets: Box<[u32]>,
    pub rev_tail_edge_ids: Box<[u32]>,
    pub rev_file_offsets: Box<[u32]>,
    pub rev_file_edge_ids: Box<[u32]>,
}

impl CsrSemanticGraph {
    pub fn from_snapshots<'a, I>(snapshots: I) -> Self
    where
        I: IntoIterator<Item = &'a SemanticIndexSnapshot>,
    {
        let snapshots: Vec<&SemanticIndexSnapshot> = snapshots.into_iter().collect();
        let edge_capacity = snapshots.iter().map(|s| s.edges.len()).sum();
        let export_capacity = snapshots.iter().map(|s| s.exports.len()).sum();
        let mut arena = ArenaBuilder::new();
        // Reserve detail id 0 for empty string.
        let _ = arena.intern_detail("");

        let mut edges = Vec::with_capacity(edge_capacity);
        let mut exports = Vec::with_capacity(export_capacity);
        let mut seen_edges: HashSet<_, EdgeIdBuildHasher> =
            HashSet::with_capacity_and_hasher(edge_capacity, EdgeIdBuildHasher::default());

        for snap in snapshots {
            for e in &snap.edges {
                let from_file = arena.intern_file(&e.from_file);
                let from_sym = arena.intern_sym(&e.from_symbol);
                let to_file = arena.intern_file(&e.to_file);
                let to_sym = arena.intern_sym(&e.to_symbol);
                let from_line = e.from_line.min(u32::MAX as usize) as u32;
                let kind_src = pack_kind_source(e.kind, e.source);
                if !seen_edges.insert((from_file, from_sym, from_line, to_file, to_sym, kind_src)) {
                    continue;
                }
                let detail_id = arena.intern_detail(&e.detail);
                edges.push(CompactEdge {
                    from_file,
                    from_sym,
                    to_file,
                    to_sym,
                    from_line,
                    to_line: e.to_line.min(u32::MAX as usize) as u32,
                    kind_src,
                    detail_id,
                });
            }
            for exp in &snap.exports {
                let file = arena.intern_file(&exp.file);
                let sym = arena.intern_sym(&exp.symbol);
                let kind_id = arena.intern_kind(&exp.kind);
                let (sig_off, sig_len) = arena.push_raw(&exp.signature);
                let (hash_off, hash_len) = arena.push_raw(&exp.sig_hash);
                exports.push(CompactExport {
                    file,
                    sym,
                    kind_id,
                    sig_off,
                    sig_len,
                    hash_off,
                    hash_len,
                    line: exp.line.min(u32::MAX as usize) as u32,
                });
            }
        }

        Self::build_indices(arena.arena, edges, exports)
    }

    fn build_indices(
        arena: StringArena,
        edges: Vec<CompactEdge>,
        exports: Vec<CompactExport>,
    ) -> Self {
        let num_tails = arena.tails.len();
        let num_files = arena.files.len();

        let mut tail_counts = vec![0u32; num_tails];
        let mut file_counts = vec![0u32; num_files];
        for e in &edges {
            let tid = arena.sym_tail_id(e.to_sym) as usize;
            if tid < num_tails && !arena.sym_str(e.to_sym).trim().is_empty() {
                tail_counts[tid] += 1;
            }
            let fid = e.to_file as usize;
            if fid < num_files {
                file_counts[fid] += 1;
            }
        }

        let mut rev_tail_offsets = Vec::with_capacity(num_tails + 1);
        let mut acc = 0u32;
        rev_tail_offsets.push(0);
        for &c in &tail_counts {
            acc += c;
            rev_tail_offsets.push(acc);
        }
        let mut rev_tail_edge_ids = vec![0u32; acc as usize];
        let mut tail_cursor = rev_tail_offsets[..num_tails].to_vec();

        let mut rev_file_offsets = Vec::with_capacity(num_files + 1);
        let mut file_acc = 0u32;
        rev_file_offsets.push(0);
        for &c in &file_counts {
            file_acc += c;
            rev_file_offsets.push(file_acc);
        }
        let mut rev_file_edge_ids = vec![0u32; file_acc as usize];
        let mut file_cursor = rev_file_offsets[..num_files].to_vec();

        for (idx, e) in edges.iter().enumerate() {
            let tid = arena.sym_tail_id(e.to_sym) as usize;
            if tid < num_tails && !arena.sym_str(e.to_sym).trim().is_empty() {
                let pos = tail_cursor[tid] as usize;
                rev_tail_edge_ids[pos] = idx as u32;
                tail_cursor[tid] += 1;
            }
            let fid = e.to_file as usize;
            if fid < num_files {
                let pos = file_cursor[fid] as usize;
                rev_file_edge_ids[pos] = idx as u32;
                file_cursor[fid] += 1;
            }
        }

        Self {
            arena,
            edges: edges.into_boxed_slice(),
            exports: exports.into_boxed_slice(),
            rev_tail_offsets: rev_tail_offsets.into_boxed_slice(),
            rev_tail_edge_ids: rev_tail_edge_ids.into_boxed_slice(),
            rev_file_offsets: rev_file_offsets.into_boxed_slice(),
            rev_file_edge_ids: rev_file_edge_ids.into_boxed_slice(),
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

    #[inline]
    pub fn rev_file_edges_by_name(&self, norm_file: &str) -> &[u32] {
        let Some(fid) = self.arena.lookup_file_id(norm_file) else {
            return &[];
        };
        let start = self.rev_file_offsets[fid as usize] as usize;
        let end = self.rev_file_offsets[fid as usize + 1] as usize;
        &self.rev_file_edge_ids[start..end]
    }

    pub fn materialize_edge(&self, idx: usize) -> SemanticEdge {
        let e = self.edges[idx];
        let (kind, source) = unpack_kind_source(e.kind_src);
        SemanticEdge {
            from_file: self.arena.file_str(e.from_file).to_string(),
            from_symbol: self.arena.sym_str(e.from_sym).to_string(),
            from_line: e.from_line as usize,
            to_file: self.arena.file_str(e.to_file).to_string(),
            to_symbol: self.arena.sym_str(e.to_sym).to_string(),
            to_line: e.to_line as usize,
            kind,
            source,
            detail: self.arena.detail_str(e.detail_id).to_string(),
        }
    }

    pub fn materialize_export(&self, exp: &CompactExport) -> ExportedSymbolSig {
        ExportedSymbolSig {
            file: self.arena.file_str(exp.file).to_string(),
            symbol: self.arena.sym_str(exp.sym).to_string(),
            kind: self.arena.kind_str(exp.kind_id).to_string(),
            signature: self.arena.slice(exp.sig_off, exp.sig_len).to_string(),
            sig_hash: self.arena.slice(exp.hash_off, exp.hash_len).to_string(),
            line: exp.line as usize,
        }
    }

    pub fn to_snapshot(
        &self,
        worktree_id: String,
        lang: String,
        config_hash: String,
        tree_stamp: String,
    ) -> SemanticIndexSnapshot {
        SemanticIndexSnapshot {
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
        let (mut arena, edges, exports) = decode_csr_parts(raw)?;
        for (i, &(o, l)) in arena.files.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.file_index.insert(s, i as u32);
        }
        for (i, &(o, l)) in arena.tails.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.tail_index.insert(s, i as u32);
        }
        Ok(Self::build_indices(arena, edges, exports))
    }
}

pub(crate) fn encode_csr_parts(
    arena: &StringArena,
    edges: &[CompactEdge],
    exports: &[CompactExport],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + arena.text.len() + edges.len() * 30 + exports.len() * 32);
    let push_u32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_le_bytes());
    let push_u16 = |buf: &mut Vec<u8>, v: u16| buf.extend_from_slice(&v.to_le_bytes());
    let push_spans = |buf: &mut Vec<u8>, spans: &[(u32, u32)]| {
        push_u32(buf, spans.len() as u32);
        for &(o, l) in spans {
            push_u32(buf, o);
            push_u32(buf, l);
        }
    };

    out.extend_from_slice(CSR_MAGIC);
    push_u32(&mut out, CSR_VERSION);
    push_u32(&mut out, arena.text.len() as u32);
    out.extend_from_slice(arena.text.as_bytes());
    push_spans(&mut out, &arena.files);
    push_spans(&mut out, &arena.tails);
    push_spans(&mut out, &arena.details);
    push_spans(&mut out, &arena.kinds);

    push_u32(&mut out, arena.syms.len() as u32);
    for s in &arena.syms {
        push_u32(&mut out, s.full_off);
        push_u32(&mut out, s.full_len);
        push_u32(&mut out, s.tail_id);
    }

    push_u32(&mut out, edges.len() as u32);
    for e in edges.iter() {
        push_u32(&mut out, e.from_file);
        push_u32(&mut out, e.from_sym);
        push_u32(&mut out, e.to_file);
        push_u32(&mut out, e.to_sym);
        push_u32(&mut out, e.from_line);
        push_u32(&mut out, e.to_line);
        push_u16(&mut out, e.kind_src);
        push_u32(&mut out, e.detail_id);
    }

    push_u32(&mut out, exports.len() as u32);
    for exp in exports.iter() {
        push_u32(&mut out, exp.file);
        push_u32(&mut out, exp.sym);
        push_u32(&mut out, exp.kind_id);
        push_u32(&mut out, exp.sig_off);
        push_u32(&mut out, exp.sig_len);
        push_u32(&mut out, exp.hash_off);
        push_u32(&mut out, exp.hash_len);
        push_u32(&mut out, exp.line);
    }

    let digest = blake3::hash(&out);
    out.extend_from_slice(digest.as_bytes());
    out
}

pub(crate) fn decode_csr_parts(
    raw: &[u8],
) -> Result<(StringArena, Vec<CompactEdge>, Vec<CompactExport>)> {
    anyhow::ensure!(raw.len() >= 40, "CSR blob too short");
    let (body, checksum) = raw.split_at(raw.len() - 32);
    anyhow::ensure!(
        blake3::hash(body).as_bytes() == checksum,
        "CSR blob blake3 checksum mismatch"
    );
    anyhow::ensure!(body.get(0..4) == Some(&CSR_MAGIC[..]), "bad CSR magic");
    let mut pos = 4usize;
    let read_u32 = |pos: &mut usize| -> Result<u32> {
        let end = pos.checked_add(4).context("CSR u32 overflow")?;
        let slice = body.get(*pos..end).context("CSR truncated u32")?;
        *pos = end;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    };
    let read_u16 = |pos: &mut usize| -> Result<u16> {
        let end = pos.checked_add(2).context("CSR u16 overflow")?;
        let slice = body.get(*pos..end).context("CSR truncated u16")?;
        *pos = end;
        Ok(u16::from_le_bytes(slice.try_into().unwrap()))
    };
    let check_count = |pos: usize, n: usize, record: usize, table: &str| -> Result<()> {
        anyhow::ensure!(
            n.checked_mul(record)
                .is_some_and(|need| need <= body.len() - pos),
            "CSR {table} count {n} exceeds blob size"
        );
        Ok(())
    };
    let read_spans = |pos: &mut usize, table: &str| -> Result<Vec<(u32, u32)>> {
        let n = read_u32(pos)? as usize;
        check_count(*pos, n, 8, table)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push((read_u32(pos)?, read_u32(pos)?));
        }
        Ok(out)
    };

    anyhow::ensure!(
        read_u32(&mut pos)? == CSR_VERSION,
        "unsupported CSR version"
    );

    let bytes_len = read_u32(&mut pos)? as usize;
    let bytes = body
        .get(
            pos..pos
                .checked_add(bytes_len)
                .context("CSR arena length overflow")?,
        )
        .context("CSR truncated arena bytes")?;
    let text = String::from_utf8(bytes.to_vec()).context("CSR arena is not valid UTF-8")?;
    pos += bytes_len;

    let files = read_spans(&mut pos, "files")?;
    let tails = read_spans(&mut pos, "tails")?;
    let details = read_spans(&mut pos, "details")?;
    let kinds = read_spans(&mut pos, "kinds")?;

    let sym_len = read_u32(&mut pos)? as usize;
    check_count(pos, sym_len, 12, "syms")?;
    let mut syms = Vec::with_capacity(sym_len);
    for _ in 0..sym_len {
        syms.push(SymEntry {
            full_off: read_u32(&mut pos)?,
            full_len: read_u32(&mut pos)?,
            tail_id: read_u32(&mut pos)?,
        });
    }

    let edge_len = read_u32(&mut pos)? as usize;
    check_count(pos, edge_len, 30, "edges")?;
    let mut edges = Vec::with_capacity(edge_len);
    for _ in 0..edge_len {
        edges.push(CompactEdge {
            from_file: read_u32(&mut pos)?,
            from_sym: read_u32(&mut pos)?,
            to_file: read_u32(&mut pos)?,
            to_sym: read_u32(&mut pos)?,
            from_line: read_u32(&mut pos)?,
            to_line: read_u32(&mut pos)?,
            kind_src: read_u16(&mut pos)?,
            detail_id: read_u32(&mut pos)?,
        });
    }

    let exp_len = read_u32(&mut pos)? as usize;
    check_count(pos, exp_len, 32, "exports")?;
    let mut exports = Vec::with_capacity(exp_len);
    for _ in 0..exp_len {
        exports.push(CompactExport {
            file: read_u32(&mut pos)?,
            sym: read_u32(&mut pos)?,
            kind_id: read_u32(&mut pos)?,
            sig_off: read_u32(&mut pos)?,
            sig_len: read_u32(&mut pos)?,
            hash_off: read_u32(&mut pos)?,
            hash_len: read_u32(&mut pos)?,
            line: read_u32(&mut pos)?,
        });
    }
    anyhow::ensure!(pos == body.len(), "CSR has trailing bytes after exports");

    let span_ok = |off: u32, len: u32| {
        (off as usize)
            .checked_add(len as usize)
            .is_some_and(|end| text.get(off as usize..end).is_some())
    };
    for (table, spans) in [
        ("files", &files),
        ("tails", &tails),
        ("details", &details),
        ("kinds", &kinds),
    ] {
        for (i, &(o, l)) in spans.iter().enumerate() {
            anyhow::ensure!(span_ok(o, l), "CSR {table}[{i}] span is outside the arena");
        }
    }
    for (i, s) in syms.iter().enumerate() {
        anyhow::ensure!(
            span_ok(s.full_off, s.full_len),
            "CSR syms[{i}] span is outside the arena"
        );
        anyhow::ensure!(
            (s.tail_id as usize) < tails.len(),
            "CSR syms[{i}] tail_id out of range"
        );
    }
    for (i, e) in edges.iter().enumerate() {
        anyhow::ensure!(
            (e.from_file as usize) < files.len() && (e.to_file as usize) < files.len(),
            "CSR edges[{i}] file id out of range"
        );
        anyhow::ensure!(
            (e.from_sym as usize) < syms.len() && (e.to_sym as usize) < syms.len(),
            "CSR edges[{i}] symbol id out of range"
        );
        anyhow::ensure!(
            (e.detail_id as usize) < details.len(),
            "CSR edges[{i}] detail id out of range"
        );
    }
    for (i, x) in exports.iter().enumerate() {
        anyhow::ensure!(
            (x.file as usize) < files.len()
                && (x.sym as usize) < syms.len()
                && (x.kind_id as usize) < kinds.len(),
            "CSR exports[{i}] id out of range"
        );
        anyhow::ensure!(
            span_ok(x.sig_off, x.sig_len) && span_ok(x.hash_off, x.hash_len),
            "CSR exports[{i}] span is outside the arena"
        );
    }

    let arena = StringArena {
        text,
        files,
        syms,
        tails,
        details,
        kinds,
        file_index: HashMap::new(),
        tail_index: HashMap::new(),
    };
    Ok((arena, edges, exports))
}

#[derive(Default)]
pub(crate) struct CsrDecodeScratch {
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

pub(crate) fn decode_csr_parts_into<'a>(
    raw: &'a [u8],
    scratch: &mut CsrDecodeScratch,
) -> Result<BorrowedCsrParts<'a>> {
    anyhow::ensure!(raw.len() >= 40, "CSR blob too short");
    let (body, checksum) = raw.split_at(raw.len() - 32);
    let computed = blake3::hash(body);
    anyhow::ensure!(
        computed.as_bytes() == checksum,
        "CSR blob blake3 checksum mismatch"
    );
    anyhow::ensure!(body.get(0..4) == Some(&CSR_MAGIC[..]), "bad CSR magic");
    let mut pos = 4usize;
    let read_u32 = |pos: &mut usize| -> Result<u32> {
        let end = pos.checked_add(4).context("CSR u32 overflow")?;
        let slice = body.get(*pos..end).context("CSR truncated u32")?;
        *pos = end;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    };
    let read_u16 = |pos: &mut usize| -> Result<u16> {
        let end = pos.checked_add(2).context("CSR u16 overflow")?;
        let slice = body.get(*pos..end).context("CSR truncated u16")?;
        *pos = end;
        Ok(u16::from_le_bytes(slice.try_into().unwrap()))
    };
    let check_count = |pos: usize, n: usize, record: usize, table: &str| -> Result<()> {
        anyhow::ensure!(
            n.checked_mul(record)
                .is_some_and(|need| need <= body.len() - pos),
            "CSR {table} count {n} exceeds blob size"
        );
        Ok(())
    };
    let read_spans_into = |pos: &mut usize, table: &str, out: &mut Vec<(u32, u32)>| -> Result<()> {
        let n = read_u32(pos)? as usize;
        check_count(*pos, n, 8, table)?;
        out.clear();
        out.reserve(n);
        for _ in 0..n {
            out.push((read_u32(pos)?, read_u32(pos)?));
        }
        Ok(())
    };

    anyhow::ensure!(
        read_u32(&mut pos)? == CSR_VERSION,
        "unsupported CSR version"
    );

    let bytes_len = read_u32(&mut pos)? as usize;
    let bytes = body
        .get(
            pos..pos
                .checked_add(bytes_len)
                .context("CSR arena length overflow")?,
        )
        .context("CSR truncated arena bytes")?;
    let text = std::str::from_utf8(bytes).context("CSR arena is not valid UTF-8")?;
    pos += bytes_len;

    read_spans_into(&mut pos, "files", &mut scratch.files)?;
    read_spans_into(&mut pos, "tails", &mut scratch.tails)?;
    read_spans_into(&mut pos, "details", &mut scratch.details)?;
    read_spans_into(&mut pos, "kinds", &mut scratch.kinds)?;

    let sym_len = read_u32(&mut pos)? as usize;
    check_count(pos, sym_len, 12, "syms")?;
    scratch.syms.clear();
    scratch.syms.reserve(sym_len);
    for _ in 0..sym_len {
        scratch.syms.push(SymEntry {
            full_off: read_u32(&mut pos)?,
            full_len: read_u32(&mut pos)?,
            tail_id: read_u32(&mut pos)?,
        });
    }

    let edge_len = read_u32(&mut pos)? as usize;
    check_count(pos, edge_len, 30, "edges")?;
    scratch.edges.clear();
    scratch.edges.reserve(edge_len);
    for _ in 0..edge_len {
        scratch.edges.push(CompactEdge {
            from_file: read_u32(&mut pos)?,
            from_sym: read_u32(&mut pos)?,
            to_file: read_u32(&mut pos)?,
            to_sym: read_u32(&mut pos)?,
            from_line: read_u32(&mut pos)?,
            to_line: read_u32(&mut pos)?,
            kind_src: read_u16(&mut pos)?,
            detail_id: read_u32(&mut pos)?,
        });
    }

    let exp_len = read_u32(&mut pos)? as usize;
    check_count(pos, exp_len, 32, "exports")?;
    scratch.exports.clear();
    scratch.exports.reserve(exp_len);
    for _ in 0..exp_len {
        scratch.exports.push(CompactExport {
            file: read_u32(&mut pos)?,
            sym: read_u32(&mut pos)?,
            kind_id: read_u32(&mut pos)?,
            sig_off: read_u32(&mut pos)?,
            sig_len: read_u32(&mut pos)?,
            hash_off: read_u32(&mut pos)?,
            hash_len: read_u32(&mut pos)?,
            line: read_u32(&mut pos)?,
        });
    }
    anyhow::ensure!(pos == body.len(), "CSR has trailing bytes after exports");

    let span_ok = |off: u32, len: u32| {
        (off as usize)
            .checked_add(len as usize)
            .is_some_and(|end| text.get(off as usize..end).is_some())
    };
    for (table, spans) in [
        ("files", &scratch.files),
        ("tails", &scratch.tails),
        ("details", &scratch.details),
        ("kinds", &scratch.kinds),
    ] {
        for (i, &(o, l)) in spans.iter().enumerate() {
            anyhow::ensure!(span_ok(o, l), "CSR {table}[{i}] span is outside the arena");
        }
    }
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
    for (i, e) in scratch.edges.iter().enumerate() {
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

    #[test]
    fn csr_roundtrip_encode_decode_and_reverse_lookup() {
        let mut snap = SemanticIndexSnapshot {
            worktree_id: "wt1".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "tree".into(),
            edges: vec![SemanticEdge {
                from_file: "./src\\app.rs".into(),
                from_symbol: "main".into(),
                from_line: 12,
                to_file: "src/lib.rs".into(),
                to_symbol: "crate::calc::add".into(),
                to_line: 3,
                kind: EdgeKind::Calls,
                source: EdgeSource::SyntaxInferred,
                detail: "direct".into(),
            }],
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
        assert_eq!(csr.rev_file_edges_by_name("src/lib.rs"), &[0, 1]);
        let blob = csr.encode();
        let decoded = CsrSemanticGraph::decode(&blob).unwrap();
        assert_eq!(decoded.rev_tail_edges_by_name("add"), &[0, 1]);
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
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "tree".into(),
            edges: (0..=boundary + 1)
                .map(|i| SemanticEdge {
                    from_file: "src/impl.rs".into(),
                    from_symbol: "module::method".into(),
                    from_line: i + 1,
                    to_file: "src/lib.rs".into(),
                    to_symbol: "module::target".into(),
                    to_line: 1,
                    kind: EdgeKind::References,
                    source: EdgeSource::Scip,
                    detail: format!("scip:detail-{i}"),
                })
                .collect(),
            exports: vec![],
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
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t1".into(),
            edges: vec![SemanticEdge {
                from_file: "src/app.rs".into(),
                from_symbol: "main".into(),
                from_line: 9,
                to_file: "src/lib.rs".into(),
                to_symbol: "crate::calc::run".into(),
                to_line: 3,
                kind: EdgeKind::Calls,
                source: EdgeSource::SyntaxInferred,
                detail: "direct".into(),
            }],
            exports: vec![ExportedSymbolSig {
                file: "src/lib.rs".into(),
                symbol: "run".into(),
                kind: "fn".into(),
                signature: "pub fn run()".into(),
                sig_hash: "h1".into(),
                line: 3,
            }],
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
                SemanticEdge {
                    from_file: from_file.into(),
                    from_symbol: from_symbol.into(),
                    from_line: 4,
                    to_file: to_file.into(),
                    to_symbol: to_symbol.into(),
                    to_line: 8,
                    kind: EdgeKind::Calls,
                    source: EdgeSource::SyntaxInferred,
                    detail: detail.into(),
                }
            };
        let snap = SemanticIndexSnapshot {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t".into(),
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
