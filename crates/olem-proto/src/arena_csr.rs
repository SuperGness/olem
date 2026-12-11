use crate::{
    EdgeKind, EdgeSource, ExportedSymbolSig, SemanticEdge, SemanticIndexSnapshot, symbol_tail_name,
};
use anyhow::{Context, Result};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

const CSR_MAGIC: &[u8; 4] = b"OCSR";
const CSR_VERSION: u32 = 2;

#[inline]
pub fn norm_rel_path(path: &str) -> String {
    normalized_path(path).into_owned()
}

fn normalized_path(path: &str) -> Cow<'_, str> {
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
    (decode_kind((bits >> 8) as u8), decode_source((bits & 0xff) as u8))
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

/// Contiguous byte arena interning normalized paths, symbols (with pre-split tail IDs), and edge details.
#[derive(Debug, Default, Clone)]
pub struct StringArena {
    pub bytes: Vec<u8>,
    pub files: Vec<(u32, u32)>,
    pub syms: Vec<SymEntry>,
    pub tails: Vec<(u32, u32)>,
    pub details: Vec<(u32, u32)>,
    pub kinds: Vec<(u32, u32)>,
    file_index: HashMap<String, u32>,
    sym_index: HashMap<String, u32>,
    tail_index: HashMap<String, u32>,
    detail_index: HashMap<String, u32>,
    kind_index: HashMap<String, u32>,
}

impl StringArena {
    fn push_raw(&mut self, s: &str) -> (u32, u32) {
        let off = self.bytes.len() as u32;
        self.bytes.extend_from_slice(s.as_bytes());
        (off, s.len() as u32)
    }

    #[inline]
    pub fn slice(&self, off: u32, len: u32) -> &str {
        let start = off as usize;
        let end = start.saturating_add(len as usize).min(self.bytes.len());
        std::str::from_utf8(&self.bytes[start..end]).unwrap_or("")
    }

    pub fn intern_file(&mut self, raw_path: &str) -> u32 {
        let norm = normalized_path(raw_path);
        if let Some(&id) = self.file_index.get(norm.as_ref()) {
            return id;
        }
        let id = self.files.len() as u32;
        let span = self.push_raw(&norm);
        self.files.push(span);
        self.file_index.insert(norm.into_owned(), id);
        id
    }

    pub fn intern_tail(&mut self, tail: &str) -> u32 {
        if let Some(&id) = self.tail_index.get(tail) {
            return id;
        }
        let id = self.tails.len() as u32;
        let span = self.push_raw(tail);
        self.tails.push(span);
        self.tail_index.insert(tail.to_string(), id);
        id
    }

    pub fn intern_sym(&mut self, sym: &str) -> u32 {
        if let Some(&id) = self.sym_index.get(sym) {
            return id;
        }
        let tail_key = symbol_tail_name(sym);
        let tail_id = self.intern_tail(tail_key);
        let id = self.syms.len() as u32;
        let (full_off, full_len) = self.push_raw(sym);
        self.syms.push(SymEntry {
            full_off,
            full_len,
            tail_id,
        });
        self.sym_index.insert(sym.to_string(), id);
        id
    }

    pub fn intern_detail(&mut self, detail: &str) -> u32 {
        if let Some(&id) = self.detail_index.get(detail) {
            return id;
        }
        let id = self.details.len() as u32;
        let span = self.push_raw(detail);
        self.details.push(span);
        self.detail_index.insert(detail.to_string(), id);
        id
    }

    pub fn intern_kind(&mut self, kind: &str) -> u32 {
        if let Some(&id) = self.kind_index.get(kind) {
            return id;
        }
        let id = self.kinds.len() as u32;
        let span = self.push_raw(kind);
        self.kinds.push(span);
        self.kind_index.insert(kind.to_string(), id);
        id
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
        let mut arena = StringArena::default();
        // Reserve detail id 0 for empty string.
        let _ = arena.intern_detail("");

        let mut edges = Vec::new();
        let mut exports = Vec::new();
        let mut seen_edges = HashSet::new();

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

        Self::build_indices(arena, edges, exports)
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

        let mut rev_tail_offsets = vec![0u32; num_tails + 1];
        for i in 0..num_tails {
            rev_tail_offsets[i + 1] = rev_tail_offsets[i] + tail_counts[i];
        }
        let mut rev_tail_edge_ids = vec![0u32; *rev_tail_offsets.last().unwrap_or(&0) as usize];
        let mut tail_cursor = rev_tail_offsets[..num_tails].to_vec();

        let mut rev_file_offsets = vec![0u32; num_files + 1];
        for i in 0..num_files {
            rev_file_offsets[i + 1] = rev_file_offsets[i] + file_counts[i];
        }
        let mut rev_file_edge_ids = vec![0u32; *rev_file_offsets.last().unwrap_or(&0) as usize];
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
            edges: (0..self.edges.len()).map(|i| self.materialize_edge(i)).collect(),
            exports: self.exports.iter().map(|e| self.materialize_export(e)).collect(),
        }
    }

    /// Encodes the CSR graph to a self-verifying binary blob (`magic + version + tables + blake3`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64 + self.arena.bytes.len() + self.edges.len() * 30 + self.exports.len() * 32,
        );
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
        push_u32(&mut out, self.arena.bytes.len() as u32);
        out.extend_from_slice(&self.arena.bytes);
        push_spans(&mut out, &self.arena.files);
        push_spans(&mut out, &self.arena.tails);
        push_spans(&mut out, &self.arena.details);
        push_spans(&mut out, &self.arena.kinds);

        push_u32(&mut out, self.arena.syms.len() as u32);
        for s in &self.arena.syms {
            push_u32(&mut out, s.full_off);
            push_u32(&mut out, s.full_len);
            push_u32(&mut out, s.tail_id);
        }

        push_u32(&mut out, self.edges.len() as u32);
        for e in self.edges.iter() {
            push_u32(&mut out, e.from_file);
            push_u32(&mut out, e.from_sym);
            push_u32(&mut out, e.to_file);
            push_u32(&mut out, e.to_sym);
            push_u32(&mut out, e.from_line);
            push_u32(&mut out, e.to_line);
            push_u16(&mut out, e.kind_src);
            push_u32(&mut out, e.detail_id);
        }

        push_u32(&mut out, self.exports.len() as u32);
        for exp in self.exports.iter() {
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

    pub fn decode(raw: &[u8]) -> Result<Self> {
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
        let read_spans = |pos: &mut usize| -> Result<Vec<(u32, u32)>> {
            let n = read_u32(pos)? as usize;
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                out.push((read_u32(pos)?, read_u32(pos)?));
            }
            Ok(out)
        };

        anyhow::ensure!(read_u32(&mut pos)? == CSR_VERSION, "unsupported CSR version");

        let bytes_len = read_u32(&mut pos)? as usize;
        let bytes = body
            .get(pos..pos + bytes_len)
            .context("CSR truncated arena bytes")?
            .to_vec();
        pos += bytes_len;

        let files = read_spans(&mut pos)?;
        let tails = read_spans(&mut pos)?;
        let details = read_spans(&mut pos)?;
        let kinds = read_spans(&mut pos)?;

        let sym_len = read_u32(&mut pos)? as usize;
        let mut syms = Vec::with_capacity(sym_len);
        for _ in 0..sym_len {
            syms.push(SymEntry {
                full_off: read_u32(&mut pos)?,
                full_len: read_u32(&mut pos)?,
                tail_id: read_u32(&mut pos)?,
            });
        }

        let edge_len = read_u32(&mut pos)? as usize;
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

        let mut arena = StringArena {
            bytes,
            files,
            syms,
            tails,
            details,
            kinds,
            file_index: HashMap::new(),
            sym_index: HashMap::new(),
            tail_index: HashMap::new(),
            detail_index: HashMap::new(),
            kind_index: HashMap::new(),
        };
        for (i, &(o, l)) in arena.files.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.file_index.insert(s, i as u32);
        }
        for (i, &(o, l)) in arena.tails.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.tail_index.insert(s, i as u32);
        }
        for (i, e) in arena.syms.iter().enumerate() {
            let s = arena.slice(e.full_off, e.full_len).to_string();
            arena.sym_index.insert(s, i as u32);
        }
        for (i, &(o, l)) in arena.details.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.detail_index.insert(s, i as u32);
        }
        for (i, &(o, l)) in arena.kinds.iter().enumerate() {
            let s = arena.slice(o, l).to_string();
            arena.kind_index.insert(s, i as u32);
        }

        Ok(Self::build_indices(arena, edges, exports))
    }

    /// Atomically persists the encoded `OCSR` graph to `path` via temp-file + rename.
    pub fn save_to_file(&self, path: &std::path::Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = self.encode();
        let tmp = path.with_extension(format!("ocsr.tmp.{}", std::process::id()));
        std::fs::write(&tmp, &encoded)?;
        if let Err(err) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    /// Loads an `OCSR` graph file using a read-only OS memory mapping (`MAP_PRIVATE`) on Unix,
    /// validating the BLAKE3 checksum before decoding.
    pub fn load_from_file(path: &std::path::Path) -> Result<Self> {
        let mapped = ReadOnlyMmap::open(path)?;
        Self::decode(mapped.as_slice())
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

/// Zero-copy borrowed read view over a validated `OCSR` binary buffer (e.g. from `ReadOnlyMmap`).
pub struct CsrGraphView<'a> {
    body: &'a [u8],
    arena_bytes: &'a [u8],
    files_off: usize,
    files_len: usize,
    tails_off: usize,
    tails_len: usize,
    syms_off: usize,
    syms_len: usize,
    edges_off: usize,
    edges_len: usize,
    exports_len: usize,
}

impl<'a> CsrGraphView<'a> {
    #[inline]
    fn read_u32_at(buf: &[u8], off: usize) -> Option<u32> {
        let s = buf.get(off..off.checked_add(4)?)?;
        Some(u32::from_le_bytes(s.try_into().unwrap()))
    }

    #[inline]
    fn read_u16_at(buf: &[u8], off: usize) -> Option<u16> {
        let s = buf.get(off..off.checked_add(2)?)?;
        Some(u16::from_le_bytes(s.try_into().unwrap()))
    }

    pub fn from_bytes(raw: &'a [u8]) -> Result<Self> {
        anyhow::ensure!(raw.len() >= 40, "CSR view blob too short");
        let (body, checksum) = raw.split_at(raw.len() - 32);
        anyhow::ensure!(
            blake3::hash(body).as_bytes() == checksum,
            "CSR view blake3 checksum mismatch"
        );
        anyhow::ensure!(body.get(0..4) == Some(&CSR_MAGIC[..]), "bad CSR magic");
        let ver = Self::read_u32_at(body, 4).context("CSR truncated version")?;
        anyhow::ensure!(ver == CSR_VERSION, "unsupported CSR version {ver}");

        let mut pos = 8usize;
        let take_u32 = |pos: &mut usize| -> Result<usize> {
            let v = Self::read_u32_at(body, *pos).context("CSR truncated count")? as usize;
            *pos += 4;
            Ok(v)
        };
        let bytes_len = take_u32(&mut pos)?;
        let arena_bytes = body.get(pos..pos.checked_add(bytes_len).context("CSR overflow")?)
            .context("CSR truncated arena bytes")?;
        pos += bytes_len;

        let files_len = take_u32(&mut pos)?;
        let files_off = pos;
        pos = pos.checked_add(files_len.checked_mul(8).context("CSR overflow")?).context("CSR overflow")?;
        anyhow::ensure!(pos <= body.len(), "CSR truncated files");

        let tails_len = take_u32(&mut pos)?;
        let tails_off = pos;
        pos = pos.checked_add(tails_len.checked_mul(8).context("CSR overflow")?).context("CSR overflow")?;
        anyhow::ensure!(pos <= body.len(), "CSR truncated tails");

        let details_len = take_u32(&mut pos)?;
        pos = pos.checked_add(details_len.checked_mul(8).context("CSR overflow")?).context("CSR overflow")?;
        anyhow::ensure!(pos <= body.len(), "CSR truncated details");

        let kinds_len = take_u32(&mut pos)?;
        pos = pos.checked_add(kinds_len.checked_mul(8).context("CSR overflow")?).context("CSR overflow")?;
        anyhow::ensure!(pos <= body.len(), "CSR truncated kinds");

        let syms_len = take_u32(&mut pos)?;
        let syms_off = pos;
        pos = pos.checked_add(syms_len.checked_mul(12).context("CSR overflow")?).context("CSR overflow")?;
        anyhow::ensure!(pos <= body.len(), "CSR truncated syms");

        let edges_len = take_u32(&mut pos)?;
        let edges_off = pos;
        pos = pos.checked_add(edges_len.checked_mul(30).context("CSR overflow")?).context("CSR overflow")?;
        anyhow::ensure!(pos <= body.len(), "CSR truncated edges");

        let exports_len = take_u32(&mut pos)?;
        pos = pos.checked_add(exports_len.checked_mul(32).context("CSR overflow")?).context("CSR overflow")?;
        anyhow::ensure!(pos <= body.len(), "CSR truncated exports");

        Ok(Self {
            body,
            arena_bytes,
            files_off,
            files_len,
            tails_off,
            tails_len,
            syms_off,
            syms_len,
            edges_off,
            edges_len,
            exports_len,
        })
    }

    pub fn edge_count(&self) -> usize {
        self.edges_len
    }

    pub fn export_count(&self) -> usize {
        self.exports_len
    }

    pub fn file_str(&self, id: u32) -> Option<&'a str> {
        let idx = id as usize;
        if idx >= self.files_len {
            return None;
        }
        let base = self.files_off + idx * 8;
        let off = Self::read_u32_at(self.body, base)? as usize;
        let len = Self::read_u32_at(self.body, base + 4)? as usize;
        std::str::from_utf8(self.arena_bytes.get(off..off.checked_add(len)?)?).ok()
    }

    pub fn tail_str(&self, id: u32) -> Option<&'a str> {
        let idx = id as usize;
        if idx >= self.tails_len {
            return None;
        }
        let base = self.tails_off + idx * 8;
        let off = Self::read_u32_at(self.body, base)? as usize;
        let len = Self::read_u32_at(self.body, base + 4)? as usize;
        std::str::from_utf8(self.arena_bytes.get(off..off.checked_add(len)?)?).ok()
    }

    pub fn sym_str(&self, id: u32) -> Option<&'a str> {
        let idx = id as usize;
        if idx >= self.syms_len {
            return None;
        }
        let base = self.syms_off + idx * 12;
        let off = Self::read_u32_at(self.body, base)? as usize;
        let len = Self::read_u32_at(self.body, base + 4)? as usize;
        std::str::from_utf8(self.arena_bytes.get(off..off.checked_add(len)?)?).ok()
    }

    pub fn get_edge(&self, idx: usize) -> Option<CompactEdge> {
        if idx >= self.edges_len {
            return None;
        }
        let base = self.edges_off + idx * 30;
        Some(CompactEdge {
            from_file: Self::read_u32_at(self.body, base)?,
            from_sym: Self::read_u32_at(self.body, base + 4)?,
            to_file: Self::read_u32_at(self.body, base + 8)?,
            to_sym: Self::read_u32_at(self.body, base + 12)?,
            from_line: Self::read_u32_at(self.body, base + 16)?,
            to_line: Self::read_u32_at(self.body, base + 20)?,
            kind_src: Self::read_u16_at(self.body, base + 24)?,
            detail_id: Self::read_u32_at(self.body, base + 26)?,
        })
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
    fn csr_mmap_file_roundtrip_zero_copy_view_and_corruption_reject() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("index.ocsr");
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
        csr.save_to_file(&file).unwrap();

        let loaded = CsrSemanticGraph::load_from_file(&file).unwrap();
        assert_eq!(loaded.edges.len(), 1);
        assert_eq!(loaded.materialize_edge(0), snap.edges[0]);

        let mmap = ReadOnlyMmap::open(&file).unwrap();
        let view = CsrGraphView::from_bytes(mmap.as_slice()).unwrap();
        assert_eq!(view.edge_count(), 1);
        assert_eq!(view.export_count(), 1);
        let e = view.get_edge(0).unwrap();
        assert_eq!(view.file_str(e.from_file), Some("src/app.rs"));
        assert_eq!(view.sym_str(e.to_sym), Some("crate::calc::run"));

        // Corrupt a byte -> must fail checksum cleanly
        let mut bad = std::fs::read(&file).unwrap();
        bad[10] ^= 0xFF;
        std::fs::write(&file, bad).unwrap();
        assert!(CsrSemanticGraph::load_from_file(&file).is_err());
    }
}
