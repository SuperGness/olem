use crate::arena_csr::{
    ArenaBuilder, CompactEdge, CompactExport, CsrDecodeScratch, CsrSemanticGraph,
    EdgeIdBuildHasher, StringArena, decode_csr_parts_into, encode_csr_parts, norm_rel_path,
    normalized_path, pack_kind_source, unpack_kind_source,
};
use crate::impact_query::{SymbolQueries, normalized_targets};
use crate::{
    EdgeKind, ExportedSymbolSig, SemanticDeltaUpdate, SemanticEdge, SemanticIndexSnapshot,
};
use anyhow::Result;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

type SegEdgeKey = u64;
type ReversePostingMap = ChunkedVec<Arc<[SegEdgeKey]>>;
type LocalSegmentParts = (
    EncodedSegment,
    StringArena,
    Vec<CompactEdge>,
    Vec<CompactExport>,
);

const CHUNK_BITS: usize = 8;
const CHUNK_SIZE: usize = 1 << CHUNK_BITS;
const CHUNK_MASK: usize = CHUNK_SIZE - 1;

#[inline]
fn pack_edge_key(mem_seq: u32, local_idx: usize) -> SegEdgeKey {
    ((mem_seq as u64) << 32) | (local_idx as u32 as u64)
}

#[inline]
fn unpack_edge_key(key: SegEdgeKey) -> (u32, usize) {
    ((key >> 32) as u32, (key as u32) as usize)
}

/// Safe 2-level radix-chunked copy-on-write vector (`256` elements per `Arc` chunk).
/// Keeps delta clone/drop overhead at `O(len / 256)` while retaining `O(1)` direct indexing.
#[derive(Debug, Clone)]
struct ChunkedVec<T: Clone> {
    chunks: Vec<Arc<Vec<T>>>,
    len: usize,
}

impl<T: Clone> Default for ChunkedVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> ChunkedVec<T> {
    fn new() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }

    fn from_vec(items: Vec<T>) -> Self {
        let len = items.len();
        if len == 0 {
            return Self::new();
        }
        let num_chunks = len.div_ceil(CHUNK_SIZE);
        let mut chunks = Vec::with_capacity(num_chunks);
        let mut iter = items.into_iter();
        for _ in 0..num_chunks {
            let chunk: Vec<T> = iter.by_ref().take(CHUNK_SIZE).collect();
            chunks.push(Arc::new(chunk));
        }
        Self { chunks, len }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<&T> {
        if idx >= self.len {
            return None;
        }
        Some(&self.chunks[idx >> CHUNK_BITS][idx & CHUNK_MASK])
    }

    #[inline]
    fn set(&mut self, idx: usize, val: T) {
        debug_assert!(idx < self.len);
        let chunk = Arc::make_mut(&mut self.chunks[idx >> CHUNK_BITS]);
        chunk[idx & CHUNK_MASK] = val;
    }

    fn push(&mut self, val: T) {
        let c_idx = self.len >> CHUNK_BITS;
        if c_idx == self.chunks.len() {
            let mut v = Vec::with_capacity(CHUNK_SIZE.min(16));
            v.push(val);
            self.chunks.push(Arc::new(v));
        } else {
            Arc::make_mut(&mut self.chunks[c_idx]).push(val);
        }
        self.len += 1;
    }

    fn resize_with(&mut self, new_len: usize, mut f: impl FnMut() -> T) {
        if new_len <= self.len {
            return;
        }
        let need = new_len - self.len;
        let target_chunks = new_len.div_ceil(CHUNK_SIZE);
        if self.chunks.capacity() < target_chunks {
            self.chunks.reserve(target_chunks - self.chunks.len());
        }
        let mut rem = need;
        if self.len & CHUNK_MASK != 0 {
            let fill = (CHUNK_SIZE - (self.len & CHUNK_MASK)).min(rem);
            let last = Arc::make_mut(self.chunks.last_mut().expect("non-empty chunks"));
            last.reserve(fill);
            for _ in 0..fill {
                last.push(f());
            }
            rem -= fill;
        }
        while rem > 0 {
            let take = rem.min(CHUNK_SIZE);
            let mut chunk = Vec::with_capacity(take);
            for _ in 0..take {
                chunk.push(f());
            }
            self.chunks.push(Arc::new(chunk));
            rem -= take;
        }
        self.len = new_len;
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        self.chunks.iter().flat_map(|c| c.iter())
    }
}

impl<U: Clone> ChunkedVec<Option<U>> {
    #[inline]
    fn take_option(&mut self, idx: usize) -> Option<U> {
        self.get(idx).and_then(|o| o.as_ref())?;
        let chunk = Arc::make_mut(&mut self.chunks[idx >> CHUNK_BITS]);
        chunk[idx & CHUNK_MASK].take()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedSegment {
    pub file_path: String,
    pub segment_hash: String,
    pub edge_count: usize,
    pub export_count: usize,
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SegmentedDeltaPlan {
    pub upserts: Vec<(i64, EncodedSegment)>,
    pub deletes: Vec<String>,
    pub reused_segments: usize,
    pub next_db_seq: i64,
}

#[derive(Debug, Clone, Copy)]
struct CompactSegmentExport {
    sym_id: u32,
    kind_id: u32,
    sig_off: u32,
    sig_len: u32,
    hash_off: u32,
    hash_len: u32,
    line: u32,
}

#[derive(Debug)]
struct LoadedSegment {
    file_id: u32,
    file_path: Arc<str>,
    db_seq: i64,
    segment_hash: Arc<str>,
    edges: Box<[CompactEdge]>,
    exports: Box<[CompactSegmentExport]>,
}

/// Per-file segmented semantic graph sharing an append-only global string interner.
/// Supports `O(dirty_files)` incremental updates and `O(1)` reverse caller lookups.
#[derive(Debug, Clone)]
pub struct SegmentedSemanticGraph {
    interner: Arc<RwLock<ArenaBuilder>>,
    seg_by_seq: ChunkedVec<Option<Arc<LoadedSegment>>>,
    file_to_seq: ChunkedVec<Option<u32>>,
    rev_tail: ReversePostingMap,
    rev_file: ReversePostingMap,
    live_segments: usize,
    total_edges: usize,
    total_exports: usize,
    next_db_seq: i64,
}

impl Default for SegmentedSemanticGraph {
    fn default() -> Self {
        Self::empty()
    }
}

fn new_interner() -> Arc<RwLock<ArenaBuilder>> {
    let mut b = ArenaBuilder::new();
    let _ = b.intern_detail("");
    Arc::new(RwLock::new(b))
}

fn new_interner_with_capacity(
    files: usize,
    syms: usize,
    text_bytes: usize,
) -> Arc<RwLock<ArenaBuilder>> {
    let mut b = ArenaBuilder::with_capacity(files, syms, text_bytes);
    let _ = b.intern_detail("");
    Arc::new(RwLock::new(b))
}

fn blob_trailing_blake3_hex(blob: &[u8]) -> String {
    let digest: [u8; 32] = blob[blob.len() - 32..].try_into().unwrap();
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

fn build_local_segment_refs(
    norm_file: &str,
    edges: &[&SemanticEdge],
    exports: &[&ExportedSymbolSig],
) -> Option<LocalSegmentParts> {
    if edges.is_empty() && exports.is_empty() {
        return None;
    }
    let mut builder = ArenaBuilder::with_capacity(
        (edges.len() / 4).clamp(4, 64),
        (edges.len() + exports.len()).min(256),
        (edges.len() + exports.len()) * 32,
    );
    let _ = builder.intern_detail("");

    let mut compact_edges = Vec::with_capacity(edges.len());
    let mut seen_edges: HashSet<_, EdgeIdBuildHasher> =
        HashSet::with_capacity_and_hasher(edges.len(), EdgeIdBuildHasher::default());
    for e in edges {
        let from_file = builder.intern_file(norm_file);
        let from_sym = builder.intern_sym(&e.from_symbol);
        let to_file = builder.intern_file(&e.to_file);
        let to_sym = builder.intern_sym(&e.to_symbol);
        let from_line = e.from_line.min(u32::MAX as usize) as u32;
        let kind_src = pack_kind_source(e.kind, e.source);
        if !seen_edges.insert((from_file, from_sym, from_line, to_file, to_sym, kind_src)) {
            continue;
        }
        let detail_id = builder.intern_detail(&e.detail);
        compact_edges.push(CompactEdge {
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

    let mut compact_exports = Vec::with_capacity(exports.len());
    for exp in exports {
        let file = builder.intern_file(norm_file);
        let sym = builder.intern_sym(&exp.symbol);
        let kind_id = builder.intern_kind(&exp.kind);
        let (sig_off, sig_len) = builder.push_raw(&exp.signature);
        let (hash_off, hash_len) = builder.push_raw(&exp.sig_hash);
        compact_exports.push(CompactExport {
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

    if compact_edges.is_empty() && compact_exports.is_empty() {
        return None;
    }

    let blob = encode_csr_parts(&builder.arena, &compact_edges, &compact_exports);
    let segment_hash = blob_trailing_blake3_hex(&blob);
    let encoded = EncodedSegment {
        file_path: norm_file.to_string(),
        segment_hash,
        edge_count: compact_edges.len(),
        export_count: compact_exports.len(),
        blob,
    };
    Some((encoded, builder.arena, compact_edges, compact_exports))
}

fn build_local_segment(
    norm_file: &str,
    edges: &[SemanticEdge],
    exports: &[ExportedSymbolSig],
) -> Option<LocalSegmentParts> {
    if edges.is_empty() && exports.is_empty() {
        return None;
    }
    let edge_refs: Vec<&SemanticEdge> = edges.iter().collect();
    let export_refs: Vec<&ExportedSymbolSig> = exports.iter().collect();
    build_local_segment_refs(norm_file, &edge_refs, &export_refs)
}

pub fn encode_file_segment(
    norm_file: &str,
    edges: &[SemanticEdge],
    exports: &[ExportedSymbolSig],
) -> Option<EncodedSegment> {
    let norm = normalized_path(norm_file);
    build_local_segment(&norm, edges, exports).map(|(enc, _, _, _)| enc)
}

#[derive(Default)]
struct InternMapScratch {
    file_map: Vec<u32>,
    sym_map: Vec<u32>,
    detail_map: Vec<u32>,
    kind_map: Vec<u32>,
}

#[allow(clippy::too_many_arguments)]
fn intern_local_segment_with_scratch(
    interner: &mut ArenaBuilder,
    scratch: &mut InternMapScratch,
    local_arena: &StringArena,
    local_edges: &[CompactEdge],
    local_exports: &[CompactExport],
    norm_file: &str,
    db_seq: i64,
    segment_hash: &str,
) -> LoadedSegment {
    let file_id = interner.intern_file(norm_file);
    scratch.file_map.clear();
    scratch.file_map.reserve(local_arena.files.len());
    for &(o, l) in &local_arena.files {
        scratch
            .file_map
            .push(interner.intern_file(local_arena.slice(o, l)));
    }
    scratch.sym_map.clear();
    scratch.sym_map.reserve(local_arena.syms.len());
    for s in &local_arena.syms {
        scratch
            .sym_map
            .push(interner.intern_sym(local_arena.slice(s.full_off, s.full_len)));
    }
    scratch.detail_map.clear();
    scratch.detail_map.reserve(local_arena.details.len());
    for &(o, l) in &local_arena.details {
        scratch
            .detail_map
            .push(interner.intern_detail(local_arena.slice(o, l)));
    }
    scratch.kind_map.clear();
    scratch.kind_map.reserve(local_arena.kinds.len());
    for &(o, l) in &local_arena.kinds {
        scratch
            .kind_map
            .push(interner.intern_kind(local_arena.slice(o, l)));
    }

    let mut edges = Vec::with_capacity(local_edges.len());
    for e in local_edges {
        edges.push(CompactEdge {
            from_file: scratch.file_map[e.from_file as usize],
            from_sym: scratch.sym_map[e.from_sym as usize],
            to_file: scratch.file_map[e.to_file as usize],
            to_sym: scratch.sym_map[e.to_sym as usize],
            from_line: e.from_line,
            to_line: e.to_line,
            kind_src: e.kind_src,
            detail_id: scratch.detail_map[e.detail_id as usize],
        });
    }

    let mut exports = Vec::with_capacity(local_exports.len());
    for ex in local_exports {
        let (sig_off, sig_len) = interner.push_raw(local_arena.slice(ex.sig_off, ex.sig_len));
        let (hash_off, hash_len) = interner.push_raw(local_arena.slice(ex.hash_off, ex.hash_len));
        exports.push(CompactSegmentExport {
            sym_id: scratch.sym_map[ex.sym as usize],
            kind_id: scratch.kind_map[ex.kind_id as usize],
            sig_off,
            sig_len,
            hash_off,
            hash_len,
            line: ex.line,
        });
    }

    LoadedSegment {
        file_id,
        file_path: Arc::from(norm_file),
        db_seq,
        segment_hash: Arc::from(segment_hash),
        edges: edges.into_boxed_slice(),
        exports: exports.into_boxed_slice(),
    }
}

fn build_reverse_indices(
    arena: &StringArena,
    seg_by_seq: &ChunkedVec<Option<Arc<LoadedSegment>>>,
) -> (ReversePostingMap, ReversePostingMap) {
    let num_tails = arena.tails.len();
    let num_files = arena.files.len();
    let mut tail_counts = vec![0usize; num_tails];
    let mut file_counts = vec![0usize; num_files];

    for seg in seg_by_seq.iter().flatten() {
        for e in seg.edges.iter() {
            let tid = arena.sym_tail_id(e.to_sym) as usize;
            if tid < num_tails && !arena.sym_str(e.to_sym).trim().is_empty() {
                tail_counts[tid] += 1;
            }
            let fid = e.to_file as usize;
            if fid < num_files {
                file_counts[fid] += 1;
            }
        }
    }

    let mut tail_vecs: Vec<Vec<SegEdgeKey>> =
        tail_counts.into_iter().map(Vec::with_capacity).collect();
    let mut file_vecs: Vec<Vec<SegEdgeKey>> =
        file_counts.into_iter().map(Vec::with_capacity).collect();

    for (mem_seq, seg_opt) in seg_by_seq.iter().enumerate() {
        let Some(seg) = seg_opt else {
            continue;
        };
        let mem_seq_u32 = mem_seq as u32;
        for (local_idx, e) in seg.edges.iter().enumerate() {
            let key = pack_edge_key(mem_seq_u32, local_idx);
            let tid = arena.sym_tail_id(e.to_sym) as usize;
            if tid < num_tails && !arena.sym_str(e.to_sym).trim().is_empty() {
                tail_vecs[tid].push(key);
            }
            let fid = e.to_file as usize;
            if fid < num_files {
                file_vecs[fid].push(key);
            }
        }
    }

    let rev_tail = ChunkedVec::from_vec(tail_vecs.into_iter().map(Arc::from).collect());
    let rev_file = ChunkedVec::from_vec(file_vecs.into_iter().map(Arc::from).collect());
    (rev_tail, rev_file)
}

/// Streaming zero-copy builder for loading persisted `semantic_csr_segments` rows directly
/// from SQLite cursor slices without intermediate `Vec<u8>` blob or `String` buffers.
pub struct SegmentedGraphBuilder {
    interner: Arc<RwLock<ArenaBuilder>>,
    segs: Vec<Option<Arc<LoadedSegment>>>,
    file_to_seq_vec: Vec<Option<u32>>,
    decode_scratch: CsrDecodeScratch,
    map_scratch: InternMapScratch,
    live_segments: usize,
    total_edges: usize,
    total_exports: usize,
    manifest_next_db_seq: i64,
    max_seen_seq: i64,
}

impl SegmentedGraphBuilder {
    pub fn with_expected_counts(
        segment_count: usize,
        edge_count: usize,
        export_count: usize,
        manifest_next_db_seq: i64,
    ) -> Self {
        let est_syms = (edge_count / 4)
            .saturating_add(export_count)
            .max(segment_count * 2)
            .min(2_000_000);
        let est_text = (edge_count.saturating_add(export_count))
            .saturating_mul(24)
            .min(128 * 1024 * 1024);
        Self {
            interner: new_interner_with_capacity(segment_count + 16, est_syms, est_text),
            segs: Vec::with_capacity(segment_count),
            file_to_seq_vec: Vec::with_capacity(segment_count + 16),
            decode_scratch: CsrDecodeScratch::default(),
            map_scratch: InternMapScratch::default(),
            live_segments: 0,
            total_edges: 0,
            total_exports: 0,
            manifest_next_db_seq,
            max_seen_seq: -1,
        }
    }

    pub fn push_segment(
        &mut self,
        file_path: &str,
        db_seq: i64,
        stored_hash: &str,
        blob: &[u8],
    ) -> Result<()> {
        let norm_expected = normalized_path(file_path);
        let parts = decode_csr_parts_into(blob, &mut self.decode_scratch)?;
        let actual_hash = blake3::Hash::from_bytes(parts.digest).to_hex();
        anyhow::ensure!(
            actual_hash.as_str() == stored_hash,
            "segmented CSR hash mismatch for {norm_expected}"
        );

        let ds = &self.decode_scratch;
        for e in &ds.edges {
            let (o, l) = ds.files[e.from_file as usize];
            anyhow::ensure!(
                parts.slice(o, l) == norm_expected.as_ref(),
                "segmented CSR edge from_file mismatch for {norm_expected}"
            );
        }
        for ex in &ds.exports {
            let (o, l) = ds.files[ex.file as usize];
            anyhow::ensure!(
                parts.slice(o, l) == norm_expected.as_ref(),
                "segmented CSR export file mismatch for {norm_expected}"
            );
        }

        let loaded = {
            let mut g = self.interner.write().unwrap_or_else(|e| e.into_inner());
            let file_id = g.intern_file(norm_expected.as_ref());

            self.map_scratch.file_map.clear();
            self.map_scratch.file_map.reserve(ds.files.len());
            for &(o, l) in &ds.files {
                self.map_scratch
                    .file_map
                    .push(g.intern_file(parts.slice(o, l)));
            }
            self.map_scratch.sym_map.clear();
            self.map_scratch.sym_map.reserve(ds.syms.len());
            for s in &ds.syms {
                self.map_scratch
                    .sym_map
                    .push(g.intern_sym(parts.slice(s.full_off, s.full_len)));
            }
            self.map_scratch.detail_map.clear();
            self.map_scratch.detail_map.reserve(ds.details.len());
            for &(o, l) in &ds.details {
                self.map_scratch
                    .detail_map
                    .push(g.intern_detail(parts.slice(o, l)));
            }
            self.map_scratch.kind_map.clear();
            self.map_scratch.kind_map.reserve(ds.kinds.len());
            for &(o, l) in &ds.kinds {
                self.map_scratch
                    .kind_map
                    .push(g.intern_kind(parts.slice(o, l)));
            }

            let mut edges = Vec::with_capacity(ds.edges.len());
            for e in &ds.edges {
                edges.push(CompactEdge {
                    from_file: self.map_scratch.file_map[e.from_file as usize],
                    from_sym: self.map_scratch.sym_map[e.from_sym as usize],
                    to_file: self.map_scratch.file_map[e.to_file as usize],
                    to_sym: self.map_scratch.sym_map[e.to_sym as usize],
                    from_line: e.from_line,
                    to_line: e.to_line,
                    kind_src: e.kind_src,
                    detail_id: self.map_scratch.detail_map[e.detail_id as usize],
                });
            }

            let mut exports = Vec::with_capacity(ds.exports.len());
            for ex in &ds.exports {
                let (sig_off, sig_len) = g.push_raw(parts.slice(ex.sig_off, ex.sig_len));
                let (hash_off, hash_len) = g.push_raw(parts.slice(ex.hash_off, ex.hash_len));
                exports.push(CompactSegmentExport {
                    sym_id: self.map_scratch.sym_map[ex.sym as usize],
                    kind_id: self.map_scratch.kind_map[ex.kind_id as usize],
                    sig_off,
                    sig_len,
                    hash_off,
                    hash_len,
                    line: ex.line,
                });
            }

            LoadedSegment {
                file_id,
                file_path: Arc::from(norm_expected.as_ref()),
                db_seq,
                segment_hash: Arc::from(stored_hash),
                edges: edges.into_boxed_slice(),
                exports: exports.into_boxed_slice(),
            }
        };

        let fid = loaded.file_id as usize;
        if self.file_to_seq_vec.len() <= fid {
            self.file_to_seq_vec.resize(fid + 1, None);
        }
        anyhow::ensure!(
            self.file_to_seq_vec[fid].is_none(),
            "duplicate segment for file {norm_expected}"
        );
        let mem_seq = self.segs.len() as u32;
        self.file_to_seq_vec[fid] = Some(mem_seq);
        self.live_segments += 1;
        self.total_edges += loaded.edges.len();
        self.total_exports += loaded.exports.len();
        self.segs.push(Some(Arc::new(loaded)));
        self.max_seen_seq = self.max_seen_seq.max(db_seq);
        Ok(())
    }

    pub fn finish(mut self) -> SegmentedSemanticGraph {
        let total_files = {
            let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
            g.arena.files.len()
        };
        if self.file_to_seq_vec.len() < total_files {
            self.file_to_seq_vec.resize(total_files, None);
        }
        let seg_by_seq = ChunkedVec::from_vec(self.segs);
        let file_to_seq = ChunkedVec::from_vec(self.file_to_seq_vec);
        let (rev_tail, rev_file) = {
            let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
            build_reverse_indices(&g.arena, &seg_by_seq)
        };
        let next_db_seq = self
            .manifest_next_db_seq
            .max(self.max_seen_seq.saturating_add(1));
        SegmentedSemanticGraph {
            interner: self.interner,
            seg_by_seq,
            file_to_seq,
            rev_tail,
            rev_file,
            live_segments: self.live_segments,
            total_edges: self.total_edges,
            total_exports: self.total_exports,
            next_db_seq,
        }
    }
}

impl SegmentedSemanticGraph {
    pub fn empty() -> Self {
        Self {
            interner: new_interner(),
            seg_by_seq: ChunkedVec::new(),
            file_to_seq: ChunkedVec::new(),
            rev_tail: ChunkedVec::new(),
            rev_file: ChunkedVec::new(),
            live_segments: 0,
            total_edges: 0,
            total_exports: 0,
            next_db_seq: 0,
        }
    }

    #[inline]
    pub fn edge_count(&self) -> usize {
        self.total_edges
    }

    #[inline]
    pub fn export_count(&self) -> usize {
        self.total_exports
    }

    #[inline]
    pub fn segment_count(&self) -> usize {
        self.live_segments
    }

    #[inline]
    pub fn next_db_seq(&self) -> i64 {
        self.next_db_seq
    }

    pub fn build_and_encode_snapshot(
        snapshot: &SemanticIndexSnapshot,
    ) -> (Self, Vec<(i64, EncodedSegment)>) {
        let mut group_idx: HashMap<Cow<'_, str>, usize> = HashMap::new();
        let mut groups: Vec<(Cow<'_, str>, Vec<&SemanticEdge>, Vec<&ExportedSymbolSig>)> =
            Vec::new();

        for e in &snapshot.edges {
            let norm = normalized_path(&e.from_file);
            if let Some(&idx) = group_idx.get(&norm) {
                groups[idx].1.push(e);
            } else {
                let idx = groups.len();
                group_idx.insert(norm.clone(), idx);
                groups.push((norm, vec![e], Vec::new()));
            }
        }
        for ex in &snapshot.exports {
            let norm = normalized_path(&ex.file);
            if let Some(&idx) = group_idx.get(&norm) {
                groups[idx].2.push(ex);
            } else {
                let idx = groups.len();
                group_idx.insert(norm.clone(), idx);
                groups.push((norm, Vec::new(), vec![ex]));
            }
        }
        drop(group_idx);

        let est_syms = (snapshot.edges.len() / 4)
            .saturating_add(snapshot.exports.len())
            .max(groups.len() * 2)
            .min(2_000_000);
        let est_text = (snapshot.edges.len().saturating_add(snapshot.exports.len()))
            .saturating_mul(24)
            .min(128 * 1024 * 1024);
        let interner = new_interner_with_capacity(groups.len() + 16, est_syms, est_text);
        let mut segs: Vec<Option<Arc<LoadedSegment>>> = Vec::with_capacity(groups.len());
        let mut file_to_seq_vec: Vec<Option<u32>> = Vec::with_capacity(groups.len() + 16);
        let mut encoded_segments: Vec<(i64, EncodedSegment)> = Vec::with_capacity(groups.len());
        let mut map_scratch = InternMapScratch::default();
        let mut live_segments = 0usize;
        let mut total_edges = 0usize;
        let mut total_exports = 0usize;

        {
            let mut g = interner.write().unwrap_or_else(|e| e.into_inner());
            for (norm_file, f_edges, f_exports) in groups {
                let Some((enc, local_arena, local_edges, local_exports)) =
                    build_local_segment_refs(&norm_file, &f_edges, &f_exports)
                else {
                    continue;
                };
                let db_seq = encoded_segments.len() as i64;
                let mem_seq = segs.len() as u32;
                let loaded = intern_local_segment_with_scratch(
                    &mut g,
                    &mut map_scratch,
                    &local_arena,
                    &local_edges,
                    &local_exports,
                    &norm_file,
                    db_seq,
                    &enc.segment_hash,
                );
                let fid = loaded.file_id as usize;
                if file_to_seq_vec.len() <= fid {
                    file_to_seq_vec.resize(fid + 1, None);
                }
                file_to_seq_vec[fid] = Some(mem_seq);
                live_segments += 1;
                total_edges += loaded.edges.len();
                total_exports += loaded.exports.len();
                segs.push(Some(Arc::new(loaded)));
                encoded_segments.push((db_seq, enc));
            }
            if file_to_seq_vec.len() < g.arena.files.len() {
                file_to_seq_vec.resize(g.arena.files.len(), None);
            }
        }

        let seg_by_seq = ChunkedVec::from_vec(segs);
        let file_to_seq = ChunkedVec::from_vec(file_to_seq_vec);
        let (rev_tail, rev_file) = {
            let g = interner.read().unwrap_or_else(|e| e.into_inner());
            build_reverse_indices(&g.arena, &seg_by_seq)
        };
        let next_db_seq = encoded_segments.len() as i64;
        (
            Self {
                interner,
                seg_by_seq,
                file_to_seq,
                rev_tail,
                rev_file,
                live_segments,
                total_edges,
                total_exports,
                next_db_seq,
            },
            encoded_segments,
        )
    }

    pub fn from_stored_segments(
        rows: Vec<(String, i64, String, Vec<u8>)>,
        manifest_next_db_seq: i64,
    ) -> Result<Self> {
        let mut builder = SegmentedGraphBuilder::with_expected_counts(
            rows.len(),
            rows.len() * 16,
            rows.len(),
            manifest_next_db_seq,
        );
        for (file_path, db_seq, stored_hash, blob) in rows {
            builder.push_segment(&file_path, db_seq, &stored_hash, &blob)?;
        }
        Ok(builder.finish())
    }

    pub fn from_legacy_csr(csr: &CsrSemanticGraph) -> Self {
        let mut file_order: Vec<&str> = Vec::new();
        let mut edge_groups: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut export_groups: HashMap<&str, Vec<usize>> = HashMap::new();

        for (i, e) in csr.edges.iter().enumerate() {
            let norm = csr.arena.file_str(e.from_file);
            if !edge_groups.contains_key(norm) && !export_groups.contains_key(norm) {
                file_order.push(norm);
            }
            edge_groups.entry(norm).or_default().push(i);
        }
        for (i, ex) in csr.exports.iter().enumerate() {
            let norm = csr.arena.file_str(ex.file);
            if !edge_groups.contains_key(norm) && !export_groups.contains_key(norm) {
                file_order.push(norm);
            }
            export_groups.entry(norm).or_default().push(i);
        }

        let interner = new_interner_with_capacity(
            csr.arena.files.len() + 16,
            csr.arena.syms.len() + 16,
            csr.arena.files.len() * 24 + csr.arena.syms.len() * 24 + csr.exports.len() * 32,
        );
        let mut segs: Vec<Option<Arc<LoadedSegment>>> = Vec::with_capacity(file_order.len());
        let mut file_to_seq_vec: Vec<Option<u32>> = Vec::with_capacity(csr.arena.files.len() + 16);
        let mut live_segments = 0usize;
        let mut total_edges = 0usize;
        let mut total_exports = 0usize;

        {
            let mut g = interner.write().unwrap_or_else(|e| e.into_inner());
            let mut file_map = Vec::with_capacity(csr.arena.files.len());
            for &(o, l) in &csr.arena.files {
                file_map.push(g.intern_file(csr.arena.slice(o, l)));
            }
            let mut sym_map = Vec::with_capacity(csr.arena.syms.len());
            for s in &csr.arena.syms {
                sym_map.push(g.intern_sym(csr.arena.slice(s.full_off, s.full_len)));
            }
            let mut detail_map = Vec::with_capacity(csr.arena.details.len());
            for &(o, l) in &csr.arena.details {
                detail_map.push(g.intern_detail(csr.arena.slice(o, l)));
            }
            let mut kind_map = Vec::with_capacity(csr.arena.kinds.len());
            for &(o, l) in &csr.arena.kinds {
                kind_map.push(g.intern_kind(csr.arena.slice(o, l)));
            }

            for norm_file in file_order {
                let e_idxs = edge_groups.remove(norm_file).unwrap_or_default();
                let x_idxs = export_groups.remove(norm_file).unwrap_or_default();
                if e_idxs.is_empty() && x_idxs.is_empty() {
                    continue;
                }
                let file_id = g.intern_file(norm_file);
                let edges: Vec<CompactEdge> = e_idxs
                    .into_iter()
                    .map(|idx| {
                        let e = csr.edges[idx];
                        CompactEdge {
                            from_file: file_map[e.from_file as usize],
                            from_sym: sym_map[e.from_sym as usize],
                            to_file: file_map[e.to_file as usize],
                            to_sym: sym_map[e.to_sym as usize],
                            from_line: e.from_line,
                            to_line: e.to_line,
                            kind_src: e.kind_src,
                            detail_id: detail_map[e.detail_id as usize],
                        }
                    })
                    .collect();
                let exports: Vec<CompactSegmentExport> = x_idxs
                    .into_iter()
                    .map(|idx| {
                        let ex = &csr.exports[idx];
                        let (sig_off, sig_len) =
                            g.push_raw(csr.arena.slice(ex.sig_off, ex.sig_len));
                        let (hash_off, hash_len) =
                            g.push_raw(csr.arena.slice(ex.hash_off, ex.hash_len));
                        CompactSegmentExport {
                            sym_id: sym_map[ex.sym as usize],
                            kind_id: kind_map[ex.kind_id as usize],
                            sig_off,
                            sig_len,
                            hash_off,
                            hash_len,
                            line: ex.line,
                        }
                    })
                    .collect();
                let db_seq = segs.len() as i64;
                let mem_seq = segs.len() as u32;
                let fid = file_id as usize;
                if file_to_seq_vec.len() <= fid {
                    file_to_seq_vec.resize(fid + 1, None);
                }
                file_to_seq_vec[fid] = Some(mem_seq);
                live_segments += 1;
                total_edges += edges.len();
                total_exports += exports.len();
                segs.push(Some(Arc::new(LoadedSegment {
                    file_id,
                    file_path: Arc::from(norm_file),
                    db_seq,
                    segment_hash: Arc::from(""),
                    edges: edges.into_boxed_slice(),
                    exports: exports.into_boxed_slice(),
                })));
            }
            if file_to_seq_vec.len() < g.arena.files.len() {
                file_to_seq_vec.resize(g.arena.files.len(), None);
            }
        }

        let seg_by_seq = ChunkedVec::from_vec(segs);
        let file_to_seq = ChunkedVec::from_vec(file_to_seq_vec);
        let (rev_tail, rev_file) = {
            let g = interner.read().unwrap_or_else(|e| e.into_inner());
            build_reverse_indices(&g.arena, &seg_by_seq)
        };
        let next_db_seq = seg_by_seq.len() as i64;
        Self {
            interner,
            seg_by_seq,
            file_to_seq,
            rev_tail,
            rev_file,
            live_segments,
            total_edges,
            total_exports,
            next_db_seq,
        }
    }

    pub fn encode_all_segments(&self) -> Vec<(i64, EncodedSegment)> {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        let mut out = Vec::with_capacity(self.live_segments);
        for seg in self.seg_by_seq.iter().flatten() {
            if let Some(enc) = Self::encode_segment_with_arena(arena, seg) {
                out.push((seg.db_seq, enc));
            }
        }
        out
    }

    fn encode_segment_with_arena(
        arena: &StringArena,
        seg: &LoadedSegment,
    ) -> Option<EncodedSegment> {
        let edges: Vec<SemanticEdge> = seg
            .edges
            .iter()
            .map(|&e| Self::materialize_edge_with_arena(arena, e))
            .collect();
        let exports: Vec<ExportedSymbolSig> = seg
            .exports
            .iter()
            .map(|ex| Self::materialize_export_with_arena(arena, &seg.file_path, ex))
            .collect();
        encode_file_segment(&seg.file_path, &edges, &exports)
    }

    /// Applies an incremental file delta, returning `(prior_touched_exports, next_graph, plan)`
    /// where `prior_touched_exports` contains the previous exports of `dirty_files ∪ removed_files`.
    pub fn apply_delta(
        &self,
        delta: &SemanticDeltaUpdate,
        migrate_all: bool,
    ) -> (Vec<ExportedSymbolSig>, Self, SegmentedDeltaPlan) {
        let touched_paths: HashSet<String> = delta
            .dirty_files
            .iter()
            .chain(&delta.removed_files)
            .map(|f| norm_rel_path(f))
            .collect();

        // Collect prior exports ONLY for touched files (dirty_files ∪ removed_files), in prior mem_seq order.
        let prev_exports = {
            let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
            let mut touched_seqs: Vec<u32> = touched_paths
                .iter()
                .filter_map(|norm| {
                    let fid = g.arena.lookup_file_id(norm)?;
                    self.file_to_seq.get(fid as usize).copied().flatten()
                })
                .collect();
            touched_seqs.sort_unstable();
            touched_seqs.dedup();
            let mut out = Vec::new();
            for seq in touched_seqs {
                if let Some(seg) = self.seg_by_seq.get(seq as usize).and_then(|o| o.as_ref()) {
                    out.reserve(seg.exports.len());
                    for ex in seg.exports.iter() {
                        out.push(Self::materialize_export_with_arena(
                            &g.arena,
                            &seg.file_path,
                            ex,
                        ));
                    }
                }
            }
            out
        };

        let mut delta_file_order: Vec<String> = Vec::new();
        let mut delta_edges_by_file: HashMap<String, Vec<SemanticEdge>> = HashMap::new();
        let mut delta_exports_by_file: HashMap<String, Vec<ExportedSymbolSig>> = HashMap::new();

        for e in &delta.edges {
            let norm = norm_rel_path(&e.from_file);
            if !delta_edges_by_file.contains_key(&norm)
                && !delta_exports_by_file.contains_key(&norm)
            {
                delta_file_order.push(norm.clone());
            }
            delta_edges_by_file.entry(norm).or_default().push(e.clone());
        }
        for ex in &delta.exports {
            let norm = norm_rel_path(&ex.file);
            if !delta_edges_by_file.contains_key(&norm)
                && !delta_exports_by_file.contains_key(&norm)
            {
                delta_file_order.push(norm.clone());
            }
            delta_exports_by_file
                .entry(norm)
                .or_default()
                .push(ex.clone());
        }

        // Defensive merge: if delta contains edges/exports for a file not listed in dirty/removed,
        // preserve existing segment contents and append the new delta records (matching build_delta_csr).
        {
            let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
            for norm in &delta_file_order {
                if touched_paths.contains(norm) {
                    continue;
                }
                if let Some(fid) = g.arena.lookup_file_id(norm)
                    && let Some(old_seq) = self.file_to_seq.get(fid as usize).copied().flatten()
                    && let Some(old_seg) = self
                        .seg_by_seq
                        .get(old_seq as usize)
                        .and_then(|o| o.as_ref())
                {
                    let mut merged_edges: Vec<SemanticEdge> = old_seg
                        .edges
                        .iter()
                        .map(|&e| Self::materialize_edge_with_arena(&g.arena, e))
                        .collect();
                    if let Some(extra) = delta_edges_by_file.remove(norm) {
                        merged_edges.extend(extra);
                    }
                    delta_edges_by_file.insert(norm.clone(), merged_edges);

                    let mut merged_exports: Vec<ExportedSymbolSig> = old_seg
                        .exports
                        .iter()
                        .map(|ex| {
                            Self::materialize_export_with_arena(&g.arena, &old_seg.file_path, ex)
                        })
                        .collect();
                    if let Some(extra) = delta_exports_by_file.remove(norm) {
                        merged_exports.extend(extra);
                    }
                    delta_exports_by_file.insert(norm.clone(), merged_exports);
                }
            }
        }

        let mut files_to_process: Vec<String> = delta_file_order;
        let seen_delta_files: HashSet<String> = files_to_process.iter().cloned().collect();
        let mut extra_touched: Vec<String> = touched_paths
            .iter()
            .filter(|f| !seen_delta_files.contains(*f))
            .cloned()
            .collect();
        extra_touched.sort_unstable();
        files_to_process.extend(extra_touched);

        let mut seg_by_seq = self.seg_by_seq.clone();
        let mut file_to_seq = self.file_to_seq.clone();
        let mut rev_tail = self.rev_tail.clone();
        let mut rev_file = self.rev_file.clone();
        let mut live_segments = self.live_segments;
        let mut total_edges = self.total_edges;
        let mut total_exports = self.total_exports;
        let mut next_db_seq = self.next_db_seq;

        let mut upserts: Vec<(i64, EncodedSegment)> = Vec::new();
        let mut deletes: Vec<String> = Vec::new();
        let mut reused_segments = 0usize;

        let mut retired_mem_seqs: HashSet<u32> = HashSet::new();
        let mut affected_tails: HashSet<u32> = HashSet::new();
        let mut affected_files: HashSet<u32> = HashSet::new();
        let mut added_tail_entries: HashMap<u32, Vec<SegEdgeKey>> = HashMap::new();
        let mut added_file_entries: HashMap<u32, Vec<SegEdgeKey>> = HashMap::new();
        let mut map_scratch = InternMapScratch::default();

        {
            let mut g = self.interner.write().unwrap_or_else(|e| e.into_inner());

            for norm_file in files_to_process {
                let f_edges = delta_edges_by_file.remove(&norm_file).unwrap_or_default();
                let f_exports = delta_exports_by_file.remove(&norm_file).unwrap_or_default();
                let old_entry = g.arena.lookup_file_id(&norm_file).and_then(|fid| {
                    file_to_seq
                        .get(fid as usize)
                        .copied()
                        .flatten()
                        .map(|seq| (fid, seq))
                });

                match build_local_segment(&norm_file, &f_edges, &f_exports) {
                    Some((enc, local_arena, local_edges, local_exports)) => {
                        if let Some((_old_fid, old_mem_seq)) = old_entry
                            && let Some(old_seg) = seg_by_seq
                                .get(old_mem_seq as usize)
                                .and_then(|o| o.as_ref())
                            && !old_seg.segment_hash.is_empty()
                            && old_seg.segment_hash.as_ref() == enc.segment_hash
                        {
                            reused_segments += 1;
                            continue;
                        }

                        if let Some((old_fid, old_mem_seq)) = old_entry
                            && let Some(old_seg) = seg_by_seq.take_option(old_mem_seq as usize)
                        {
                            retired_mem_seqs.insert(old_mem_seq);
                            file_to_seq.set(old_fid as usize, None);
                            live_segments = live_segments.saturating_sub(1);
                            total_edges = total_edges.saturating_sub(old_seg.edges.len());
                            total_exports = total_exports.saturating_sub(old_seg.exports.len());
                            for e in old_seg.edges.iter() {
                                let tid = g.arena.sym_tail_id(e.to_sym);
                                if !g.arena.sym_str(e.to_sym).trim().is_empty() {
                                    affected_tails.insert(tid);
                                }
                                affected_files.insert(e.to_file);
                            }
                        }

                        let db_seq = next_db_seq;
                        next_db_seq = next_db_seq.saturating_add(1);
                        let mem_seq = seg_by_seq.len() as u32;
                        let loaded = intern_local_segment_with_scratch(
                            &mut g,
                            &mut map_scratch,
                            &local_arena,
                            &local_edges,
                            &local_exports,
                            &norm_file,
                            db_seq,
                            &enc.segment_hash,
                        );
                        live_segments += 1;
                        total_edges += loaded.edges.len();
                        total_exports += loaded.exports.len();
                        for (local_idx, e) in loaded.edges.iter().enumerate() {
                            let key = pack_edge_key(mem_seq, local_idx);
                            let tid = g.arena.sym_tail_id(e.to_sym);
                            if !g.arena.sym_str(e.to_sym).trim().is_empty() {
                                affected_tails.insert(tid);
                                added_tail_entries.entry(tid).or_default().push(key);
                            }
                            affected_files.insert(e.to_file);
                            added_file_entries.entry(e.to_file).or_default().push(key);
                        }
                        let new_fid = loaded.file_id as usize;
                        if file_to_seq.len() <= new_fid {
                            file_to_seq.resize_with(new_fid + 1, || None);
                        }
                        file_to_seq.set(new_fid, Some(mem_seq));
                        seg_by_seq.push(Some(Arc::new(loaded)));
                        upserts.push((db_seq, enc));
                    }
                    None => {
                        if let Some((old_fid, old_mem_seq)) = old_entry
                            && let Some(old_seg) = seg_by_seq.take_option(old_mem_seq as usize)
                        {
                            retired_mem_seqs.insert(old_mem_seq);
                            file_to_seq.set(old_fid as usize, None);
                            live_segments = live_segments.saturating_sub(1);
                            total_edges = total_edges.saturating_sub(old_seg.edges.len());
                            total_exports = total_exports.saturating_sub(old_seg.exports.len());
                            for e in old_seg.edges.iter() {
                                let tid = g.arena.sym_tail_id(e.to_sym);
                                if !g.arena.sym_str(e.to_sym).trim().is_empty() {
                                    affected_tails.insert(tid);
                                }
                                affected_files.insert(e.to_file);
                            }
                            deletes.push(norm_file);
                        }
                    }
                }
            }

            let target_tails_len = g.arena.tails.len();
            if rev_tail.len() < target_tails_len {
                rev_tail.resize_with(target_tails_len, || Arc::from([]));
            }
            let target_files_len = g.arena.files.len();
            if rev_file.len() < target_files_len {
                rev_file.resize_with(target_files_len, || Arc::from([]));
            }
            if file_to_seq.len() < target_files_len {
                file_to_seq.resize_with(target_files_len, || None);
            }
        }

        for tid in affected_tails {
            let idx = tid as usize;
            let added = added_tail_entries.remove(&tid).unwrap_or_default();
            let prev_slice = rev_tail.get(idx).expect("rev_tail resized");
            let mut next_vec = Vec::with_capacity(prev_slice.len() + added.len());
            for &key in prev_slice.iter() {
                let (seq, _) = unpack_edge_key(key);
                if !retired_mem_seqs.contains(&seq) {
                    next_vec.push(key);
                }
            }
            next_vec.extend(added);
            rev_tail.set(idx, Arc::from(next_vec));
        }

        for fid in affected_files {
            let idx = fid as usize;
            let added = added_file_entries.remove(&fid).unwrap_or_default();
            let prev_slice = rev_file.get(idx).expect("rev_file resized");
            let mut next_vec = Vec::with_capacity(prev_slice.len() + added.len());
            for &key in prev_slice.iter() {
                let (seq, _) = unpack_edge_key(key);
                if !retired_mem_seqs.contains(&seq) {
                    next_vec.push(key);
                }
            }
            next_vec.extend(added);
            rev_file.set(idx, Arc::from(next_vec));
        }

        let mut next_graph = Self {
            interner: Arc::clone(&self.interner),
            seg_by_seq,
            file_to_seq,
            rev_tail,
            rev_file,
            live_segments,
            total_edges,
            total_exports,
            next_db_seq,
        };

        if migrate_all {
            let mut all_upserts = Vec::with_capacity(next_graph.live_segments);
            let mut hash_updates: Vec<(usize, Arc<LoadedSegment>)> = Vec::new();
            {
                let g = next_graph
                    .interner
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                for (seq, slot) in next_graph.seg_by_seq.iter().enumerate() {
                    let Some(seg) = slot.as_ref() else {
                        continue;
                    };
                    if let Some(enc) = Self::encode_segment_with_arena(&g.arena, seg) {
                        if seg.segment_hash.as_ref() != enc.segment_hash {
                            hash_updates.push((
                                seq,
                                Arc::new(LoadedSegment {
                                    file_id: seg.file_id,
                                    file_path: Arc::clone(&seg.file_path),
                                    db_seq: seg.db_seq,
                                    segment_hash: Arc::from(enc.segment_hash.as_str()),
                                    edges: seg.edges.clone(),
                                    exports: seg.exports.clone(),
                                }),
                            ));
                        }
                        all_upserts.push((seg.db_seq, enc));
                    }
                }
            }
            for (seq, updated_seg) in hash_updates {
                next_graph.seg_by_seq.set(seq, Some(updated_seg));
            }
            upserts = all_upserts;
            deletes.clear();
        }

        next_graph.maybe_compact();

        let plan = SegmentedDeltaPlan {
            upserts,
            deletes,
            reused_segments,
            next_db_seq: next_graph.next_db_seq,
        };
        (prev_exports, next_graph, plan)
    }

    fn maybe_compact(&mut self) {
        let needs_arena_compact = {
            let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
            g.arena.syms.len() > (self.total_edges + self.total_exports).saturating_mul(2) + 65_536
        };
        if needs_arena_compact {
            self.compact_with_fresh_interner();
            return;
        }
        if self.seg_by_seq.len() > self.live_segments.saturating_mul(2) + 4_096 {
            self.compact_seq_slots();
        }
    }

    fn compact_seq_slots(&mut self) {
        let mut new_segs: Vec<Option<Arc<LoadedSegment>>> = Vec::with_capacity(self.live_segments);
        let mut seq_remap: HashMap<u32, u32> = HashMap::with_capacity(self.live_segments);
        let mut new_file_to_seq_vec: Vec<Option<u32>> = vec![None; self.file_to_seq.len()];

        for (old_seq, seg_opt) in self.seg_by_seq.iter().enumerate() {
            let Some(seg) = seg_opt else {
                continue;
            };
            let new_seq = new_segs.len() as u32;
            seq_remap.insert(old_seq as u32, new_seq);
            let fid = seg.file_id as usize;
            if new_file_to_seq_vec.len() <= fid {
                new_file_to_seq_vec.resize(fid + 1, None);
            }
            new_file_to_seq_vec[fid] = Some(new_seq);
            new_segs.push(Some(Arc::clone(seg)));
        }

        let remap_list = |list: &Arc<[SegEdgeKey]>| -> Arc<[SegEdgeKey]> {
            if list.is_empty() {
                return Arc::clone(list);
            }
            let mapped: Vec<SegEdgeKey> = list
                .iter()
                .filter_map(|&key| {
                    let (old_seq, local_idx) = unpack_edge_key(key);
                    seq_remap
                        .get(&old_seq)
                        .map(|&new_seq| pack_edge_key(new_seq, local_idx))
                })
                .collect();
            Arc::from(mapped)
        };

        self.rev_tail = ChunkedVec::from_vec(self.rev_tail.iter().map(remap_list).collect());
        self.rev_file = ChunkedVec::from_vec(self.rev_file.iter().map(remap_list).collect());
        self.seg_by_seq = ChunkedVec::from_vec(new_segs);
        self.file_to_seq = ChunkedVec::from_vec(new_file_to_seq_vec);
    }

    fn compact_with_fresh_interner(&mut self) {
        let old_g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let old_arena = &old_g.arena;
        let fresh_interner = new_interner_with_capacity(
            self.live_segments + 16,
            (self.total_edges / 4)
                .saturating_add(self.total_exports)
                .min(2_000_000),
            (self.total_edges.saturating_add(self.total_exports))
                .saturating_mul(24)
                .min(128 * 1024 * 1024),
        );
        let mut new_segs: Vec<Option<Arc<LoadedSegment>>> = Vec::with_capacity(self.live_segments);
        let mut new_file_to_seq_vec: Vec<Option<u32>> = Vec::with_capacity(self.live_segments + 16);

        {
            let mut g = fresh_interner.write().unwrap_or_else(|e| e.into_inner());
            for seg in self.seg_by_seq.iter().flatten() {
                let file_id = g.intern_file(&seg.file_path);
                let edges: Vec<CompactEdge> = seg
                    .edges
                    .iter()
                    .map(|e| CompactEdge {
                        from_file: g.intern_file(old_arena.file_str(e.from_file)),
                        from_sym: g.intern_sym(old_arena.sym_str(e.from_sym)),
                        to_file: g.intern_file(old_arena.file_str(e.to_file)),
                        to_sym: g.intern_sym(old_arena.sym_str(e.to_sym)),
                        from_line: e.from_line,
                        to_line: e.to_line,
                        kind_src: e.kind_src,
                        detail_id: g.intern_detail(old_arena.detail_str(e.detail_id)),
                    })
                    .collect();
                let exports: Vec<CompactSegmentExport> = seg
                    .exports
                    .iter()
                    .map(|ex| {
                        let sym_id = g.intern_sym(old_arena.sym_str(ex.sym_id));
                        let kind_id = g.intern_kind(old_arena.kind_str(ex.kind_id));
                        let (sig_off, sig_len) =
                            g.push_raw(old_arena.slice(ex.sig_off, ex.sig_len));
                        let (hash_off, hash_len) =
                            g.push_raw(old_arena.slice(ex.hash_off, ex.hash_len));
                        CompactSegmentExport {
                            sym_id,
                            kind_id,
                            sig_off,
                            sig_len,
                            hash_off,
                            hash_len,
                            line: ex.line,
                        }
                    })
                    .collect();
                let new_seq = new_segs.len() as u32;
                let fid = file_id as usize;
                if new_file_to_seq_vec.len() <= fid {
                    new_file_to_seq_vec.resize(fid + 1, None);
                }
                new_file_to_seq_vec[fid] = Some(new_seq);
                new_segs.push(Some(Arc::new(LoadedSegment {
                    file_id,
                    file_path: Arc::clone(&seg.file_path),
                    db_seq: seg.db_seq,
                    segment_hash: Arc::clone(&seg.segment_hash),
                    edges: edges.into_boxed_slice(),
                    exports: exports.into_boxed_slice(),
                })));
            }
            if new_file_to_seq_vec.len() < g.arena.files.len() {
                new_file_to_seq_vec.resize(g.arena.files.len(), None);
            }
        }
        drop(old_g);

        let seg_by_seq = ChunkedVec::from_vec(new_segs);
        let file_to_seq = ChunkedVec::from_vec(new_file_to_seq_vec);
        let (rev_tail, rev_file) = {
            let g = fresh_interner.read().unwrap_or_else(|e| e.into_inner());
            build_reverse_indices(&g.arena, &seg_by_seq)
        };
        self.interner = fresh_interner;
        self.seg_by_seq = seg_by_seq;
        self.file_to_seq = file_to_seq;
        self.rev_tail = rev_tail;
        self.rev_file = rev_file;
    }

    #[inline]
    fn is_live_file_id(&self, fid: u32) -> bool {
        self.file_to_seq
            .get(fid as usize)
            .and_then(|v| *v)
            .is_some()
            || self
                .rev_file
                .get(fid as usize)
                .is_some_and(|list| !list.is_empty())
    }

    #[inline]
    fn edge_at(&self, key: SegEdgeKey) -> CompactEdge {
        let (seq, local_idx) = unpack_edge_key(key);
        self.seg_by_seq
            .get(seq as usize)
            .and_then(|o| o.as_ref())
            .expect("live SegEdgeKey must reference live segment")
            .edges[local_idx]
    }

    #[inline]
    fn rev_tail_edges(&self, arena: &StringArena, tail: &str) -> &[SegEdgeKey] {
        let Some(tid) = arena.lookup_tail_id(tail) else {
            return &[];
        };
        self.rev_tail
            .get(tid as usize)
            .map_or(&[], |list| list.as_ref())
    }

    #[inline]
    fn rev_file_edges(&self, arena: &StringArena, norm_file: &str) -> &[SegEdgeKey] {
        let Some(fid) = arena.lookup_file_id(norm_file) else {
            return &[];
        };
        self.rev_file
            .get(fid as usize)
            .map_or(&[], |list| list.as_ref())
    }

    fn files_in_scope<'a>(&self, arena: &'a StringArena, paths: &HashSet<&str>) -> Vec<&'a str> {
        let mut files = Vec::new();
        let mut directories = HashSet::new();
        for &path in paths {
            if !path.is_empty()
                && let Some(id) = arena.lookup_file_id(path)
                && self.is_live_file_id(id)
            {
                files.push(arena.file_str(id));
            } else {
                directories.insert(path);
            }
        }
        if !directories.is_empty() {
            files.extend(
                arena
                    .file_index
                    .iter()
                    .filter(|&(file, &fid)| {
                        self.is_live_file_id(fid)
                            && !paths.contains(file.as_str())
                            && file
                                .match_indices('/')
                                .any(|(i, _)| directories.contains(&file[..i]))
                    })
                    .map(|(file, _)| file.as_str()),
            );
        }
        files
    }

    fn materialize_edge_with_arena(arena: &StringArena, e: CompactEdge) -> SemanticEdge {
        let (kind, source) = unpack_kind_source(e.kind_src);
        SemanticEdge {
            from_file: arena.file_str(e.from_file).to_string(),
            from_symbol: arena.sym_str(e.from_sym).to_string(),
            from_line: e.from_line as usize,
            to_file: arena.file_str(e.to_file).to_string(),
            to_symbol: arena.sym_str(e.to_sym).to_string(),
            to_line: e.to_line as usize,
            kind,
            source,
            detail: arena.detail_str(e.detail_id).to_string(),
        }
    }

    fn materialize_export_with_arena(
        arena: &StringArena,
        file_path: &str,
        ex: &CompactSegmentExport,
    ) -> ExportedSymbolSig {
        ExportedSymbolSig {
            file: file_path.to_string(),
            symbol: arena.sym_str(ex.sym_id).to_string(),
            kind: arena.kind_str(ex.kind_id).to_string(),
            signature: arena.slice(ex.sig_off, ex.sig_len).to_string(),
            sig_hash: arena.slice(ex.hash_off, ex.hash_len).to_string(),
            line: ex.line as usize,
        }
    }

    fn matching_trait_edge_keys(
        &self,
        arena: &StringArena,
        queries: &SymbolQueries<'_>,
    ) -> Vec<SegEdgeKey> {
        if queries.is_empty() {
            return Vec::new();
        }
        let mut matched = Vec::new();
        for tail in queries.tails() {
            for &key in self.rev_tail_edges(arena, tail) {
                let edge = self.edge_at(key);
                if edge.kind() == EdgeKind::ImplementsTrait
                    && queries.matches(arena.sym_str(edge.to_sym))
                {
                    matched.push(key);
                }
            }
        }
        matched.sort_unstable();
        matched.dedup();
        matched
    }

    fn second_hop_edge_keys<'a>(
        &self,
        arena: &StringArena,
        callers: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Vec<SegEdgeKey> {
        let mut by_file = HashMap::<_, SymbolQueries>::new();
        for (file, symbol) in callers {
            by_file.entry(file).or_default().insert(symbol);
        }
        let mut result = Vec::new();
        for (file, queries) in by_file {
            let incoming = self.rev_file_edges(arena, file);
            if incoming.is_empty() {
                continue;
            }
            let mut collect = |keys: &[SegEdgeKey]| {
                for &key in keys {
                    let edge = self.edge_at(key);
                    if arena.file_str(edge.to_file) != file
                        || matches!(edge.kind(), EdgeKind::Imports | EdgeKind::ReExports)
                        || (edge.from_file == edge.to_file && edge.from_sym == edge.to_sym)
                        || !queries.matches(arena.sym_str(edge.to_sym))
                    {
                        continue;
                    }
                    result.push(key);
                }
            };
            let count: usize = queries
                .tails()
                .map(|t| self.rev_tail_edges(arena, t).len())
                .sum();
            if incoming.len() <= count {
                collect(incoming);
            } else {
                for tail in queries.tails() {
                    collect(self.rev_tail_edges(arena, tail));
                }
            }
        }
        result.sort_unstable();
        result.dedup();
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query_impact_subgraph(
        &self,
        worktree_id: &str,
        lang: &str,
        config_hash: &str,
        tree_stamp: &str,
        symbols: &[String],
        paths: &[String],
        extra_export_files: &[String],
    ) -> SemanticIndexSnapshot {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;

        let normalized = normalized_targets(paths);
        let scope: HashSet<&str> = normalized.iter().map(|p| p.trim_end_matches('/')).collect();
        let target_paths = self.files_in_scope(arena, &scope);
        let target_ids: HashSet<u32> = target_paths
            .iter()
            .filter_map(|p| arena.lookup_file_id(p))
            .collect();
        let mut seeds = SymbolQueries::default();
        let mut traits = SymbolQueries::default();
        for symbol in symbols.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            seeds.insert(symbol);
            traits.insert_trait_target(symbol);
        }
        let extra: HashSet<u32> = extra_export_files
            .iter()
            .filter_map(|f| arena.lookup_file_id(&norm_rel_path(f)))
            .collect();

        let has_paths = !normalized.is_empty();
        let has_symbols = !seeds.is_empty();
        let in_file_scope = |file_id: u32| !has_paths || target_ids.contains(&file_id);
        let tails: HashSet<u32> = seeds
            .tails()
            .filter_map(|t| arena.lookup_tail_id(t))
            .collect();

        let mut exports = Vec::new();
        for seg in self.seg_by_seq.iter().flatten() {
            if seg.exports.is_empty() {
                continue;
            }
            let seg_may_match = if has_symbols {
                in_file_scope(seg.file_id)
            } else {
                has_paths && target_ids.contains(&seg.file_id)
            };
            let seg_in_extra = extra.contains(&seg.file_id);
            if !seg_may_match && !seg_in_extra {
                continue;
            }
            for ex in seg.exports.iter() {
                let matches_target = if has_symbols {
                    seg_may_match
                        && tails.contains(&arena.sym_tail_id(ex.sym_id))
                        && seeds.matches(arena.sym_str(ex.sym_id))
                } else {
                    seg_may_match
                };
                if matches_target {
                    let symbol = arena.sym_str(ex.sym_id);
                    seeds.insert(symbol);
                    traits.insert_trait_target(symbol);
                } else if !seg_in_extra {
                    continue;
                }
                exports.push(Self::materialize_export_with_arena(
                    arena,
                    &seg.file_path,
                    ex,
                ));
            }
        }

        if has_symbols {
            let mut matched_syms = Vec::new();
            for tail in seeds.tails() {
                for &key in self.rev_tail_edges(arena, tail) {
                    let edge = self.edge_at(key);
                    if in_file_scope(edge.to_file) {
                        let sym = arena.sym_str(edge.to_sym);
                        if seeds.matches(sym) {
                            matched_syms.push(sym);
                        }
                    }
                }
            }
            for sym in matched_syms {
                seeds.insert(sym);
                traits.insert_trait_target(sym);
            }
        }

        let mut seen_edges = HashSet::new();
        if !has_symbols {
            for file in &target_paths {
                seen_edges.extend(self.rev_file_edges(arena, file).iter().copied());
            }
        }
        for tail in seeds.tails() {
            for &key in self.rev_tail_edges(arena, tail) {
                let edge = self.edge_at(key);
                let to_file = arena.file_str(edge.to_file);
                if (to_file.is_empty() || in_file_scope(edge.to_file))
                    && seeds.matches(arena.sym_str(edge.to_sym))
                {
                    seen_edges.insert(key);
                }
            }
        }
        let callers = seen_edges.iter().map(|&key| {
            let edge = self.edge_at(key);
            let target = arena.sym_str(edge.to_sym);
            if seeds.matches(target) || edge.kind() == EdgeKind::ImplementsTrait {
                traits.insert_trait_target(target);
            }
            (arena.file_str(edge.from_file), arena.sym_str(edge.from_sym))
        });
        let second = self.second_hop_edge_keys(arena, callers);
        seen_edges.extend(second);
        seen_edges.extend(self.matching_trait_edge_keys(arena, &traits));
        let mut edge_keys: Vec<SegEdgeKey> = seen_edges.into_iter().collect();
        edge_keys.sort_unstable();

        SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: lang.into(),
            config_hash: config_hash.into(),
            tree_stamp: tree_stamp.into(),
            edges: edge_keys
                .into_iter()
                .map(|key| Self::materialize_edge_with_arena(arena, self.edge_at(key)))
                .collect(),
            exports,
        }
    }

    pub fn query_second_hop_batch(
        &self,
        worktree_id: &str,
        lang: &str,
        config_hash: &str,
        tree_stamp: &str,
        callers: &[(String, String)],
    ) -> Option<SemanticIndexSnapshot> {
        if callers.is_empty() {
            return None;
        }
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        let caller_refs = callers
            .iter()
            .map(|(file, symbol)| (file.as_str(), symbol.as_str()));
        let edge_keys = self.second_hop_edge_keys(arena, caller_refs);
        if edge_keys.is_empty() {
            return None;
        }
        let edges = edge_keys
            .into_iter()
            .map(|key| Self::materialize_edge_with_arena(arena, self.edge_at(key)))
            .collect();
        Some(SemanticIndexSnapshot {
            worktree_id: worktree_id.into(),
            lang: lang.into(),
            config_hash: config_hash.into(),
            tree_stamp: tree_stamp.into(),
            edges,
            exports: Vec::new(),
        })
    }

    pub fn all_exports(&self) -> Vec<ExportedSymbolSig> {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        let mut out = Vec::with_capacity(self.total_exports);
        for seg in self.seg_by_seq.iter().flatten() {
            for ex in seg.exports.iter() {
                out.push(Self::materialize_export_with_arena(
                    arena,
                    &seg.file_path,
                    ex,
                ));
            }
        }
        out
    }

    pub fn to_snapshot(
        &self,
        worktree_id: String,
        lang: String,
        config_hash: String,
        tree_stamp: String,
    ) -> SemanticIndexSnapshot {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        let mut edges = Vec::with_capacity(self.total_edges);
        let mut exports = Vec::with_capacity(self.total_exports);
        for seg in self.seg_by_seq.iter().flatten() {
            for &e in seg.edges.iter() {
                edges.push(Self::materialize_edge_with_arena(arena, e));
            }
            for ex in seg.exports.iter() {
                exports.push(Self::materialize_export_with_arena(
                    arena,
                    &seg.file_path,
                    ex,
                ));
            }
        }
        SemanticIndexSnapshot {
            worktree_id,
            lang,
            config_hash,
            tree_stamp,
            edges,
            exports,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EdgeSource;
    use crate::impact_query::{matching_trait_edges, second_hop_edges};

    fn mk_edge(
        ff: &str,
        fs: &str,
        fl: usize,
        tf: &str,
        ts: &str,
        tl: usize,
        kind: EdgeKind,
    ) -> SemanticEdge {
        SemanticEdge {
            from_file: ff.into(),
            from_symbol: fs.into(),
            from_line: fl,
            to_file: tf.into(),
            to_symbol: ts.into(),
            to_line: tl,
            kind,
            source: EdgeSource::SyntaxInferred,
            detail: "d".into(),
        }
    }

    fn mk_export(file: &str, sym: &str, line: usize) -> ExportedSymbolSig {
        ExportedSymbolSig {
            file: file.into(),
            symbol: sym.into(),
            kind: "fn".into(),
            signature: format!("pub fn {sym}()"),
            sig_hash: format!("h_{sym}"),
            line,
        }
    }

    fn query_legacy_csr(
        csr: &CsrSemanticGraph,
        symbols: &[String],
        paths: &[String],
        extra_export_files: &[String],
    ) -> SemanticIndexSnapshot {
        let normalized = normalized_targets(paths);
        let scope: HashSet<&str> = normalized.iter().map(|p| p.trim_end_matches('/')).collect();
        let target_paths = csr.arena.files_in_scope(&scope);
        let target_ids: HashSet<u32> = target_paths
            .iter()
            .filter_map(|p| csr.arena.lookup_file_id(p))
            .collect();
        let mut seeds = SymbolQueries::default();
        let mut traits = SymbolQueries::default();
        for symbol in symbols.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            seeds.insert(symbol);
            traits.insert_trait_target(symbol);
        }
        let extra: HashSet<u32> = extra_export_files
            .iter()
            .filter_map(|f| csr.arena.lookup_file_id(&norm_rel_path(f)))
            .collect();
        let has_paths = !normalized.is_empty();
        let has_symbols = !seeds.is_empty();
        let in_file_scope = |fid: u32| !has_paths || target_ids.contains(&fid);
        let tails: HashSet<u32> = seeds
            .tails()
            .filter_map(|t| csr.arena.lookup_tail_id(t))
            .collect();
        let mut exports = Vec::new();
        for ex in &csr.exports {
            let matches_target = if has_symbols {
                in_file_scope(ex.file)
                    && tails.contains(&csr.arena.sym_tail_id(ex.sym))
                    && seeds.matches(csr.arena.sym_str(ex.sym))
            } else {
                has_paths && target_ids.contains(&ex.file)
            };
            if matches_target {
                let sym = csr.arena.sym_str(ex.sym);
                seeds.insert(sym);
                traits.insert_trait_target(sym);
            } else if !extra.contains(&ex.file) {
                continue;
            }
            exports.push(csr.materialize_export(ex));
        }
        if has_symbols {
            let mut matched = Vec::new();
            for tail in seeds.tails() {
                for &eid in csr.rev_tail_edges_by_name(tail) {
                    let e = csr.edges[eid as usize];
                    if in_file_scope(e.to_file) {
                        let s = csr.arena.sym_str(e.to_sym);
                        if seeds.matches(s) {
                            matched.push(s);
                        }
                    }
                }
            }
            for s in matched {
                seeds.insert(s);
                traits.insert_trait_target(s);
            }
        }
        let mut seen = HashSet::new();
        if !has_symbols {
            for f in &target_paths {
                seen.extend(csr.rev_file_edges_by_name(f).iter().copied());
            }
        }
        for tail in seeds.tails() {
            for &eid in csr.rev_tail_edges_by_name(tail) {
                let e = csr.edges[eid as usize];
                let tf = csr.arena.file_str(e.to_file);
                if (tf.is_empty() || in_file_scope(e.to_file))
                    && seeds.matches(csr.arena.sym_str(e.to_sym))
                {
                    seen.insert(eid);
                }
            }
        }
        let callers = seen.iter().map(|&id| {
            let e = csr.edges[id as usize];
            let target = csr.arena.sym_str(e.to_sym);
            if seeds.matches(target) || e.kind() == EdgeKind::ImplementsTrait {
                traits.insert_trait_target(target);
            }
            (
                csr.arena.file_str(e.from_file),
                csr.arena.sym_str(e.from_sym),
            )
        });
        let second = second_hop_edges(csr, callers);
        seen.extend(second);
        seen.extend(matching_trait_edges(csr, &traits));
        let mut ids: Vec<u32> = seen.into_iter().collect();
        ids.sort_unstable();
        SemanticIndexSnapshot {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t".into(),
            edges: ids
                .into_iter()
                .map(|i| csr.materialize_edge(i as usize))
                .collect(),
            exports,
        }
    }

    #[test]
    fn segmented_graph_matches_monolithic_csr_item_for_item_across_deltas() {
        let initial = SemanticIndexSnapshot {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t0".into(),
            edges: vec![
                mk_edge(
                    "mid.rs",
                    "B::mid.",
                    1,
                    "src/a.rs",
                    "A::run",
                    1,
                    EdgeKind::Calls,
                ),
                mk_edge(
                    "mid.rs",
                    "B::mid.",
                    1,
                    "src/a.rs",
                    "A::run",
                    1,
                    EdgeKind::Calls,
                ),
                mk_edge("top.rs", "top", 2, "mid.rs", "B::mid", 1, EdgeKind::Calls),
                mk_edge(
                    "other.rs",
                    "other",
                    3,
                    "other/mid.rs",
                    "B::mid",
                    1,
                    EdgeKind::Calls,
                ),
                mk_edge("client.rs", "call", 4, "", "A::run", 1, EdgeKind::Calls),
                mk_edge(
                    "impl.rs",
                    "Impl",
                    5,
                    "trait.rs",
                    "A",
                    1,
                    EdgeKind::ImplementsTrait,
                ),
                mk_edge(
                    "alt.rs",
                    "alt",
                    6,
                    "src/a.rs",
                    "A::stop",
                    1,
                    EdgeKind::Calls,
                ),
                mk_edge("entry.rs", "entry", 7, "alt.rs", "alt.", 1, EdgeKind::Calls),
            ],
            exports: vec![
                mk_export("src/a.rs", "A::run", 1),
                mk_export("src/a.rs", "A::stop", 10),
                mk_export("mid.rs", "B::mid", 1),
            ],
        };

        let legacy = CsrSemanticGraph::from_snapshots([&initial]);
        let (seg, encoded) = SegmentedSemanticGraph::build_and_encode_snapshot(&initial);
        assert_eq!(seg.edge_count(), legacy.edges.len());
        assert_eq!(seg.export_count(), legacy.exports.len());

        let rows: Vec<_> = encoded
            .into_iter()
            .map(|(seq, enc)| (enc.file_path, seq, enc.segment_hash, enc.blob))
            .collect();
        let reloaded =
            SegmentedSemanticGraph::from_stored_segments(rows, seg.next_db_seq()).unwrap();

        let queries: Vec<(Vec<String>, Vec<String>, Vec<String>)> = vec![
            (vec!["A.run.".into()], vec![], vec![]),
            (vec!["A::run".into()], vec!["src/".into()], vec![]),
            (vec!["run".into()], vec![], vec!["mid.rs".into()]),
            (vec!["stop".into()], vec![], vec![]),
            (vec![], vec!["src/".into()], vec![]),
        ];

        let sort_exports = |mut v: Vec<ExportedSymbolSig>| {
            v.sort_by(|a, b| {
                a.file
                    .cmp(&b.file)
                    .then_with(|| a.symbol.cmp(&b.symbol))
                    .then_with(|| a.line.cmp(&b.line))
                    .then_with(|| a.sig_hash.cmp(&b.sig_hash))
            });
            v
        };

        for (syms, paths, extra) in &queries {
            let expected = query_legacy_csr(&legacy, syms, paths, extra);
            let actual_mem =
                seg.query_impact_subgraph("wt", "rust", "cfg", "t", syms, paths, extra);
            let actual_reloaded =
                reloaded.query_impact_subgraph("wt", "rust", "cfg", "t", syms, paths, extra);
            assert_eq!(actual_mem.edges, expected.edges);
            assert_eq!(
                sort_exports(actual_mem.exports),
                sort_exports(expected.exports.clone())
            );
            assert_eq!(actual_reloaded.edges, expected.edges);
            assert_eq!(
                sort_exports(actual_reloaded.exports),
                sort_exports(expected.exports)
            );
        }

        let delta = SemanticDeltaUpdate {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            prev_tree_stamp: "t0".into(),
            tree_stamp: "t1".into(),
            dirty_files: vec!["mid.rs".into(), "new.rs".into()],
            removed_files: vec!["alt.rs".into()],
            edges: vec![
                mk_edge(
                    "mid.rs",
                    "B::mid_v2",
                    11,
                    "src/a.rs",
                    "A::run",
                    1,
                    EdgeKind::Calls,
                ),
                mk_edge(
                    "new.rs",
                    "new_caller",
                    20,
                    "mid.rs",
                    "B::mid_v2",
                    11,
                    EdgeKind::Calls,
                ),
            ],
            exports: vec![mk_export("mid.rs", "B::mid_v2", 11)],
        };

        let (prev_exports, next_seg, plan) = reloaded.apply_delta(&delta, false);
        assert_eq!(prev_exports, vec![mk_export("mid.rs", "B::mid", 1)]);
        assert_eq!(plan.upserts.len(), 2);
        assert_eq!(plan.deletes, vec!["alt.rs".to_string()]);

        let touched: HashSet<&str> = ["mid.rs", "new.rs", "alt.rs"].into_iter().collect();
        let mut mon_edges: Vec<SemanticEdge> = (0..legacy.edges.len())
            .filter(|&i| !touched.contains(legacy.arena.file_str(legacy.edges[i].from_file)))
            .map(|i| legacy.materialize_edge(i))
            .collect();
        mon_edges.extend(delta.edges.clone());
        let mut mon_exports: Vec<ExportedSymbolSig> = legacy
            .exports
            .iter()
            .filter(|ex| !touched.contains(legacy.arena.file_str(ex.file)))
            .map(|ex| legacy.materialize_export(ex))
            .collect();
        mon_exports.extend(delta.exports.clone());
        let next_legacy = CsrSemanticGraph::from_snapshots([&SemanticIndexSnapshot {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t1".into(),
            edges: mon_edges,
            exports: mon_exports,
        }]);

        let seg_snap = next_seg.to_snapshot("wt".into(), "rust".into(), "cfg".into(), "t1".into());
        let leg_snap =
            next_legacy.to_snapshot("wt".into(), "rust".into(), "cfg".into(), "t1".into());
        assert_eq!(seg_snap.edges, leg_snap.edges);
        assert_eq!(
            sort_exports(seg_snap.exports),
            sort_exports(leg_snap.exports)
        );
        for (syms, paths, extra) in &queries {
            let expected = query_legacy_csr(&next_legacy, syms, paths, extra);
            let actual =
                next_seg.query_impact_subgraph("wt", "rust", "cfg", "t", syms, paths, extra);
            assert_eq!(actual.edges, expected.edges);
            assert_eq!(sort_exports(actual.exports), sort_exports(expected.exports));
        }

        let callers = vec![("mid.rs".into(), "B::mid_v2".into())];
        let seg_batch = next_seg
            .query_second_hop_batch("wt", "rust", "cfg", "t1", &callers)
            .unwrap();
        let leg_ids = second_hop_edges(
            &next_legacy,
            callers.iter().map(|(f, s)| (f.as_str(), s.as_str())),
        );
        let leg_edges: Vec<_> = leg_ids
            .into_iter()
            .map(|id| next_legacy.materialize_edge(id as usize))
            .collect();
        assert_eq!(seg_batch.edges, leg_edges);
    }

    #[test]
    fn compaction_preserves_queries_and_snapshots() {
        let initial = SemanticIndexSnapshot {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t0".into(),
            edges: vec![
                mk_edge("a.rs", "fa", 1, "b.rs", "fb", 1, EdgeKind::Calls),
                mk_edge("c.rs", "fc", 2, "a.rs", "fa", 1, EdgeKind::Calls),
            ],
            exports: vec![mk_export("b.rs", "fb", 1)],
        };
        let (mut graph, _) = SegmentedSemanticGraph::build_and_encode_snapshot(&initial);
        for i in 1..=20 {
            let delta = SemanticDeltaUpdate {
                worktree_id: "wt".into(),
                lang: "rust".into(),
                config_hash: "cfg".into(),
                prev_tree_stamp: format!("t{}", i - 1),
                tree_stamp: format!("t{i}"),
                dirty_files: vec!["a.rs".into()],
                removed_files: vec![],
                edges: vec![mk_edge(
                    "a.rs",
                    "fa",
                    i + 1,
                    "b.rs",
                    "fb",
                    1,
                    EdgeKind::Calls,
                )],
                exports: vec![],
            };
            let (_, next, _) = graph.apply_delta(&delta, false);
            graph = next;
        }
        let before_snap = graph.to_snapshot("wt".into(), "rust".into(), "cfg".into(), "t20".into());
        let before_q = graph.query_impact_subgraph(
            "wt",
            "rust",
            "cfg",
            "t20",
            &["fb".into()],
            &["b.rs".into()],
            &[],
        );

        graph.compact_seq_slots();
        let after_slot_snap =
            graph.to_snapshot("wt".into(), "rust".into(), "cfg".into(), "t20".into());
        assert_eq!(after_slot_snap.edges, before_snap.edges);
        assert_eq!(after_slot_snap.exports, before_snap.exports);
        let after_slot_q = graph.query_impact_subgraph(
            "wt",
            "rust",
            "cfg",
            "t20",
            &["fb".into()],
            &["b.rs".into()],
            &[],
        );
        assert_eq!(after_slot_q.edges, before_q.edges);
        assert_eq!(after_slot_q.exports, before_q.exports);

        graph.compact_with_fresh_interner();
        let after_arena_snap =
            graph.to_snapshot("wt".into(), "rust".into(), "cfg".into(), "t20".into());
        assert_eq!(after_arena_snap.edges, before_snap.edges);
        assert_eq!(after_arena_snap.exports, before_snap.exports);
        let after_arena_q = graph.query_impact_subgraph(
            "wt",
            "rust",
            "cfg",
            "t20",
            &["fb".into()],
            &["b.rs".into()],
            &[],
        );
        assert_eq!(after_arena_q.edges, before_q.edges);
        assert_eq!(after_arena_q.exports, before_q.exports);
    }
}
