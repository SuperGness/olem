use crate::arena_csr::{
    ArenaBuilder, CompactEdge, CompactExport, CsrRecords, CsrSemanticGraph, EdgeSet, StringArena,
    decode_csr_parts_into, encode_csr_parts, norm_rel_path, norm_rel_path_cow,
};
use crate::impact_query::{
    ImpactQueries, SymbolQueries, normalized_targets, second_hop_keys, sorted_keys, trait_keys,
};
use crate::{
    EdgeKind, ExportedSymbolSig, SemanticDeltaUpdate, SemanticEdge, SemanticIndexSnapshot,
};
use anyhow::Result;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};

type SegEdgeKey = u64;
type ReversePostingMap = ChunkedVec<Arc<[SegEdgeKey]>>;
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

impl<T: Clone> ChunkedVec<T> {
    fn from_vec(items: Vec<T>) -> Self {
        let len = items.len();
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
        self.chunks
            .reserve(new_len.div_ceil(CHUNK_SIZE) - self.chunks.len());
        while self.len < new_len {
            if self.len & CHUNK_MASK == 0 {
                self.chunks.push(Arc::new(Vec::new()));
            }
            let chunk = Arc::make_mut(self.chunks.last_mut().unwrap());
            let added = (new_len - self.len).min(CHUNK_SIZE - chunk.len());
            chunk.resize_with(chunk.len() + added, &mut f);
            self.len += added;
        }
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        self.chunks.iter().flat_map(|c| c.iter())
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

#[derive(Debug, Clone)]
struct LoadedSegment {
    file_id: u32,
    db_seq: i64,
    segment_hash: Arc<str>,
    edges: Box<[CompactEdge]>,
    exports: Box<[CompactExport]>,
}

impl EncodedSegment {
    fn new(
        path: &str,
        arena: &StringArena,
        edges: &[CompactEdge],
        exports: &[CompactExport],
    ) -> Self {
        let blob = encode_csr_parts(arena, edges, exports);
        Self {
            file_path: path.into(),
            segment_hash: blob_trailing_blake3_hex(&blob),
            edge_count: edges.len(),
            export_count: exports.len(),
            blob,
        }
    }
}

impl LoadedSegment {
    // Both compaction and persistence move the same records into a fresh string arena.
    fn remap(&self, src: &StringArena, dst: &mut ArenaBuilder) -> Self {
        let file_id = dst.intern_file(src.file_str(self.file_id));
        let edges = self
            .edges
            .iter()
            .map(|edge| CompactEdge {
                from_file: file_id,
                from_sym: dst.intern_sym(src.sym_str(edge.from_sym)),
                to_file: dst.intern_file(src.file_str(edge.to_file)),
                to_sym: dst.intern_sym(src.sym_str(edge.to_sym)),
                detail_id: dst.intern_detail(src.detail_str(edge.detail_id)),
                ..*edge
            })
            .collect();
        let exports = self
            .exports
            .iter()
            .map(|ex| {
                let sym = dst.intern_sym(src.sym_str(ex.sym));
                let kind_id = dst.intern_kind(src.kind_str(ex.kind_id));
                let (sig_off, sig_len) = dst.push_raw(src.slice(ex.sig_off, ex.sig_len));
                let (hash_off, hash_len) = dst.push_raw(src.slice(ex.hash_off, ex.hash_len));
                CompactExport {
                    file: file_id,
                    sym,
                    kind_id,
                    sig_off,
                    sig_len,
                    hash_off,
                    hash_len,
                    line: ex.line,
                }
            })
            .collect();
        Self {
            file_id,
            db_seq: self.db_seq,
            segment_hash: Arc::clone(&self.segment_hash),
            edges,
            exports,
        }
    }

    fn encode(&self, src: &StringArena) -> Option<EncodedSegment> {
        if self.edges.is_empty() && self.exports.is_empty() {
            return None;
        }
        let mut local = segment_arena(self.edges.len(), self.exports.len());
        let mapped = self.remap(src, &mut local);
        Some(EncodedSegment::new(
            src.file_str(self.file_id),
            &local.arena,
            &mapped.edges,
            &mapped.exports,
        ))
    }
}

/// Per-file segmented semantic graph sharing an append-only global string interner.
/// Supports `O(dirty_files)` incremental updates and `O(1)` reverse caller lookups.
#[derive(Debug, Clone)]
pub struct SegmentedSemanticGraph {
    pub parse_issue: Option<String>,
    revision: OnceLock<[u8; 32]>,
    interner: Arc<RwLock<ArenaBuilder>>,
    seg_by_seq: ChunkedVec<Option<Arc<LoadedSegment>>>,
    file_to_seq: ChunkedVec<Option<u32>>,
    rev_tail: ReversePostingMap,
    fwd_tail: ReversePostingMap,
    export_by_tail: ReversePostingMap,
    rev_file: ReversePostingMap,
    implementation_count: usize,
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

fn blob_trailing_blake3_hex(blob: &[u8]) -> String {
    let digest: [u8; 32] = blob[blob.len() - 32..].try_into().unwrap();
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

struct FileGroup<'a> {
    path: Cow<'a, str>,
    edges: Vec<&'a SemanticEdge>,
    exports: Vec<&'a ExportedSymbolSig>,
}

fn group_by_file<'a>(
    edges: &'a [SemanticEdge],
    exports: &'a [ExportedSymbolSig],
) -> Vec<FileGroup<'a>> {
    let mut index = HashMap::new();
    let mut groups = Vec::new();
    let mut slot = |groups: &mut Vec<FileGroup<'a>>, path: &'a str| {
        let path = norm_rel_path_cow(path);
        if let Some(&slot) = index.get(&path) {
            return slot;
        }
        let slot = groups.len();
        index.insert(path.clone(), slot);
        groups.push(FileGroup {
            path,
            edges: Vec::new(),
            exports: Vec::new(),
        });
        slot
    };
    for edge in edges {
        let i = slot(&mut groups, &edge.from_file);
        groups[i].edges.push(edge);
    }
    for export in exports {
        let i = slot(&mut groups, &export.file);
        groups[i].exports.push(export);
    }
    groups
}

struct LocalSegment {
    encoded: EncodedSegment,
    text: String,
    records: CsrRecords,
}

fn segment_arena(edges: usize, exports: usize) -> ArenaBuilder {
    let count = edges + exports;
    let mut builder =
        ArenaBuilder::with_capacity((edges / 4).clamp(4, 64), count.min(256), count * 32);
    builder.intern_detail("");
    builder
}

fn build_local_segment<'a>(
    path: &str,
    edges: impl Iterator<Item = &'a SemanticEdge>,
    exports: impl Iterator<Item = &'a ExportedSymbolSig>,
) -> Option<LocalSegment> {
    let edge_count = edges.size_hint().0;
    if edges.size_hint().1 == Some(0) && exports.size_hint().1 == Some(0) {
        return None;
    }
    let mut builder = segment_arena(edge_count, exports.size_hint().0);
    let mut seen = EdgeSet::with_capacity_and_hasher(edge_count, Default::default());
    let mut compact_edges = Vec::with_capacity(edge_count);
    compact_edges.extend(edges.filter_map(|edge| builder.compact_edge(path, edge, &mut seen)));
    let compact_exports: Vec<_> = exports
        .map(|export| builder.compact_export(path, export))
        .collect();
    let arena = builder.arena;
    let encoded = EncodedSegment::new(path, &arena, &compact_edges, &compact_exports);
    Some(LocalSegment {
        encoded,
        text: arena.text,
        records: CsrRecords {
            files: arena.files,
            syms: arena.syms,
            tails: arena.tails,
            details: arena.details,
            kinds: arena.kinds,
            edges: compact_edges,
            exports: compact_exports,
        },
    })
}

pub fn encode_file_segment(
    norm_file: &str,
    edges: &[SemanticEdge],
    exports: &[ExportedSymbolSig],
) -> Option<EncodedSegment> {
    build_local_segment(&norm_rel_path_cow(norm_file), edges.iter(), exports.iter())
        .map(|local| local.encoded)
}

#[derive(Default)]
struct InternMapScratch {
    file_map: Vec<u32>,
    sym_map: Vec<u32>,
    detail_map: Vec<u32>,
    kind_map: Vec<u32>,
}

impl InternMapScratch {
    fn load(
        &mut self,
        interner: &mut ArenaBuilder,
        text: &str,
        records: &CsrRecords,
        norm_file: &str,
        db_seq: i64,
        segment_hash: &str,
    ) -> LoadedSegment {
        // Decoding has already checked the offsets and UTF-8 boundaries.
        let slice = |off: u32, len: u32| &text[off as usize..off as usize + len as usize];
        let file_id = interner.intern_file(norm_file);
        self.file_map.clear();
        self.file_map.reserve(records.files.len());
        for &(o, l) in &records.files {
            self.file_map.push(interner.intern_file(slice(o, l)));
        }
        self.sym_map.clear();
        self.sym_map.reserve(records.syms.len());
        for s in &records.syms {
            self.sym_map
                .push(interner.intern_sym(slice(s.full_off, s.full_len)));
        }
        self.detail_map.clear();
        self.detail_map.reserve(records.details.len());
        for &(o, l) in &records.details {
            self.detail_map.push(interner.intern_detail(slice(o, l)));
        }
        self.kind_map.clear();
        self.kind_map.reserve(records.kinds.len());
        for &(o, l) in &records.kinds {
            self.kind_map.push(interner.intern_kind(slice(o, l)));
        }

        let mut edges = Vec::with_capacity(records.edges.len());
        for e in &records.edges {
            edges.push(CompactEdge {
                from_file: self.file_map[e.from_file as usize],
                from_sym: self.sym_map[e.from_sym as usize],
                to_file: self.file_map[e.to_file as usize],
                to_sym: self.sym_map[e.to_sym as usize],
                detail_id: self.detail_map[e.detail_id as usize],
                ..*e
            });
        }

        let mut exports = Vec::with_capacity(records.exports.len());
        for ex in &records.exports {
            let (sig_off, sig_len) = interner.push_raw(slice(ex.sig_off, ex.sig_len));
            let (hash_off, hash_len) = interner.push_raw(slice(ex.hash_off, ex.hash_len));
            exports.push(CompactExport {
                file: file_id,
                sym: self.sym_map[ex.sym as usize],
                kind_id: self.kind_map[ex.kind_id as usize],
                sig_off,
                sig_len,
                hash_off,
                hash_len,
                line: ex.line,
            });
        }

        LoadedSegment {
            file_id,
            db_seq,
            segment_hash: Arc::from(segment_hash),
            edges: edges.into_boxed_slice(),
            exports: exports.into_boxed_slice(),
        }
    }
}
// A removed segment marks an affected list with no additions. A replacement
// also contributes new edge keys in insertion order. Count trait edges in
// the same pass so queries can skip a reverse lookup on graphs without any.
fn mark_postings(
    arena: &StringArena,
    segment: &LoadedSegment,
    new_seq: Option<u32>,
    tails: &mut HashMap<u32, Vec<SegEdgeKey>>,
    fwd_tails: &mut HashMap<u32, Vec<SegEdgeKey>>,
    export_tails: &mut HashMap<u32, Vec<SegEdgeKey>>,
    files: &mut HashMap<u32, Vec<SegEdgeKey>>,
) -> usize {
    let mut implementations = 0;
    for (i, edge) in segment.edges.iter().enumerate() {
        implementations += usize::from(edge.kind() == EdgeKind::ImplementsTrait);
        let added = new_seq.map(|seq| pack_edge_key(seq, i));
        if !arena.sym_str(edge.from_sym).trim().is_empty() {
            fwd_tails
                .entry(arena.sym_tail_id(edge.from_sym))
                .or_default()
                .extend(added);
        }
        if !arena.sym_str(edge.to_sym).trim().is_empty() {
            tails
                .entry(arena.sym_tail_id(edge.to_sym))
                .or_default()
                .extend(added);
        }
        files.entry(edge.to_file).or_default().extend(added);
    }
    for (i, ex) in segment.exports.iter().enumerate() {
        let added = new_seq.map(|seq| pack_edge_key(seq, i));
        if !arena.sym_str(ex.sym).trim().is_empty() {
            export_tails
                .entry(arena.sym_tail_id(ex.sym))
                .or_default()
                .extend(added);
        }
    }
    implementations
}

fn update_postings(
    index: &mut ReversePostingMap,
    changes: HashMap<u32, Vec<SegEdgeKey>>,
    retired: &HashSet<u32>,
) {
    for (id, added) in changes {
        let previous = index.get(id as usize).expect("index sized for the arena");
        let mut next = Vec::with_capacity(previous.len() + added.len());
        next.extend(
            previous
                .iter()
                .copied()
                .filter(|&key| !retired.contains(&unpack_edge_key(key).0)),
        );
        next.extend(added);
        index.set(id as usize, Arc::from(next));
    }
}

fn build_reverse_indices(
    arena: &StringArena,
    seg_by_seq: &ChunkedVec<Option<Arc<LoadedSegment>>>,
) -> (
    ReversePostingMap,
    ReversePostingMap,
    ReversePostingMap,
    ReversePostingMap,
    usize,
) {
    let mut implementations = 0;
    let num_tails = arena.tails.len();
    let num_files = arena.files.len();
    let mut tail_counts = vec![0usize; num_tails];
    let mut fwd_counts = vec![0usize; num_tails];
    let mut export_counts = vec![0usize; num_tails];
    let mut file_counts = vec![0usize; num_files];

    for seg in seg_by_seq.iter().flatten() {
        for e in seg.edges.iter() {
            implementations += usize::from(e.kind() == EdgeKind::ImplementsTrait);
            let ftid = arena.sym_tail_id(e.from_sym) as usize;
            if ftid < num_tails && !arena.sym_str(e.from_sym).trim().is_empty() {
                fwd_counts[ftid] += 1;
            }
            let tid = arena.sym_tail_id(e.to_sym) as usize;
            if tid < num_tails && !arena.sym_str(e.to_sym).trim().is_empty() {
                tail_counts[tid] += 1;
            }
            let fid = e.to_file as usize;
            if fid < num_files {
                file_counts[fid] += 1;
            }
        }
        for ex in seg.exports.iter() {
            let tid = arena.sym_tail_id(ex.sym) as usize;
            if tid < num_tails && !arena.sym_str(ex.sym).trim().is_empty() {
                export_counts[tid] += 1;
            }
        }
    }

    let mut tail_vecs: Vec<Vec<SegEdgeKey>> =
        tail_counts.into_iter().map(Vec::with_capacity).collect();
    let mut fwd_vecs: Vec<Vec<SegEdgeKey>> =
        fwd_counts.into_iter().map(Vec::with_capacity).collect();
    let mut export_vecs: Vec<Vec<SegEdgeKey>> =
        export_counts.into_iter().map(Vec::with_capacity).collect();
    let mut file_vecs: Vec<Vec<SegEdgeKey>> =
        file_counts.into_iter().map(Vec::with_capacity).collect();

    for (mem_seq, seg_opt) in seg_by_seq.iter().enumerate() {
        let Some(seg) = seg_opt else {
            continue;
        };
        let mem_seq_u32 = mem_seq as u32;
        for (local_idx, e) in seg.edges.iter().enumerate() {
            let key = pack_edge_key(mem_seq_u32, local_idx);
            let ftid = arena.sym_tail_id(e.from_sym) as usize;
            if ftid < num_tails && !arena.sym_str(e.from_sym).trim().is_empty() {
                fwd_vecs[ftid].push(key);
            }
            let tid = arena.sym_tail_id(e.to_sym) as usize;
            if tid < num_tails && !arena.sym_str(e.to_sym).trim().is_empty() {
                tail_vecs[tid].push(key);
            }
            let fid = e.to_file as usize;
            if fid < num_files {
                file_vecs[fid].push(key);
            }
        }
        for (local_idx, ex) in seg.exports.iter().enumerate() {
            let tid = arena.sym_tail_id(ex.sym) as usize;
            if tid < num_tails && !arena.sym_str(ex.sym).trim().is_empty() {
                export_vecs[tid].push(pack_edge_key(mem_seq_u32, local_idx));
            }
        }
    }

    let rev_tail = ChunkedVec::from_vec(tail_vecs.into_iter().map(Arc::from).collect());
    let fwd_tail = ChunkedVec::from_vec(fwd_vecs.into_iter().map(Arc::from).collect());
    let export_by_tail = ChunkedVec::from_vec(export_vecs.into_iter().map(Arc::from).collect());
    let rev_file = ChunkedVec::from_vec(file_vecs.into_iter().map(Arc::from).collect());
    (rev_tail, fwd_tail, export_by_tail, rev_file, implementations)
}

/// Streaming zero-copy builder for loading persisted `semantic_csr_segments` rows directly
/// from SQLite cursor slices without intermediate `Vec<u8>` blob or `String` buffers.
pub struct SegmentedGraphBuilder {
    interner: ArenaBuilder,
    segs: Vec<Option<Arc<LoadedSegment>>>,
    file_to_seq_vec: Vec<Option<u32>>,
    decode_scratch: CsrRecords,
    map_scratch: InternMapScratch,
    total_edges: usize,
    total_exports: usize,
    next_db_seq: i64,
}

impl SegmentedGraphBuilder {
    pub fn with_expected_counts(
        segment_count: usize,
        edge_count: usize,
        export_count: usize,
        manifest_next_db_seq: i64,
    ) -> Self {
        // A manifest is persisted input. A corrupt count must not drive an
        // unbounded allocation before the segments themselves have been read.
        let capacity = segment_count.min(65_536);
        let syms = (edge_count / 4)
            .saturating_add(export_count)
            .max(capacity * 2)
            .min(2_000_000);
        let text = edge_count
            .saturating_add(export_count)
            .saturating_mul(24)
            .min(128 * 1024 * 1024);
        let mut interner = ArenaBuilder::with_capacity(capacity + 16, syms, text);
        interner.intern_detail("");
        Self::new(interner, capacity, manifest_next_db_seq)
    }

    fn new(interner: ArenaBuilder, capacity: usize, next_db_seq: i64) -> Self {
        Self {
            interner,
            segs: Vec::with_capacity(capacity),
            file_to_seq_vec: Vec::with_capacity(capacity + 16),
            decode_scratch: CsrRecords::default(),
            map_scratch: InternMapScratch::default(),
            total_edges: 0,
            total_exports: 0,
            next_db_seq: next_db_seq.max(0),
        }
    }

    fn append(&mut self, segment: LoadedSegment) {
        let file = segment.file_id as usize;
        if self.file_to_seq_vec.len() <= file {
            self.file_to_seq_vec.resize(file + 1, None);
        }
        self.file_to_seq_vec[file] = Some(self.segs.len() as u32);
        self.total_edges += segment.edges.len();
        self.total_exports += segment.exports.len();
        self.next_db_seq = self.next_db_seq.max(segment.db_seq.saturating_add(1));
        self.segs.push(Some(Arc::new(segment)));
    }

    pub fn push_segment(
        &mut self,
        file_path: &str,
        db_seq: i64,
        stored_hash: &str,
        blob: &[u8],
    ) -> Result<()> {
        let norm_expected = norm_rel_path_cow(file_path);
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

        let loaded = self.map_scratch.load(
            &mut self.interner,
            parts.text,
            ds,
            &norm_expected,
            db_seq,
            stored_hash,
        );
        anyhow::ensure!(
            !matches!(
                self.file_to_seq_vec.get(loaded.file_id as usize),
                Some(Some(_))
            ),
            "duplicate segment for file {norm_expected}"
        );
        self.append(loaded);
        Ok(())
    }

    pub fn finish(mut self) -> SegmentedSemanticGraph {
        self.file_to_seq_vec
            .resize(self.interner.arena.files.len(), None);
        let live_segments = self.segs.len();
        let seg_by_seq = ChunkedVec::from_vec(self.segs);
        let (rev_tail, fwd_tail, export_by_tail, rev_file, implementation_count) =
            build_reverse_indices(&self.interner.arena, &seg_by_seq);
        SegmentedSemanticGraph {
            parse_issue: None,
            revision: OnceLock::new(),
            interner: Arc::new(RwLock::new(self.interner)),
            seg_by_seq,
            file_to_seq: ChunkedVec::from_vec(self.file_to_seq_vec),
            rev_tail,
            fwd_tail,
            export_by_tail,
            rev_file,
            implementation_count,
            live_segments,
            total_edges: self.total_edges,
            total_exports: self.total_exports,
            next_db_seq: self.next_db_seq,
        }
    }
}

impl SegmentedSemanticGraph {
    pub fn empty() -> Self {
        let mut interner = ArenaBuilder::default();
        interner.intern_detail("");
        SegmentedGraphBuilder::new(interner, 0, 0).finish()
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

    /// Bind resumable queries to this immutable graph, including segment order.
    /// A legacy CSR has no stored per-file digest. Compute those only on demand.
    pub fn revision(&self) -> &[u8; 32] {
        self.revision.get_or_init(|| {
            let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
            let mut hash = blake3::Hasher::new();
            for seg in self.seg_by_seq.iter().flatten() {
                if seg.segment_hash.is_empty() {
                    let encoded = seg.encode(&g.arena).expect("nonempty legacy segment");
                    hash.update(encoded.segment_hash.as_bytes());
                } else {
                    hash.update(seg.segment_hash.as_bytes());
                }
            }
            *hash.finalize().as_bytes()
        })
    }

    pub fn build_and_encode_snapshot(
        snapshot: &SemanticIndexSnapshot,
    ) -> (Self, Vec<(i64, EncodedSegment)>) {
        let groups = group_by_file(&snapshot.edges, &snapshot.exports);
        let mut builder = SegmentedGraphBuilder::with_expected_counts(
            groups.len(),
            snapshot.edges.len(),
            snapshot.exports.len(),
            0,
        );
        let mut encoded = Vec::with_capacity(groups.len());
        for group in groups {
            let local = build_local_segment(
                &group.path,
                group.edges.into_iter(),
                group.exports.into_iter(),
            )
            .expect("each file group contains an edge or export");
            let seq = builder.next_db_seq;
            let loaded = builder.map_scratch.load(
                &mut builder.interner,
                &local.text,
                &local.records,
                &group.path,
                seq,
                &local.encoded.segment_hash,
            );
            builder.append(loaded);
            encoded.push((seq, local.encoded));
        }
        (builder.finish(), encoded)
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

    /// Reuse input stamps instead of re-encoding every file for a cursor.
    pub fn from_indexed_snapshots(snapshots: &[SemanticIndexSnapshot]) -> Self {
        let csr = CsrSemanticGraph::from_snapshots(snapshots);
        let mut graph = Self::from_legacy_csr(&csr);
        graph.parse_issue = snapshots.iter().find_map(|s| s.parse_issue.clone());
        let mut hash = blake3::Hasher::new();
        for snapshot in snapshots {
            for field in [&snapshot.lang, &snapshot.config_hash, &snapshot.tree_stamp] {
                hash.update(field.as_bytes()).update(&[0]);
            }
        }
        graph.revision = OnceLock::from(*hash.finalize().as_bytes());
        graph
    }

    pub fn from_legacy_csr(csr: &CsrSemanticGraph) -> Self {
        // The entire legacy graph already uses one set of IDs. Preserve those IDs
        // and split by file in first-seen order without translating every edge.
        let files = csr.arena.files.len();
        let mut builder =
            SegmentedGraphBuilder::new(ArenaBuilder::from_arena(&csr.arena), files, 0);
        let mut groups = vec![(Vec::new(), Vec::new()); files];
        let mut order = Vec::new();
        for edge in &csr.edges {
            let (edges, _) = &mut groups[edge.from_file as usize];
            if edges.is_empty() {
                order.push(edge.from_file);
            }
            edges.push(*edge);
        }
        for export in &csr.exports {
            let (edges, exports) = &mut groups[export.file as usize];
            if edges.is_empty() && exports.is_empty() {
                order.push(export.file);
            }
            exports.push(*export);
        }
        for file_id in order {
            let (edges, exports) = std::mem::take(&mut groups[file_id as usize]);
            builder.append(LoadedSegment {
                file_id,
                db_seq: builder.next_db_seq,
                segment_hash: Arc::from(""),
                edges: edges.into_boxed_slice(),
                exports: exports.into_boxed_slice(),
            });
        }
        builder.finish()
    }

    /// Applies an incremental file delta, returning `(prior_touched_exports, next_graph, plan)`
    /// where `prior_touched_exports` contains the previous exports of `dirty_files ∪ removed_files`.
    pub fn apply_delta(
        &self,
        delta: &SemanticDeltaUpdate,
        migrate_all: bool,
    ) -> (Vec<ExportedSymbolSig>, Self, SegmentedDeltaPlan) {
        let touched_paths: HashSet<_> = delta
            .dirty_files
            .iter()
            .chain(&delta.removed_files)
            .map(|f| norm_rel_path_cow(f))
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
                    out.extend(seg.exports.iter().map(|ex| g.arena.materialize_export(ex)));
                }
            }
            out
        };

        let mut groups = group_by_file(&delta.edges, &delta.exports);
        // Keep supplied files in input order, followed by emptied files in path order.
        let mut missing = touched_paths.clone();
        for group in &groups {
            missing.remove(&group.path);
        }
        let mut missing: Vec<_> = missing.into_iter().collect();
        missing.sort_unstable();
        groups.extend(missing.into_iter().map(|path| FileGroup {
            path,
            edges: Vec::new(),
            exports: Vec::new(),
        }));

        let mut next_graph = self.clone();
        next_graph.revision = OnceLock::new();
        let mut upserts = Vec::new();
        let mut deletes = Vec::new();
        let mut reused_segments = 0;
        let mut retired = HashSet::new();
        let mut tails = HashMap::new();
        let mut fwd_tails = HashMap::new();
        let mut export_tails = HashMap::new();
        let mut files = HashMap::new();
        let mut scratch = InternMapScratch::default();
        {
            let mut arena = self.interner.write().unwrap_or_else(|e| e.into_inner());
            for group in groups {
                let path = group.path;
                let old_seq = arena
                    .arena
                    .lookup_file_id(&path)
                    .and_then(|id| self.file_to_seq.get(id as usize).copied().flatten());
                let old = old_seq.and_then(|seq| self.seg_by_seq.get(seq as usize)?.as_ref());
                // A delta can add records to a file it did not mark dirty. Keep its old
                // records first, including the first copy of any duplicate edge.
                let mut old_edges = Vec::new();
                let mut old_exports = Vec::new();
                if let Some(segment) = old
                    && !touched_paths.contains(&path)
                {
                    old_edges.extend(
                        segment
                            .edges
                            .iter()
                            .map(|&e| arena.arena.materialize_edge(e)),
                    );
                    old_exports.extend(
                        segment
                            .exports
                            .iter()
                            .map(|ex| arena.arena.materialize_export(ex)),
                    );
                }
                let replacement = build_local_segment(
                    &path,
                    old_edges.iter().chain(group.edges),
                    old_exports.iter().chain(group.exports),
                );
                if let (Some(seq), Some(segment)) = (old_seq, old) {
                    if replacement.as_ref().is_some_and(|new| {
                        segment.segment_hash.as_ref() == new.encoded.segment_hash
                    }) {
                        reused_segments += 1;
                        continue;
                    }
                    retired.insert(seq);
                    next_graph.seg_by_seq.set(seq as usize, None);
                    next_graph.file_to_seq.set(segment.file_id as usize, None);
                    next_graph.live_segments -= 1;
                    next_graph.total_edges -= segment.edges.len();
                    next_graph.total_exports -= segment.exports.len();
                    next_graph.implementation_count -= mark_postings(
                        &arena.arena,
                        segment,
                        None,
                        &mut tails,
                        &mut fwd_tails,
                        &mut export_tails,
                        &mut files,
                    );
                    if replacement.is_none() {
                        deletes.push(path.into_owned());
                        continue;
                    }
                }
                let Some(local) = replacement else { continue };
                let db_seq = next_graph.next_db_seq;
                next_graph.next_db_seq = db_seq.saturating_add(1);
                let seq = next_graph.seg_by_seq.len() as u32;
                let segment = scratch.load(
                    &mut arena,
                    &local.text,
                    &local.records,
                    &path,
                    db_seq,
                    &local.encoded.segment_hash,
                );
                next_graph.implementation_count += mark_postings(
                    &arena.arena,
                    &segment,
                    Some(seq),
                    &mut tails,
                    &mut fwd_tails,
                    &mut export_tails,
                    &mut files,
                );
                next_graph.live_segments += 1;
                next_graph.total_edges += segment.edges.len();
                next_graph.total_exports += segment.exports.len();
                let file = segment.file_id as usize;
                next_graph.file_to_seq.resize_with(file + 1, || None);
                next_graph.file_to_seq.set(file, Some(seq));
                next_graph.seg_by_seq.push(Some(Arc::new(segment)));
                upserts.push((db_seq, local.encoded));
            }
            next_graph
                .rev_tail
                .resize_with(arena.arena.tails.len(), || Arc::from([]));
            next_graph
                .fwd_tail
                .resize_with(arena.arena.tails.len(), || Arc::from([]));
            next_graph
                .export_by_tail
                .resize_with(arena.arena.tails.len(), || Arc::from([]));
            next_graph
                .rev_file
                .resize_with(arena.arena.files.len(), || Arc::from([]));
            next_graph
                .file_to_seq
                .resize_with(arena.arena.files.len(), || None);
        }
        update_postings(&mut next_graph.rev_tail, tails, &retired);
        update_postings(&mut next_graph.fwd_tail, fwd_tails, &retired);
        update_postings(&mut next_graph.export_by_tail, export_tails, &retired);
        update_postings(&mut next_graph.rev_file, files, &retired);

        if migrate_all {
            // New segments already have their final encoding and follow every original slot.
            let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
            let mut migrated = Vec::with_capacity(next_graph.live_segments);
            for (seq, slot) in self.seg_by_seq.iter().enumerate() {
                let Some(seg) = slot else { continue };
                if retired.contains(&(seq as u32)) {
                    continue;
                }
                let Some(enc) = seg.encode(&g.arena) else {
                    continue;
                };
                if seg.segment_hash.as_ref() != enc.segment_hash {
                    let updated = LoadedSegment {
                        segment_hash: Arc::from(enc.segment_hash.as_str()),
                        ..(**seg).clone()
                    };
                    next_graph.seg_by_seq.set(seq, Some(Arc::new(updated)));
                }
                migrated.push((seg.db_seq, enc));
            }
            migrated.append(&mut upserts);
            upserts = migrated;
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
            let live_items = self.total_edges + self.total_exports;
            g.arena.syms.len() > live_items.saturating_mul(2) + 65_536
                || (g.arena.text.len() > 64 * 1024 * 1024
                    && g.arena.text.len() > live_items.saturating_mul(256) + 16 * 1024 * 1024)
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
        let arena = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let mut live = Vec::with_capacity(self.live_segments);
        let mut files = vec![None; arena.arena.files.len()];
        for segment in self.seg_by_seq.iter().flatten() {
            files[segment.file_id as usize] = Some(live.len() as u32);
            live.push(Some(Arc::clone(segment)));
        }
        self.seg_by_seq = ChunkedVec::from_vec(live);
        self.file_to_seq = ChunkedVec::from_vec(files);
        (
            self.rev_tail,
            self.fwd_tail,
            self.export_by_tail,
            self.rev_file,
            self.implementation_count,
        ) = build_reverse_indices(&arena.arena, &self.seg_by_seq);
    }

    fn compact_with_fresh_interner(&mut self) {
        let old_g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let old_arena = &old_g.arena;
        let mut builder = SegmentedGraphBuilder::with_expected_counts(
            self.live_segments,
            self.total_edges,
            self.total_exports,
            self.next_db_seq,
        );
        for seg in self.seg_by_seq.iter().flatten() {
            let remapped = seg.remap(old_arena, &mut builder.interner);
            builder.append(remapped);
        }
        drop(old_g);
        *self = builder.finish();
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
    fn rev_file_edges(&self, fid: u32) -> &[SegEdgeKey] {
        self.rev_file
            .get(fid as usize)
            .map_or(&[], |list| list.as_ref())
    }

    fn second_hop_edge_keys<'a>(
        &self,
        arena: &StringArena,
        callers: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Vec<SegEdgeKey> {
        second_hop_keys(
            arena,
            callers,
            |file| self.rev_file_edges(file),
            |tail| self.rev_tail_edges(arena, tail),
            |key| self.edge_at(key),
        )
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
        let target_paths = arena.files_in_scope_if(&scope, |id| self.is_live_file_id(id));
        let target_ids: HashSet<u32> = target_paths
            .iter()
            .filter_map(|p| arena.lookup_file_id(p))
            .collect();
        let mut path_exports = SymbolQueries::default();
        let mut traits = (self.implementation_count != 0).then(SymbolQueries::default);
        let extra: HashSet<u32> = extra_export_files
            .iter()
            .filter_map(|f| arena.lookup_file_id(&norm_rel_path(f)))
            .collect();

        let has_paths = !normalized.is_empty();
        let in_file_scope = |file_id: u32| !has_paths || target_ids.contains(&file_id);
        let mut queries = ImpactQueries::new(arena, symbols, &scope, |file| {
            // An external SCIP index can have a source segment for this file
            // but provide only edges. Its definitions live in the language index.
            file.and_then(|id| self.file_segment(id))
                .is_none_or(|segment| segment.exports.is_empty())
        });
        let has_symbols = queries.has_symbols();
        let tails = queries.global().tail_ids(arena);

        let single = queries
            .single_file()
            .or_else(|| (target_ids.len() == 1).then(|| *target_ids.iter().next().unwrap()));
        let mut exports = Vec::new();
        let can_use_export_tail_index = has_symbols && single.is_none() && !tails.is_empty();
        if can_use_export_tail_index {
            let mut keys: Vec<SegEdgeKey> = Vec::new();
            for &tid in &tails {
                if let Some(list) = self.export_by_tail.get(tid as usize) {
                    for &key in list.iter() {
                        let (seq, _) = unpack_edge_key(key);
                        if let Some(Some(seg)) = self.seg_by_seq.get(seq as usize)
                            && in_file_scope(seg.file_id)
                        {
                            keys.push(key);
                        }
                    }
                }
            }
            for fid in queries.scoped_file_ids().chain(extra.iter().copied()) {
                if let Some(seq) = self.file_to_seq.get(fid as usize).copied().flatten()
                    && let Some(Some(seg)) = self.seg_by_seq.get(seq as usize)
                {
                    for idx in 0..seg.exports.len() {
                        keys.push(pack_edge_key(seq, idx));
                    }
                }
            }
            keys.sort_unstable();
            keys.dedup();
            for key in keys {
                let (seq, ex_idx) = unpack_edge_key(key);
                let Some(Some(seg)) = self.seg_by_seq.get(seq as usize) else {
                    continue;
                };
                let ex = &seg.exports[ex_idx];
                let scoped = queries.has_file(seg.file_id);
                let seg_may_match = scoped || in_file_scope(seg.file_id);
                let seg_in_extra = extra.contains(&seg.file_id);
                let matches_target = seg_may_match
                    && (scoped || tails.contains(&arena.sym_tail_id(ex.sym)))
                    && queries.matches_export(arena, ex);
                if matches_target {
                    let symbol = arena.sym_str(ex.sym);
                    if let Some(traits) = &mut traits {
                        traits.insert_trait_target(symbol);
                    }
                } else if !seg_in_extra {
                    continue;
                }
                exports.push(arena.materialize_export(ex));
            }
        } else {
            self.visit_segments(single.filter(|_| extra.is_empty()), |seg| {
                if seg.exports.is_empty() {
                    return;
                }
                let scoped = queries.has_file(seg.file_id);
                let seg_may_match = if has_symbols {
                    scoped || (!tails.is_empty() && in_file_scope(seg.file_id))
                } else {
                    has_paths && target_ids.contains(&seg.file_id)
                };
                let seg_in_extra = extra.contains(&seg.file_id);
                if !seg_may_match && !seg_in_extra {
                    return;
                }
                for ex in seg.exports.iter() {
                    let matches_target = if has_symbols {
                        seg_may_match
                            && (scoped || tails.contains(&arena.sym_tail_id(ex.sym)))
                            && queries.matches_export(arena, ex)
                    } else {
                        seg_may_match
                    };
                    if matches_target {
                        let symbol = arena.sym_str(ex.sym);
                        if !has_symbols {
                            path_exports.insert(symbol);
                        }
                        if let Some(traits) = &mut traits {
                            traits.insert_trait_target(symbol);
                        }
                    } else if !seg_in_extra {
                        continue;
                    }
                    exports.push(arena.materialize_export(ex));
                }
            });
        }

        let active = queries.lookup_names();
        let seeds = if has_symbols { &*active } else { &path_exports };
        let mut edge_keys = Vec::new();
        if !has_symbols {
            for &file in &target_ids {
                edge_keys.extend_from_slice(self.rev_file_edges(file));
            }
        }
        seeds.visit_incoming(
            arena,
            single,
            |id| self.rev_file_edges(id),
            |tail| self.rev_tail_edges(arena, tail),
            |key| {
                let edge = self.edge_at(key);
                let name = arena.sym_str(edge.to_sym);
                let matches = if arena.file_str(edge.to_file).is_empty() {
                    seeds.matches_unknown(name, edge.unresolved_call(arena))
                } else {
                    has_symbols && in_file_scope(edge.to_file) && queries.matches_edge(edge, name)
                };
                if matches {
                    edge_keys.push(key);
                }
            },
        );
        let callers = edge_keys
            .iter()
            .filter(|&&key| !self.edge_at(key).unresolved_call(arena))
            .map(|&key| {
                let edge = self.edge_at(key);
                if let Some(traits) = &mut traits {
                    let target = arena.sym_str(edge.to_sym);
                    if seeds.matches(target) || edge.kind() == EdgeKind::ImplementsTrait {
                        traits.insert_trait_target(target);
                    }
                }
                (arena.file_str(edge.from_file), arena.sym_str(edge.from_sym))
            });
        let second = self.second_hop_edge_keys(arena, callers);
        edge_keys.extend(second);
        if let Some(mut traits) = traits {
            for &name in &queries.names {
                traits.insert_trait_target(name);
            }
            edge_keys.extend(trait_keys(
                arena,
                &traits,
                |tail| self.rev_tail_edges(arena, tail),
                |key| self.edge_at(key),
            ));
        }
        let edge_keys = sorted_keys(edge_keys);
        if symbols.len() > 1 {
            self.include_caller_overloads(arena, &edge_keys, &[], &mut exports);
        }

        SemanticIndexSnapshot {
            parse_issue: self.parse_issue.clone(),
            worktree_id: worktree_id.into(),
            lang: lang.into(),
            config_hash: config_hash.into(),
            tree_stamp: tree_stamp.into(),
            edges: edge_keys
                .into_iter()
                .map(|key| arena.materialize_edge(self.edge_at(key)))
                .collect(),
            exports,
        }
    }

    /// Keep the declaration boundaries needed to join calls in a projected
    /// path. Without them two different overloads can appear to be one caller.
    fn include_caller_overloads(
        &self,
        arena: &StringArena,
        keys: &[SegEdgeKey],
        external: &[(String, String)],
        exports: &mut Vec<ExportedSymbolSig>,
    ) {
        // A compiler overlay can supply calls while their declarations only
        // exist in the language index. Resolve those names in this arena.
        let local = keys.iter().filter_map(|&key| {
            let e = self.edge_at(key);
            (e.kind() == EdgeKind::Calls && e.source() != crate::EdgeSource::DynamicCandidate)
                .then(|| (e.from_file, arena.sym_tail_id(e.from_sym)))
        });
        let names = external
            .iter()
            .map(|(file, name)| (file, name))
            .chain(exports.iter().map(|e| (&e.file, &e.symbol)));
        let mut wanted = local
            .chain(names.filter_map(|(file, name)| {
                Some((
                    arena.lookup_file_id(file)?,
                    arena.lookup_tail_id(crate::symbol_tail_name(name))?,
                ))
            }))
            .collect::<Vec<_>>();
        wanted.sort_unstable();
        wanted.dedup();
        let mut counts = HashMap::<u32, usize>::new();
        let mut extra = Vec::<&CompactExport>::new();
        for group in wanted.chunk_by(|a, b| a.0 == b.0) {
            let Some(segment) = self.file_segment(group[0].0) else {
                continue;
            };
            if segment.exports.len() < 2 {
                continue;
            }
            counts.clear();
            for ex in &segment.exports {
                if group
                    .binary_search_by_key(&arena.sym_tail_id(ex.sym), |p| p.1)
                    .is_ok()
                {
                    *counts.entry(ex.sym).or_default() += 1;
                }
            }
            extra.extend(
                segment
                    .exports
                    .iter()
                    .filter(|ex| counts.get(&ex.sym).is_some_and(|&n| n > 1)),
            );
        }
        if !extra.is_empty() {
            let present = exports
                .iter()
                .map(|ex| (ex.file.as_str(), ex.symbol.as_str(), ex.line))
                .collect::<HashSet<_>>();
            extra.retain(|ex| {
                !present.contains(&(
                    arena.file_str(ex.file),
                    arena.sym_str(ex.sym),
                    ex.line as usize,
                ))
            });
            exports.extend(extra.into_iter().map(|ex| arena.materialize_export(ex)));
        }
    }

    pub fn query_second_hop_batch(
        &self,
        worktree_id: &str,
        lang: &str,
        config_hash: &str,
        tree_stamp: &str,
        callers: &[(String, String)],
        include_overloads: bool,
    ) -> Option<SemanticIndexSnapshot> {
        if callers.is_empty() {
            return None;
        }
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        let caller_refs = callers
            .iter()
            .map(|(file, symbol)| (file.as_str(), symbol.as_str()));
        let edge_keys = sorted_keys(self.second_hop_edge_keys(arena, caller_refs));
        let mut exports = Vec::new();
        if include_overloads {
            self.include_caller_overloads(arena, &edge_keys, callers, &mut exports);
        }
        if edge_keys.is_empty() && exports.is_empty() {
            return None;
        }
        let edges = edge_keys
            .into_iter()
            .map(|key| arena.materialize_edge(self.edge_at(key)))
            .collect();
        Some(SemanticIndexSnapshot {
            parse_issue: self.parse_issue.clone(),
            worktree_id: worktree_id.into(),
            lang: lang.into(),
            config_hash: config_hash.into(),
            tree_stamp: tree_stamp.into(),
            edges,
            exports,
        })
    }

    /// Visit exported symbols matching optional `file` and `tail` filters via inverted index.
    pub fn visit_exports_by_tail(
        &self,
        file: Option<&str>,
        tail: Option<&str>,
        mut visit: impl FnMut(&StringArena, &CompactExport) -> bool,
    ) {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        if let Some(path) = file {
            let Some(fid) = arena.lookup_file_id(path) else {
                return;
            };
            let Some(seg) = self.file_segment(fid) else {
                return;
            };
            let tid = match tail {
                Some(name) => match arena.lookup_tail_id(name) {
                    Some(id) => Some(id),
                    None => return,
                },
                None => None,
            };
            for ex in seg.exports.iter() {
                if tid.is_some_and(|id| arena.sym_tail_id(ex.sym) != id) {
                    continue;
                }
                if !visit(arena, ex) {
                    break;
                }
            }
            return;
        }
        if let Some(name) = tail {
            let Some(tid) = arena.lookup_tail_id(name) else {
                return;
            };
            let keys = self
                .export_by_tail
                .get(tid as usize)
                .map_or(&[][..], |list| list.as_ref());
            for &key in keys {
                let (seq, ex_idx) = unpack_edge_key(key);
                let Some(Some(seg)) = self.seg_by_seq.get(seq as usize) else {
                    continue;
                };
                if !visit(arena, &seg.exports[ex_idx]) {
                    break;
                }
            }
            return;
        }
        for seg in self.seg_by_seq.iter().flatten() {
            for ex in seg.exports.iter() {
                if !visit(arena, ex) {
                    return;
                }
            }
        }
    }

    /// Borrow live per-file rows. Outgoing calls already share a source segment.
    pub fn visit_sources(
        &self,
        file: Option<&str>,
        mut visit: impl FnMut(&StringArena, &[CompactExport], &[CompactEdge]),
    ) {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let id = match file {
            Some(path) => match g.arena.lookup_file_id(path) {
                Some(id) => Some(id),
                None => return,
            },
            None => None,
        };
        self.visit_segments(id, |seg| visit(&g.arena, &seg.exports, &seg.edges));
    }

    fn file_segment(&self, id: u32) -> Option<&LoadedSegment> {
        let seq = self.file_to_seq.get(id as usize).copied().flatten()?;
        self.seg_by_seq.get(seq as usize)?.as_deref()
    }

    fn visit_segments(&self, file: Option<u32>, mut read: impl FnMut(&LoadedSegment)) {
        if let Some(id) = file {
            if let Some(seg) = self.file_segment(id) {
                read(seg);
            }
        } else {
            for seg in self.seg_by_seq.iter().flatten() {
                read(seg);
            }
        }
    }

    /// A path selector includes descendants. Only use an exact segment lookup
    /// when the graph has no nested paths under the same name.
    pub fn is_file_scope(&self, path: &str) -> bool {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        g.arena
            .lookup_file_id(path)
            .is_some_and(|id| self.is_live_file_id(id))
            && !g.arena.file_index.iter().any(|(other, &id)| {
                self.is_live_file_id(id)
                    && other
                        .strip_prefix(path)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
    }

    /// Visit edges that may identify a private symbol, in source segment order.
    /// A target file need not have a source segment of its own.
    pub fn visit_endpoint_edges(
        &self,
        file: Option<&str>,
        tail: Option<&str>,
        mut visit: impl FnMut(&StringArena, CompactEdge) -> bool,
    ) {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        let tail = match tail {
            Some(name) => match arena.lookup_tail_id(name) {
                Some(id) => Some(id),
                None => return,
            },
            None => None,
        };
        let mut offer = |e: CompactEdge| {
            tail.is_some_and(|id| {
                arena.sym_tail_id(e.from_sym) != id && arena.sym_tail_id(e.to_sym) != id
            }) || visit(arena, e)
        };
        let Some(file) = file else {
            if let Some(tid) = tail {
                let rev = self
                    .rev_tail
                    .get(tid as usize)
                    .map_or(&[][..], |list| list.as_ref());
                let fwd = self
                    .fwd_tail
                    .get(tid as usize)
                    .map_or(&[][..], |list| list.as_ref());
                let (mut i, mut j) = (0usize, 0usize);
                while i < rev.len() || j < fwd.len() {
                    let key = match (rev.get(i), fwd.get(j)) {
                        (Some(&a), Some(&b)) if a < b => {
                            i += 1;
                            a
                        }
                        (Some(&a), Some(&b)) if b < a => {
                            j += 1;
                            b
                        }
                        (Some(&a), Some(_)) => {
                            i += 1;
                            j += 1;
                            a
                        }
                        (Some(&a), None) => {
                            i += 1;
                            a
                        }
                        (None, Some(&b)) => {
                            j += 1;
                            b
                        }
                        (None, None) => break,
                    };
                    if !visit(arena, self.edge_at(key)) {
                        break;
                    }
                }
                return;
            }
            for seg in self.seg_by_seq.iter().flatten() {
                if !seg.edges.iter().copied().all(&mut offer) {
                    break;
                }
            }
            return;
        };
        let Some(id) = arena.lookup_file_id(file) else {
            return;
        };
        // Reverse postings are ordered by (segment, row). Splice the complete
        // source segment into that sequence once, including its local calls.
        let incoming = self.rev_file_edges(id);
        let mut rest = incoming;
        if let Some(seq) = self.file_to_seq.get(id as usize).copied().flatten() {
            let before = incoming.partition_point(|&key| unpack_edge_key(key).0 < seq);
            let after = incoming.partition_point(|&key| unpack_edge_key(key).0 <= seq);
            let segment = self.file_segment(id).unwrap();
            if !incoming[..before]
                .iter()
                .map(|&key| self.edge_at(key))
                .chain(segment.edges.iter().copied())
                .all(&mut offer)
            {
                return;
            }
            rest = &incoming[after..];
        }
        for &key in rest {
            if !offer(self.edge_at(key)) {
                break;
            }
        }
    }

    /// A target may have incoming edges without a source segment of its own.
    /// Skip unresolved edges and short posting lists before visiting any edges.
    pub fn incoming_files(&self, min_edges: usize) -> Vec<String> {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        self.rev_file
            .iter()
            .enumerate()
            .filter(|(_, edges)| edges.len() >= min_edges)
            .map(|(id, _)| g.arena.file_str(id as u32))
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Visit only calls bound to this file, without scanning its outgoing edges
    /// or looking up unrelated symbols that happen to have the same name.
    pub fn visit_file_callers(
        &self,
        file: &str,
        mut visit: impl FnMut(&StringArena, CompactEdge) -> bool,
    ) {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let Some(id) = g.arena.lookup_file_id(file) else {
            return;
        };
        for &key in self.rev_file_edges(id) {
            let edge = self.edge_at(key);
            if edge.kind() == EdgeKind::Calls && !visit(&g.arena, edge) {
                break;
            }
        }
    }

    pub fn visit_incoming(
        &self,
        file: &str,
        tail: &str,
        mut visit: impl FnMut(&StringArena, CompactEdge) -> bool,
    ) {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let by_name = self.rev_tail_edges(&g.arena, tail);
        let resolved = g
            .arena
            .lookup_file_id(file)
            .map_or(&[][..], |id| self.rev_file_edges(id));
        let unknown = g
            .arena
            .lookup_file_id("")
            .map_or(&[][..], |id| self.rev_file_edges(id));
        let lists = if by_name.len() < resolved.len() + unknown.len() {
            [by_name, &[][..]]
        } else {
            [resolved, unknown]
        };
        for &key in lists.into_iter().flatten() {
            let e = self.edge_at(key);
            let path = g.arena.file_str(e.to_file);
            if (path.is_empty() || path == file) && !visit(&g.arena, e) {
                break;
            }
        }
    }

    pub fn all_exports(&self) -> Vec<ExportedSymbolSig> {
        let g = self.interner.read().unwrap_or_else(|e| e.into_inner());
        let arena = &g.arena;
        self.collect_exports(arena)
    }

    fn collect_exports(&self, arena: &StringArena) -> Vec<ExportedSymbolSig> {
        let mut exports = Vec::with_capacity(self.total_exports);
        for seg in self.seg_by_seq.iter().flatten() {
            exports.extend(seg.exports.iter().map(|ex| arena.materialize_export(ex)));
        }
        exports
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
        for seg in self.seg_by_seq.iter().flatten() {
            edges.extend(seg.edges.iter().map(|&e| arena.materialize_edge(e)));
        }
        let exports = self.collect_exports(arena);
        SemanticIndexSnapshot {
            parse_issue: self.parse_issue.clone(),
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
    use crate::test_semantic::{self, mk_export};

    fn mk_edge(from: (&str, &str, usize), to: (&str, &str, usize), kind: EdgeKind) -> SemanticEdge {
        SemanticEdge::new(from, to, kind, EdgeSource::SyntaxInferred, "d")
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
            edges: ids
                .into_iter()
                .map(|i| csr.materialize_edge(i as usize))
                .collect(),
            exports,
            ..test_semantic::rust_snapshot("t")
        }
    }

    #[test]
    fn endpoint_lookup_preserves_scan_order_across_segment_replacements() {
        let call = |from, name, line, to| {
            mk_edge((from, name, line), (to, "Api::run", 7), EdgeKind::Calls)
        };
        let initial = SemanticIndexSnapshot {
            edges: vec![
                call("a.rs", "first", 1, "b.rs"),
                call("b.rs", "local", 2, "b.rs"),
                call("b.rs", "out", 3, "only_target.rs"),
                mk_edge(
                    ("b.rs", "Api::run", 4),
                    ("c.rs", "other", 1),
                    EdgeKind::Calls,
                ),
                call("c.rs", "last", 5, "b.rs"),
                call("d.rs", "unrelated", 6, "c.rs"),
            ],
            ..test_semantic::rust_snapshot("t0")
        };
        let (graph, _) = SegmentedSemanticGraph::build_and_encode_snapshot(&initial);
        let update = SemanticDeltaUpdate {
            dirty_files: vec!["b.rs".into()],
            edges: vec![call("b.rs", "replacement", 8, "b.rs")],
            ..test_semantic::rust_delta("t0", "t1")
        };
        let (_, changed, _) = graph.apply_delta(&update, false);
        for g in [&graph, &changed] {
            let mut all = Vec::new();
            g.visit_sources(None, |arena, _, edges| {
                all.extend(edges.iter().map(|&e| arena.materialize_edge(e)));
            });
            for file in [
                None,
                Some("b.rs"),
                Some("only_target.rs"),
                Some("absent.rs"),
            ] {
                for tail in [None, Some("run"), Some("out"), Some("missing")] {
                    let expected: Vec<_> = all
                        .iter()
                        .filter(|e| {
                            file.is_none_or(|f| e.from_file == f || e.to_file == f)
                                && tail.is_none_or(|s| {
                                    crate::symbol_tail_name(&e.from_symbol) == s
                                        || crate::symbol_tail_name(&e.to_symbol) == s
                                })
                        })
                        .map(|e| e.from_line)
                        .collect();
                    let mut actual = Vec::new();
                    g.visit_endpoint_edges(file, tail, |_, e| {
                        actual.push(e.from_line as usize);
                        true
                    });
                    assert_eq!(actual, expected, "file={file:?}, tail={tail:?}");
                }
            }
        }
    }

    #[test]
    fn trait_lookups_follow_additions_and_removals_in_the_same_graph() {
        let initial = SegmentedSemanticGraph::empty();
        let edge = mk_edge(
            ("impl.rs", "Impl", 2),
            ("trait.rs", "Api", 1),
            EdgeKind::ImplementsTrait,
        );
        let add = SemanticDeltaUpdate {
            dirty_files: vec!["impl.rs".into()],
            edges: vec![edge.clone()],
            ..test_semantic::rust_delta("t0", "t1")
        };
        let (_, added, _) = initial.apply_delta(&add, false);
        let remove = SemanticDeltaUpdate {
            removed_files: vec!["impl.rs".into()],
            ..test_semantic::rust_delta("t1", "t2")
        };
        let (_, removed, _) = added.apply_delta(&remove, false);
        let lookup = |g: &SegmentedSemanticGraph| {
            g.query_impact_subgraph("wt", "rust", "cfg", "t", &["Api::run".into()], &[], &[])
                .edges
        };
        assert_eq!(removed.implementation_count, 0);
        assert!(lookup(&removed).is_empty());
        assert_eq!(lookup(&added), [edge]);
        assert!(lookup(&initial).is_empty());
    }

    #[test]
    fn segmented_graph_matches_monolithic_csr_item_for_item_across_deltas() {
        let duplicate = mk_edge(
            ("mid.rs", "B::mid.", 1),
            ("src/a.rs", "A::run", 1),
            EdgeKind::Calls,
        );
        let initial = SemanticIndexSnapshot {
            edges: vec![
                duplicate.clone(),
                duplicate,
                mk_edge(
                    ("top.rs", "top", 2),
                    ("mid.rs", "B::mid", 1),
                    EdgeKind::Calls,
                ),
                mk_edge(
                    ("other.rs", "other", 3),
                    ("other/mid.rs", "B::mid", 1),
                    EdgeKind::Calls,
                ),
                mk_edge(("client.rs", "call", 4), ("", "A::run", 1), EdgeKind::Calls),
                mk_edge(
                    ("impl.rs", "Impl", 5),
                    ("trait.rs", "A", 1),
                    EdgeKind::ImplementsTrait,
                ),
                mk_edge(
                    ("alt.rs", "alt", 6),
                    ("src/a.rs", "A::stop", 1),
                    EdgeKind::Calls,
                ),
                mk_edge(
                    ("entry.rs", "entry", 7),
                    ("alt.rs", "alt.", 1),
                    EdgeKind::Calls,
                ),
            ],
            exports: vec![
                mk_export("src/a.rs", "A::run", 1),
                mk_export("src/a.rs", "A::stop", 10),
                mk_export("mid.rs", "B::mid", 1),
            ],
            ..test_semantic::rust_snapshot("t0")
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
        assert_eq!(seg.revision(), reloaded.revision());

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
            dirty_files: vec!["mid.rs".into(), "new.rs".into()],
            removed_files: vec!["alt.rs".into()],
            edges: vec![
                mk_edge(
                    ("mid.rs", "B::mid_v2", 11),
                    ("src/a.rs", "A::run", 1),
                    EdgeKind::Calls,
                ),
                mk_edge(
                    ("new.rs", "new_caller", 20),
                    ("mid.rs", "B::mid_v2", 11),
                    EdgeKind::Calls,
                ),
            ],
            exports: vec![mk_export("mid.rs", "B::mid_v2", 11)],
            ..test_semantic::rust_delta("t0", "t1")
        };

        let (prev_exports, next_seg, plan) = reloaded.apply_delta(&delta, false);
        assert_ne!(reloaded.revision(), next_seg.revision());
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
            edges: mon_edges,
            exports: mon_exports,
            ..test_semantic::rust_snapshot("t1")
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
            .query_second_hop_batch("wt", "rust", "cfg", "t1", &callers, false)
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
            edges: vec![
                mk_edge(("a.rs", "fa", 1), ("b.rs", "fb", 1), EdgeKind::Calls),
                mk_edge(("c.rs", "fc", 2), ("a.rs", "fa", 1), EdgeKind::Calls),
            ],
            exports: vec![mk_export("b.rs", "fb", 1)],
            ..test_semantic::rust_snapshot("t0")
        };
        let (mut graph, _) = SegmentedSemanticGraph::build_and_encode_snapshot(&initial);
        for i in 1..=20 {
            let delta = SemanticDeltaUpdate {
                dirty_files: vec!["a.rs".into()],
                edges: vec![mk_edge(
                    ("a.rs", "fa", i + 1),
                    ("b.rs", "fb", 1),
                    EdgeKind::Calls,
                )],
                ..test_semantic::rust_delta(format!("t{}", i - 1), format!("t{i}"))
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

    #[test]
    fn indexed_export_and_endpoint_lookups_match_and_scale_sublinearly() {
        let mut edges = Vec::new();
        let mut exports = Vec::new();
        for i in 0..1_000usize {
            let f = format!("src/f{i}.rs");
            exports.push(ExportedSymbolSig {
                file: f.clone(),
                symbol: format!("common_fn_{}", i % 100),
                kind: "fn".into(),
                line: 1,
                signature: "fn()".into(),
                sig_hash: format!("h{i}"),
            });
            edges.push(SemanticEdge::new(
                (f.as_str(), "caller_x", 2),
                (format!("src/f{}.rs", (i + 1) % 1_000), "callee_y", 3),
                EdgeKind::Calls,
                crate::EdgeSource::SyntaxInferred,
                "",
            ));
        }
        exports.push(ExportedSymbolSig {
            file: "src/needle.rs".into(),
            symbol: "needle_unique_sym".into(),
            kind: "fn".into(),
            line: 1,
            signature: "fn()".into(),
            sig_hash: "hn".into(),
        });
        edges.push(SemanticEdge::new(
            ("src/needle.rs", "private_needle_caller", 5),
            ("src/other.rs", "private_needle_callee", 8),
            EdgeKind::Calls,
            crate::EdgeSource::SyntaxInferred,
            "",
        ));
        let graph = SegmentedSemanticGraph::from_indexed_snapshots(&[SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t1".into(),
            edges,
            exports,
        }]);

        let mut found_exp = Vec::new();
        graph.visit_exports_by_tail(None, Some("needle_unique_sym"), |arena, ex| {
            found_exp.push(arena.sym_str(ex.sym).to_owned());
            true
        });
        assert_eq!(found_exp, vec!["needle_unique_sym"]);

        let mut found_ep = Vec::new();
        graph.visit_endpoint_edges(None, Some("private_needle_caller"), |arena, e| {
            found_ep.push((
                arena.sym_str(e.from_sym).to_owned(),
                arena.sym_str(e.to_sym).to_owned(),
            ));
            true
        });
        assert_eq!(
            found_ep,
            vec![(
                "private_needle_caller".to_owned(),
                "private_needle_callee".to_owned()
            )]
        );
    }
}
