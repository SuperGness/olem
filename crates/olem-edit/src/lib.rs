mod position_map;
pub mod sidecar;

use anyhow::{Context, Result};
use olem_graph::outline::{
    find_import_block_span_with_tree, leading_attributed_start_byte_with_offsets, walk_preorder,
};
use olem_graph::{SymbolSpan, find_symbol_spans_in, is_sensitive_path, ts_language};
use olem_proto::{
    ApplyRequest, ApplyResponse, AstDiagnostic, DecodedFile, EditStatus, EditedFileSummary,
    FailedFileEdit, FileEdit, GrammarId, LineEnding, TextBlock, VerifyStatus,
};
use position_map::PositionMap;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tree_sitter::{InputEdit, Node, Parser, Point, Tree};

thread_local! {
    static EDIT_PARSERS: RefCell<HashMap<GrammarId, Parser>> = RefCell::new(HashMap::new());
    #[cfg(test)]
    static PARSE_CALL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn parse_with_pooled_parser(
    grammar: GrammarId,
    text: &str,
    old_tree: Option<&Tree>,
) -> Option<Tree> {
    #[cfg(test)]
    PARSE_CALL_COUNT.with(|c| c.set(c.get() + 1));

    EDIT_PARSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            if let std::collections::hash_map::Entry::Vacant(v) = map.entry(grammar) {
                let lang = ts_language(grammar)?;
                let mut p = Parser::new();
                p.set_language(&lang).ok()?;
                v.insert(p);
            }
            let parser = map.get_mut(&grammar)?;
            parser.reset();
            let tree = parser.parse(text, old_tree);
            parser.reset();
            return tree;
        }
        let lang = ts_language(grammar)?;
        let mut p = Parser::new();
        p.set_language(&lang).ok()?;
        p.parse(text, old_tree)
    })
}

struct Replacement<'a> {
    start: usize,
    end: usize,
    text: &'a str,
    append_lf: bool,
}

fn normalize_lf(text: &str) -> Cow<'_, str> {
    if text.as_bytes().contains(&b'\r') {
        Cow::Owned(text.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

struct StagedFile {
    rel_path: String,
    abs_path: PathBuf,
    existed_before: bool,
    grammar: GrammarId,
    decoded: DecodedFile,
    original_bytes: Vec<u8>,
    original_hash: String,
    original_mode: u32,
    original_line_offsets: Vec<usize>,
    current_text: String,
    line_offsets: Vec<usize>,
    position_map: PositionMap,
    track_position_map: bool,
    syntax: StagedSyntax,
}

struct CachedSymbols {
    spans: Vec<SymbolSpan>,
    synced_tree: Tree,
    synced_text_len: usize,
    synced_line_offsets_len: usize,
    dirty_window: Option<(usize, usize)>,
}

struct StagedSyntax {
    grammar: GrammarId,
    grammar_supported: bool,
    baseline_parsed: bool,
    baseline: Option<Tree>,
    current: Option<Tree>,
    dirty: bool,
    cached_symbols: Option<CachedSymbols>,
    fallback_symbols: Option<Vec<SymbolSpan>>,
}

impl StagedSyntax {
    #[cfg(test)]
    fn new(grammar: GrammarId, text: &str) -> Self {
        let grammar_supported = ts_language(grammar).is_some();
        let baseline = if grammar_supported {
            parse_with_pooled_parser(grammar, text, None)
        } else {
            None
        };
        Self {
            grammar,
            grammar_supported,
            baseline_parsed: true,
            current: baseline.clone(),
            baseline,
            dirty: false,
            cached_symbols: None,
            fallback_symbols: None,
        }
    }

    fn new_lazy(grammar: GrammarId) -> Self {
        let grammar_supported = ts_language(grammar).is_some();
        Self {
            grammar,
            grammar_supported,
            baseline_parsed: false,
            baseline: None,
            current: None,
            dirty: true,
            cached_symbols: None,
            fallback_symbols: None,
        }
    }

    fn refresh(&mut self, text: &str) {
        if self.dirty {
            let next = if self.grammar_supported {
                parse_with_pooled_parser(self.grammar, text, self.current.as_ref())
            } else {
                None
            };
            if let (Some(old_edited), Some(new_tree), Some(cache)) = (
                self.current.as_ref(),
                next.as_ref(),
                self.cached_symbols.as_mut(),
            ) {
                for r in old_edited.changed_ranges(new_tree) {
                    cache.dirty_window = Some(match cache.dirty_window {
                        None => (r.start_byte, r.end_byte),
                        Some((lo, hi)) => (lo.min(r.start_byte), hi.max(r.end_byte)),
                    });
                }
            }
            self.current = next;
            self.dirty = false;
        }
    }

    fn ensure_baseline(&mut self, original_text: &str) {
        if !self.baseline_parsed {
            self.baseline = if self.grammar_supported {
                parse_with_pooled_parser(self.grammar, original_text, None)
            } else {
                None
            };
            self.baseline_parsed = true;
        }
    }

    fn reset_to_baseline(&mut self, original_text: &str) {
        self.ensure_baseline(original_text);
        self.current = self.baseline.clone();
        self.dirty = false;
        self.cached_symbols = None;
        self.fallback_symbols = None;
    }

    #[inline]
    fn record_symbol_dirty_edit(&mut self, start: usize, old_end: usize, new_end: usize) {
        self.fallback_symbols = None;
        if let Some(cache) = self.cached_symbols.as_mut() {
            let delta = new_end as isize - old_end as isize;
            cache.dirty_window = Some(match cache.dirty_window {
                None => (start, new_end),
                Some((lo, hi)) => (lo.min(start), hi.max(old_end).wrapping_add_signed(delta)),
            });
        }
    }
}

fn expand_root_child_bounds(tree: &Tree, mut lo: usize, mut hi: usize) -> (usize, usize) {
    let root = tree.root_node();
    let mut cursor = root.walk();
    if cursor.goto_first_child_for_byte(lo).is_some() {
        loop {
            let node = cursor.node();
            let ns = node.start_byte();
            let ne = node.end_byte();
            if ns >= hi && (lo < hi || ns > lo) {
                break;
            }
            if ns < hi && ne > lo {
                lo = lo.min(ns);
                hi = hi.max(ne);
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    (lo, hi)
}

impl StagedFile {
    fn line_bounds_to_byte_range(&self, s: Option<usize>, e: Option<usize>) -> (usize, usize) {
        line_bounds_to_byte_range_indexed(&self.line_offsets, self.current_text.len(), s, e)
    }
    fn original_line_bounds_to_byte_range(
        &self,
        s: Option<usize>,
        e: Option<usize>,
    ) -> (usize, usize) {
        line_bounds_to_byte_range_indexed(
            &self.original_line_offsets,
            self.decoded.text.len(),
            s,
            e,
        )
    }
    fn original_line_count(&self) -> usize {
        line_count_from_offsets(&self.original_line_offsets, self.decoded.text.len())
    }
    fn byte_offset_to_line(&self, offset: usize) -> usize {
        byte_offset_to_line_indexed(&self.line_offsets, self.current_text.len(), offset)
    }

    fn record_tree_edit(&mut self, start: usize, end: usize, replacement: &str) {
        if let Some(tree) = self.syntax.current.as_mut() {
            let (sp, oep) = (
                point_from_line_offsets(&self.line_offsets, start.min(self.current_text.len())),
                point_from_line_offsets(&self.line_offsets, end.min(self.current_text.len())),
            );
            tree.edit(&InputEdit {
                start_byte: start,
                old_end_byte: end,
                new_end_byte: start + replacement.len(),
                start_position: sp,
                old_end_position: oep,
                new_end_position: advance_point(sp, replacement),
            });
        }
        if self.track_position_map {
            self.position_map
                .record_replace(start, end, replacement.len());
        }
    }

    fn replace_range(&mut self, start: usize, end: usize, replacement: &str) {
        self.record_tree_edit(start, end, replacement);
        self.syntax
            .record_symbol_dirty_edit(start, end, start + replacement.len());
        self.current_text.replace_range(start..end, replacement);
        update_line_offsets_for_replace(&mut self.line_offsets, start, end, replacement);
        self.syntax.dirty = true;
    }

    // Both callers pass a borrowed slice iterator. Replay it in reverse for
    // the edit log and incremental Tree-sitter edits, then forward to build
    // the text and shifted line_offsets without a second edit array.
    fn replace_ranges_batch<'a>(
        &mut self,
        mut edits: impl DoubleEndedIterator<Item = Replacement<'a>> + ExactSizeIterator + Clone,
    ) {
        if edits.len() == 0 {
            return;
        }
        if edits.len() == 1 {
            let edit = edits.next().unwrap();
            let text = if edit.append_lf {
                Cow::Owned(format!("{}\n", edit.text))
            } else {
                Cow::Borrowed(edit.text)
            };
            self.replace_range(edit.start, edit.end, &text);
            return;
        }
        let orig_len = self.current_text.len();
        let mut size = orig_len;
        let mut changed_bytes = 0usize;
        for edit in edits.clone() {
            let deleted_len = edit.end - edit.start;
            let inserted_len = edit.text.len() + usize::from(edit.append_lf);
            size = size - deleted_len + inserted_len;
            changed_bytes = changed_bytes
                .saturating_add(deleted_len)
                .saturating_add(inserted_len);
        }
        if self.track_position_map {
            self.position_map
                .record_replacements_batch(edits.clone().map(|edit| {
                    (
                        edit.start,
                        edit.end,
                        edit.text.len() + usize::from(edit.append_lf),
                    )
                }));
        }
        if edits.len() <= 256 && changed_bytes < orig_len / 2 {
            if let Some(tree) = self.syntax.current.as_mut() {
                for edit in edits.clone().rev() {
                    let sp = point_from_line_offsets(&self.line_offsets, edit.start.min(orig_len));
                    let oep = point_from_line_offsets(&self.line_offsets, edit.end.min(orig_len));
                    let inserted_len = edit.text.len() + usize::from(edit.append_lf);
                    let mut nep = advance_point(sp, edit.text);
                    if edit.append_lf {
                        nep = Point::new(nep.row + 1, 0);
                    }
                    tree.edit(&InputEdit {
                        start_byte: edit.start,
                        old_end_byte: edit.end,
                        new_end_byte: edit.start + inserted_len,
                        start_position: sp,
                        old_end_position: oep,
                        new_end_position: nep,
                    });
                }
            }
            if self.syntax.cached_symbols.is_some() {
                for edit in edits.clone().rev() {
                    let inserted_len = edit.text.len() + usize::from(edit.append_lf);
                    self.syntax.record_symbol_dirty_edit(
                        edit.start,
                        edit.end,
                        edit.start + inserted_len,
                    );
                }
            } else {
                self.syntax.fallback_symbols = None;
            }
        } else {
            self.syntax.current = None;
            self.syntax.cached_symbols = None;
            self.syntax.fallback_symbols = None;
        }

        if edits.len() <= 256 && edits.len().saturating_mul(64) <= self.line_offsets.len() {
            let old_offsets = &self.line_offsets;
            let mut new_offsets = Vec::with_capacity(old_offsets.len());
            new_offsets.push(0);
            let mut off_idx = 1usize;
            let mut rebuilt = String::with_capacity(size);
            let mut cursor = 0usize;
            for edit in edits {
                debug_assert!(cursor <= edit.start);
                let gap_rebuilt_start = rebuilt.len();
                if off_idx < old_offsets.len() && old_offsets[off_idx] <= cursor {
                    off_idx += old_offsets[off_idx..].partition_point(|&o| o <= cursor);
                }
                let gap_end_idx =
                    off_idx + old_offsets[off_idx..].partition_point(|&o| o <= edit.start);
                for &o in &old_offsets[off_idx..gap_end_idx] {
                    new_offsets.push(o - cursor + gap_rebuilt_start);
                }
                off_idx = gap_end_idx;

                rebuilt.push_str(&self.current_text[cursor..edit.start]);

                if off_idx < old_offsets.len() && old_offsets[off_idx] <= edit.end {
                    off_idx += old_offsets[off_idx..].partition_point(|&o| o <= edit.end);
                }
                let ins_start = rebuilt.len();
                rebuilt.push_str(edit.text);
                for (i, b) in edit.text.bytes().enumerate() {
                    if b == b'\n' {
                        new_offsets.push(ins_start + i + 1);
                    }
                }
                if edit.append_lf {
                    rebuilt.push('\n');
                    new_offsets.push(rebuilt.len());
                }
                cursor = edit.end;
            }
            let tail_rebuilt_start = rebuilt.len();
            if off_idx < old_offsets.len() && old_offsets[off_idx] <= cursor {
                off_idx += old_offsets[off_idx..].partition_point(|&o| o <= cursor);
            }
            for &o in &old_offsets[off_idx..] {
                new_offsets.push(o - cursor + tail_rebuilt_start);
            }
            rebuilt.push_str(&self.current_text[cursor..]);
            debug_assert_eq!(new_offsets, build_line_offsets(&rebuilt));
            self.current_text = rebuilt;
            self.line_offsets = new_offsets;
        } else {
            let mut rebuilt = String::with_capacity(size);
            let mut cursor = 0usize;
            for edit in edits {
                debug_assert!(cursor <= edit.start);
                rebuilt.push_str(&self.current_text[cursor..edit.start]);
                rebuilt.push_str(edit.text);
                if edit.append_lf {
                    rebuilt.push('\n');
                }
                cursor = edit.end;
            }
            rebuilt.push_str(&self.current_text[cursor..]);
            self.current_text = rebuilt;
            rebuild_line_offsets_in_place(&mut self.line_offsets, &self.current_text);
        }
        self.syntax.dirty = true;
    }

    fn symbols(&mut self) -> &[SymbolSpan] {
        self.syntax.refresh(&self.current_text);
        let Some(new_tree) = self.syntax.current.as_ref() else {
            let grammar = self.grammar;
            let text = &self.current_text;
            return self
                .syntax
                .fallback_symbols
                .get_or_insert_with(|| olem_graph::collect_symbol_spans(grammar, text));
        };

        let text_len = self.current_text.len();
        let line_offsets_len = self.line_offsets.len();

        if let Some(cache) = self.syntax.cached_symbols.as_mut() {
            if let Some((mut lo, mut hi)) = cache.dirty_window {
                let mut rebuild_all = new_tree.root_node().has_error();
                if !rebuild_all {
                    hi = hi.min(text_len);
                    lo = lo.min(hi);
                    let byte_delta = text_len as isize - cache.synced_text_len as isize;
                    let line_delta =
                        line_offsets_len as isize - cache.synced_line_offsets_len as isize;

                    let mut win_new_start = lo;
                    let mut win_new_end = hi;
                    let mut start_row;
                    loop {
                        start_row = self
                            .line_offsets
                            .partition_point(|&o| o <= win_new_start)
                            .saturating_sub(1);
                        let snapped_start = self.line_offsets[start_row];
                        let (ns1, ne1) =
                            expand_root_child_bounds(new_tree, snapped_start, win_new_end);
                        let old_s = ns1;
                        let old_e = ne1.wrapping_add_signed(-byte_delta);
                        let (os2, oe2) = expand_root_child_bounds(&cache.synced_tree, old_s, old_e);
                        let next_new_start = os2;
                        let next_new_end = oe2.wrapping_add_signed(byte_delta).min(text_len);
                        let next_row = self
                            .line_offsets
                            .partition_point(|&o| o <= next_new_start)
                            .saturating_sub(1);
                        let final_start = self.line_offsets[next_row];
                        if final_start == win_new_start && next_new_end == win_new_end {
                            start_row = next_row;
                            break;
                        }
                        win_new_start = final_start;
                        win_new_end = next_new_end;
                    }

                    if win_new_end.saturating_sub(win_new_start) <= text_len / 2 {
                        let sub_src = &self.current_text[win_new_start..win_new_end];
                        let sub_spans_opt = if sub_src.is_empty() {
                            Some(Vec::new())
                        } else {
                            parse_with_pooled_parser(self.grammar, sub_src, None).map(|sub_tree| {
                                let mut s = olem_graph::outline::collect_symbol_spans_with_tree(
                                    self.grammar,
                                    sub_src,
                                    &sub_tree,
                                );
                                for sym in &mut s {
                                    sym.start_byte += win_new_start;
                                    sym.end_byte += win_new_start;
                                    sym.start_line += start_row;
                                    sym.end_line += start_row;
                                }
                                s
                            })
                        };
                        if let Some(sub_spans) = sub_spans_opt {
                            let win_old_start = win_new_start;
                            let win_old_end = win_new_end.wrapping_add_signed(-byte_delta);
                            let keep_prefix_end = cache
                                .spans
                                .partition_point(|s| s.start_byte < win_old_start);
                            let keep_suffix_start = keep_prefix_end
                                + cache.spans[keep_prefix_end..]
                                    .partition_point(|s| s.start_byte < win_old_end);
                            for sym in &mut cache.spans[keep_suffix_start..] {
                                sym.start_byte = sym.start_byte.wrapping_add_signed(byte_delta);
                                sym.end_byte = sym.end_byte.wrapping_add_signed(byte_delta);
                                sym.start_line = sym.start_line.wrapping_add_signed(line_delta);
                                sym.end_line = sym.end_line.wrapping_add_signed(line_delta);
                            }
                            cache
                                .spans
                                .splice(keep_prefix_end..keep_suffix_start, sub_spans);
                            cache.synced_tree = new_tree.clone();
                            cache.synced_text_len = text_len;
                            cache.synced_line_offsets_len = line_offsets_len;
                            cache.dirty_window = None;

                            #[cfg(debug_assertions)]
                            if text_len <= 16_384 {
                                let expected = olem_graph::outline::collect_symbol_spans_with_tree(
                                    self.grammar,
                                    &self.current_text,
                                    new_tree,
                                );
                                debug_assert_eq!(cache.spans.len(), expected.len());
                                for (a, b) in cache.spans.iter().zip(expected.iter()) {
                                    debug_assert_eq!(
                                        (
                                            &a.name,
                                            &a.qualified_name,
                                            &a.kind,
                                            a.start_byte,
                                            a.end_byte,
                                            a.start_line,
                                            a.end_line,
                                            &a.signature,
                                        ),
                                        (
                                            &b.name,
                                            &b.qualified_name,
                                            &b.kind,
                                            b.start_byte,
                                            b.end_byte,
                                            b.start_line,
                                            b.end_line,
                                            &b.signature,
                                        )
                                    );
                                }
                            }
                        } else {
                            rebuild_all = true;
                        }
                    } else {
                        rebuild_all = true;
                    }
                }
                if rebuild_all {
                    cache.spans = olem_graph::outline::collect_symbol_spans_with_tree(
                        self.grammar,
                        &self.current_text,
                        new_tree,
                    );
                    cache.synced_tree = new_tree.clone();
                    cache.synced_text_len = text_len;
                    cache.synced_line_offsets_len = line_offsets_len;
                    cache.dirty_window = None;
                }
            }
            return &self.syntax.cached_symbols.as_ref().unwrap().spans;
        }

        let spans = olem_graph::outline::collect_symbol_spans_with_tree(
            self.grammar,
            &self.current_text,
            new_tree,
        );
        let cache = self.syntax.cached_symbols.insert(CachedSymbols {
            spans,
            synced_tree: new_tree.clone(),
            synced_text_len: text_len,
            synced_line_offsets_len: line_offsets_len,
            dirty_window: None,
        });
        &cache.spans
    }
    fn find_symbols(&mut self, symbol: &str) -> Vec<SymbolSpan> {
        find_symbol_spans_in(self.symbols(), symbol)
    }
    fn import_span(&mut self) -> Option<SymbolSpan> {
        self.syntax.refresh(&self.current_text);
        let tree = self.syntax.current.as_ref()?;
        find_import_block_span_with_tree(self.grammar, &self.current_text, tree)
    }
}

#[inline]
fn build_line_offsets(text: &str) -> Vec<usize> {
    let mut out = Vec::with_capacity((text.len() / 24).max(1));
    rebuild_line_offsets_in_place(&mut out, text);
    out
}

#[inline]
fn rebuild_line_offsets_in_place(out: &mut Vec<usize>, text: &str) {
    out.clear();
    out.push(0);
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            out.push(i + 1);
        }
    }
}

fn update_line_offsets_for_replace(
    line_offsets: &mut Vec<usize>,
    start: usize,
    end: usize,
    replacement: &str,
) {
    let rm_start = line_offsets.partition_point(|&o| o <= start);
    let rm_end = line_offsets.partition_point(|&o| o <= end);
    let inserted = replacement
        .bytes()
        .enumerate()
        .filter_map(|(i, b)| (b == b'\n').then_some(start + i + 1));
    let delta = replacement.len() as isize - (end - start) as isize;
    if delta != 0 {
        for o in &mut line_offsets[rm_end..] {
            *o = (*o as isize + delta) as usize;
        }
    }
    line_offsets.splice(rm_start..rm_end, inserted);
}

fn line_count_from_offsets(line_offsets: &[usize], text_len: usize) -> usize {
    if text_len == 0 {
        0
    } else if line_offsets.last().copied() == Some(text_len) {
        line_offsets.len() - 1
    } else {
        line_offsets.len()
    }
}

fn point_from_line_offsets(line_offsets: &[usize], offset: usize) -> Point {
    let row = line_offsets
        .partition_point(|&s| s <= offset)
        .saturating_sub(1);
    Point::new(row, offset.saturating_sub(line_offsets[row]))
}

fn line_bounds_to_byte_range_indexed(
    line_offsets: &[usize],
    text_len: usize,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> (usize, usize) {
    if start_line.is_none() && end_line.is_none() {
        return (0, text_len);
    }
    let (start_l, end_l) = (
        start_line.unwrap_or(1).max(1),
        end_line.unwrap_or(usize::MAX),
    );
    if end_l >= 1 && end_l < start_l {
        return (text_len, text_len);
    }
    let n_lines = line_count_from_offsets(line_offsets, text_len);
    let start_byte = if start_l <= n_lines {
        line_offsets[start_l - 1]
    } else {
        text_len
    };
    let end_byte = if end_l == 0 || end_l >= n_lines {
        text_len
    } else {
        line_offsets[end_l]
    };
    (start_byte, end_byte.max(start_byte))
}

fn byte_offset_to_line_indexed(line_offsets: &[usize], text_len: usize, offset: usize) -> usize {
    line_offsets.partition_point(|&s| s <= offset.min(text_len))
}

fn advance_point(start: Point, text: &str) -> Point {
    let rows = text.bytes().filter(|&b| b == b'\n').count();
    match text.rfind('\n') {
        Some(last) => Point::new(start.row + rows, text.len() - last - 1),
        None => Point::new(start.row, start.column + text.len()),
    }
}

#[derive(Debug, Clone)]
pub struct TxCommitMeta {
    pub op_id: String,
    pub edits_fingerprint: String,
    pub active_verify_instance: String,
    pub active_verify_pid: u32,
    pub updated_at_secs: u64,
}

/// Receipt payload embedded in a unified transaction journal so a `committed-*.journal` file
/// can directly backfill SQLite `op:<op_id>` and `op_fp:<worktree_id>:<edits_fingerprint>`
/// records after transient SQLite faults or process interruptions without a separate `.receipt` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxCommittedReceipt {
    pub op_id: String,
    pub worktree_root: PathBuf,
    pub edits_fingerprint: String,
    pub post_apply_hashes: BTreeMap<String, String>,
    pub in_progress: bool,
    #[serde(default)]
    pub active_verify_instance: String,
    #[serde(default)]
    pub active_verify_pid: u32,
    pub response: ApplyResponse,
    pub updated_at_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxJournal {
    tx_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    op_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    worktree_root: PathBuf,
    #[serde(default)]
    entries: Vec<TxJournalEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<TxCommittedReceipt>,
}

const JOURNAL_BIN_MAGIC: &[u8; 8] = b"OLEMJRN1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxJournalEntry {
    rel_path: String,
    abs_path: PathBuf,
    existed_before: bool,
    original_hash: String,
    target_new_hash: String,
    original_mode: u32,
    #[serde(default)]
    created_dirs: Vec<PathBuf>,
    #[serde(default, skip_serializing)]
    original_bytes: Vec<u8>,
}

fn write_journal_binary(file: &mut fs::File, journal: &TxJournal) -> Result<()> {
    let header = serde_json::to_vec(journal)?;
    let header_len = u32::try_from(header.len()).context("journal header too large")?;
    let entry_count = u32::try_from(journal.entries.len()).context("too many journal entries")?;
    for entry in &journal.entries {
        u32::try_from(entry.original_bytes.len())
            .with_context(|| format!("journal entry too large for '{}'", entry.rel_path))?;
    }

    let mut hasher = blake3::Hasher::new();
    {
        let mut writer = BufWriter::new(&mut *file);
        writer.write_all(JOURNAL_BIN_MAGIC)?;
        writer.write_all(&[0u8; 32])?;
        let mut write_hashed = |buf: &[u8]| -> std::io::Result<()> {
            hasher.update(buf);
            writer.write_all(buf)
        };
        write_hashed(&header_len.to_le_bytes())?;
        write_hashed(&header)?;
        write_hashed(&entry_count.to_le_bytes())?;
        for entry in &journal.entries {
            let len = entry.original_bytes.len() as u32;
            write_hashed(&len.to_le_bytes())?;
            write_hashed(&entry.original_bytes)?;
        }
        writer.flush()?;
    }
    let checksum = hasher.finalize();
    file.seek(SeekFrom::Start(8))?;
    file.write_all(checksum.as_bytes())?;
    Ok(())
}

#[cfg(test)]
fn encode_journal_binary(journal: &TxJournal) -> Result<Vec<u8>> {
    let header = serde_json::to_vec(journal)?;
    let payload_size: usize = journal
        .entries
        .iter()
        .map(|entry| 4 + entry.original_bytes.len())
        .sum();
    let mut out = Vec::with_capacity(48 + header.len() + payload_size);
    out.extend_from_slice(JOURNAL_BIN_MAGIC);
    out.resize(40, 0);
    out.extend_from_slice(
        &u32::try_from(header.len())
            .context("journal header too large")?
            .to_le_bytes(),
    );
    out.extend_from_slice(&header);
    out.extend_from_slice(&u32::try_from(journal.entries.len())?.to_le_bytes());
    for entry in &journal.entries {
        let len = u32::try_from(entry.original_bytes.len())
            .with_context(|| format!("journal entry too large for '{}'", entry.rel_path))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&entry.original_bytes);
    }
    let checksum = blake3::hash(&out[40..]);
    out[8..40].copy_from_slice(checksum.as_bytes());
    Ok(out)
}

fn decode_journal_bytes(raw: &[u8]) -> Result<TxJournal> {
    if raw.len() >= 40 && &raw[..8] == JOURNAL_BIN_MAGIC {
        let body = &raw[40..];
        if blake3::hash(body).as_bytes().as_slice() != &raw[8..40] {
            anyhow::bail!("corrupt binary journal checksum mismatch");
        }
        let mut pos = 0usize;
        let read_u32 = |p: &mut usize| -> Result<usize> {
            anyhow::ensure!(*p + 4 <= body.len(), "truncated binary journal");
            let v = u32::from_le_bytes(body[*p..*p + 4].try_into().unwrap()) as usize;
            *p += 4;
            Ok(v)
        };
        let hdr_len = read_u32(&mut pos)?;
        anyhow::ensure!(
            pos + hdr_len <= body.len(),
            "truncated binary journal header"
        );
        let mut journal: TxJournal = serde_json::from_slice(&body[pos..pos + hdr_len])?;
        pos += hdr_len;
        anyhow::ensure!(
            read_u32(&mut pos)? == journal.entries.len(),
            "binary journal payload count mismatch"
        );
        for entry in &mut journal.entries {
            let blen = read_u32(&mut pos)?;
            anyhow::ensure!(pos + blen <= body.len(), "truncated binary journal payload");
            entry.original_bytes = body[pos..pos + blen].to_vec();
            pos += blen;
        }
        anyhow::ensure!(
            pos == body.len(),
            "unexpected trailing bytes in binary journal"
        );
        return Ok(journal);
    }
    Ok(serde_json::from_slice::<TxJournal>(raw)?)
}

#[derive(Debug, Clone)]
struct SyntaxErrorSite {
    start_byte: usize,
    end_byte: usize,
    line: usize,
    column: usize,
    kind: String,
}

#[derive(Debug, Default)]
struct RollbackOutcome {
    warnings: Vec<String>,
    errors: Vec<String>,
}

/// Full result of an `apply_edits` execution, pairing the wire `ApplyResponse` with
/// exact 64-char blake3 post-apply hashes for snapshot ownership verification and
/// the durable committed journal path when commit receipt metadata was supplied.
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub response: ApplyResponse,
    pub post_apply_hashes: BTreeMap<String, String>,
    pub committed_journal_path: Option<PathBuf>,
}

struct PreparedFile {
    rel_path: String,
    abs_path: PathBuf,
    existed_before: bool,
    original_mode: u32,
    original_hash: String,
    original_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
    new_hash: String,
    summary: EditedFileSummary,
}

pub struct PreparedApply {
    staged: std::result::Result<PreparedFiles, ApplyOutcome>,
}

struct PreparedFiles {
    op_id: Option<String>,
    verify_requested: bool,
    canon_root: PathBuf,
    files: Vec<PreparedFile>,
    failed_files: Vec<FailedFileEdit>,
    ast_diagnostics: Vec<AstDiagnostic>,
}

fn aborted_outcome(
    op_id: Option<String>,
    verify: bool,
    status: EditStatus,
    err: String,
    diags: Vec<AstDiagnostic>,
    failed: Vec<FailedFileEdit>,
) -> ApplyOutcome {
    ApplyOutcome {
        response: ApplyResponse {
            op_id,
            edit_status: status,
            verify_status: if verify {
                VerifyStatus::SkippedEditAborted
            } else {
                VerifyStatus::NotRequested
            },
            files: vec![],
            failed_files: failed,
            ast_diagnostics: diags,
            error: Some(err),
            verify_report: None,
        },
        post_apply_hashes: BTreeMap::new(),
        committed_journal_path: None,
    }
}

pub type PostRenameHook<'a> = Option<&'a dyn Fn(usize, &str) -> Result<()>>;
pub type PostCommitJournalHook<'a> = Option<&'a dyn Fn(&Path) -> Result<()>>;

fn op_journal_key(op_id: &str) -> String {
    blake3::hash(op_id.as_bytes()).to_hex()[..32].to_string()
}
fn prepared_journal_path_for_op(tx_dir: &Path, op_id: &str) -> PathBuf {
    tx_dir.join(format!("prepared-{}.journal", op_journal_key(op_id)))
}
pub fn committed_journal_path_for_op(tx_dir: &Path, op_id: &str) -> PathBuf {
    tx_dir.join(format!("committed-{}.journal", op_journal_key(op_id)))
}

fn read_journal_header_only(path: &Path) -> Result<Option<TxJournal>> {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => anyhow::bail!(
            "failed to read transaction journal '{}': {err}",
            path.display()
        ),
    };
    let decode_res = (|| -> Result<TxJournal> {
        let mut prefix = [0u8; 40];
        let mut filled = 0usize;
        while filled < 40 {
            match file.read(&mut prefix[filled..])? {
                0 => break,
                n => filled += n,
            }
        }
        if filled < 40 || &prefix[..8] != JOURNAL_BIN_MAGIC {
            let mut raw = prefix[..filled].to_vec();
            file.read_to_end(&mut raw)?;
            return decode_journal_bytes(&raw);
        }
        let file_len = file.metadata()?.len();
        let expected_checksum = &prefix[8..40];
        let mut hasher = blake3::Hasher::new();
        let read_exact_hashed = |f: &mut fs::File,
                                 h: &mut blake3::Hasher,
                                 buf: &mut [u8],
                                 msg: &'static str|
         -> Result<()> {
            f.read_exact(buf).map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    anyhow::anyhow!("{msg}")
                } else {
                    anyhow::Error::new(e)
                }
            })?;
            h.update(buf);
            Ok(())
        };
        let mut u32_buf = [0u8; 4];
        read_exact_hashed(
            &mut file,
            &mut hasher,
            &mut u32_buf,
            "truncated binary journal",
        )?;
        let hdr_len = u32::from_le_bytes(u32_buf) as usize;
        anyhow::ensure!(
            44u64.saturating_add(hdr_len as u64) <= file_len,
            "truncated binary journal header"
        );
        let mut hdr_buf = vec![0u8; hdr_len];
        read_exact_hashed(
            &mut file,
            &mut hasher,
            &mut hdr_buf,
            "truncated binary journal header",
        )?;
        let journal: TxJournal = serde_json::from_slice(&hdr_buf)?;
        read_exact_hashed(
            &mut file,
            &mut hasher,
            &mut u32_buf,
            "truncated binary journal",
        )?;
        let entry_count = u32::from_le_bytes(u32_buf) as usize;
        anyhow::ensure!(
            entry_count == journal.entries.len(),
            "binary journal payload count mismatch"
        );
        let mut scratch = [0u8; 64 * 1024];
        for _ in 0..entry_count {
            read_exact_hashed(
                &mut file,
                &mut hasher,
                &mut u32_buf,
                "truncated binary journal",
            )?;
            let mut rem = u32::from_le_bytes(u32_buf) as usize;
            while rem > 0 {
                let step = rem.min(scratch.len());
                read_exact_hashed(
                    &mut file,
                    &mut hasher,
                    &mut scratch[..step],
                    "truncated binary journal payload",
                )?;
                rem -= step;
            }
        }
        let mut extra = [0u8; 1];
        anyhow::ensure!(
            file.read(&mut extra)? == 0,
            "unexpected trailing bytes in binary journal"
        );
        anyhow::ensure!(
            hasher.finalize().as_bytes() == expected_checksum,
            "corrupt binary journal checksum mismatch"
        );
        Ok(journal)
    })();
    let journal = decode_res.map_err(|err| {
        anyhow::anyhow!(
            "failed to decode transaction journal '{}': {err}",
            path.display()
        )
    })?;
    Ok(Some(journal))
}

fn read_journal_for_recovery(path: &Path) -> Result<(TxJournal, bool)> {
    let mut file = fs::File::open(path)?;
    let mut prefix = [0u8; 40];
    let mut filled = 0usize;
    while filled < 40 {
        match file.read(&mut prefix[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    if filled < 40 || &prefix[..8] != JOURNAL_BIN_MAGIC {
        let mut raw = prefix[..filled].to_vec();
        file.read_to_end(&mut raw)?;
        return Ok((decode_journal_bytes(&raw)?, false));
    }
    let expected_checksum = &prefix[8..40];
    let mut hasher = blake3::Hasher::new();
    let mut scratch = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut scratch)?;
        if n == 0 {
            break;
        }
        hasher.update(&scratch[..n]);
    }
    if hasher.finalize().as_bytes() != expected_checksum {
        anyhow::bail!("corrupt binary journal checksum mismatch");
    }
    let body_len = file.metadata()?.len().saturating_sub(40);
    file.seek(SeekFrom::Start(40))?;
    let mut consumed = 0u64;
    let read_u32 = |f: &mut fs::File, used: &mut u64| -> Result<usize> {
        anyhow::ensure!(*used + 4 <= body_len, "truncated binary journal");
        let mut b = [0u8; 4];
        f.read_exact(&mut b)?;
        *used += 4;
        Ok(u32::from_le_bytes(b) as usize)
    };
    let hdr_len = read_u32(&mut file, &mut consumed)?;
    anyhow::ensure!(
        consumed + hdr_len as u64 <= body_len,
        "truncated binary journal header"
    );
    let mut hdr_buf = vec![0u8; hdr_len];
    file.read_exact(&mut hdr_buf)?;
    consumed += hdr_len as u64;
    let mut journal: TxJournal = serde_json::from_slice(&hdr_buf)?;
    let count = read_u32(&mut file, &mut consumed)?;
    anyhow::ensure!(
        count == journal.entries.len(),
        "binary journal payload count mismatch"
    );
    for entry in &mut journal.entries {
        let blen = read_u32(&mut file, &mut consumed)?;
        anyhow::ensure!(
            consumed + blen as u64 <= body_len,
            "truncated binary journal payload"
        );
        let mut buf = vec![0u8; blen];
        file.read_exact(&mut buf)?;
        consumed += blen as u64;
        entry.original_bytes = buf;
    }
    anyhow::ensure!(
        consumed == body_len,
        "unexpected trailing bytes in binary journal"
    );
    Ok((journal, true))
}

fn validate_committed_receipt(
    path: &Path,
    journal_op_id: Option<&str>,
    receipt: &TxCommittedReceipt,
) -> Result<()> {
    anyhow::ensure!(
        journal_op_id.is_none_or(|id| id == receipt.op_id),
        "failed to validate committed journal '{}': receipt op_id does not match the journal",
        path.display()
    );
    Ok(())
}

/// Returns the committed journal receipt for the operation when its file is present.
pub fn read_committed_journal(
    tx_dir: &Path,
    op_id: &str,
) -> Result<Option<(PathBuf, TxCommittedReceipt)>> {
    let path = committed_journal_path_for_op(tx_dir, op_id);
    let Some(journal) = read_journal_header_only(&path)? else {
        return Ok(None);
    };
    let receipt = journal.receipt.with_context(|| {
        format!(
            "failed to validate committed journal '{}': missing receipt",
            path.display()
        )
    })?;
    validate_committed_receipt(&path, journal.op_id.as_deref(), &receipt)?;
    anyhow::ensure!(
        receipt.op_id == op_id,
        "failed to validate committed journal '{}': receipt op_id does not match requested op_id={op_id}",
        path.display()
    );
    Ok(Some((path, receipt)))
}

/// Lists the committed receipts waiting for SQLite backfill, including legacy JSON journals.
pub fn list_committed_journals(tx_dir: &Path) -> Result<Vec<(PathBuf, TxCommittedReceipt)>> {
    let entries = match fs::read_dir(tx_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(err) => anyhow::bail!(
            "failed to list transaction journals in '{}': {err}",
            tx_dir.display()
        ),
    };
    let mut records = Vec::new();
    for entry in entries {
        let path = entry
            .with_context(|| {
                format!(
                    "failed to read transaction directory entry in '{}'",
                    tx_dir.display()
                )
            })?
            .path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("journal") {
            continue;
        }
        let committed_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("committed-"));
        let Some(journal) = read_journal_header_only(&path)? else {
            // A concurrent backfill may have already unlinked the journal.
            continue;
        };
        if !committed_name && journal.state.as_deref() != Some("committed") {
            continue;
        }
        if let Some(receipt) = journal.receipt {
            validate_committed_receipt(&path, journal.op_id.as_deref(), &receipt)?;
            anyhow::ensure!(
                !committed_name || path == committed_journal_path_for_op(tx_dir, &receipt.op_id),
                "failed to validate committed journal '{}': receipt op_id does not match the filename",
                path.display()
            );
            records.push((path, receipt));
        } else {
            anyhow::ensure!(
                !committed_name,
                "failed to validate committed journal '{}': missing receipt",
                path.display()
            );
        }
    }
    Ok(records)
}

pub fn apply_edits(root: &Path, request: &ApplyRequest) -> Result<ApplyResponse> {
    Ok(apply_edits_with_tx_and_hook(root, None, request, None)?.response)
}
pub fn apply_edits_with_tx(
    root: &Path,
    tx_dir: Option<&Path>,
    request: &ApplyRequest,
) -> Result<ApplyResponse> {
    Ok(apply_edits_with_tx_and_hook(root, tx_dir, request, None)?.response)
}
pub fn apply_edits_with_tx_and_hook(
    root: &Path,
    tx_dir: Option<&Path>,
    request: &ApplyRequest,
    post_rename_hook: PostRenameHook<'_>,
) -> Result<ApplyOutcome> {
    apply_edits_with_tx_receipt_and_hooks(root, tx_dir, request, None, post_rename_hook, None)
}
pub fn apply_edits_with_tx_receipt_and_hooks(
    root: &Path,
    tx_dir: Option<&Path>,
    request: &ApplyRequest,
    commit_meta: Option<&TxCommitMeta>,
    post_rename_hook: PostRenameHook<'_>,
    post_commit_hook: PostCommitJournalHook<'_>,
) -> Result<ApplyOutcome> {
    commit_prepared_edits_with_hooks(
        prepare_edits(root, request)?,
        tx_dir,
        commit_meta,
        post_rename_hook,
        post_commit_hook,
    )
}

pub fn prepare_edits(root: &Path, request: &ApplyRequest) -> Result<PreparedApply> {
    let verify_requested = request.verify.is_some();
    let make_aborted = |status, err, diags, failed| PreparedApply {
        staged: Err(aborted_outcome(
            request.op_id.clone(),
            verify_requested,
            status,
            err,
            diags,
            failed,
        )),
    };
    if request.edits.is_empty() {
        return Ok(make_aborted(
            EditStatus::AbortedConflict,
            "edits list cannot be empty".into(),
            vec![],
            vec![],
        ));
    }
    let canon_root = fs::canonicalize(root).with_context(|| {
        format!(
            "stage=prepare cannot resolve workspace '{}'",
            root.display()
        )
    })?;
    let mut file_order: Vec<(String, &String)> = Vec::new();
    let mut edits_by_file: BTreeMap<String, Vec<&FileEdit>> = BTreeMap::new();
    for edit in &request.edits {
        let rel_path = match edit {
            FileEdit::ReplaceSymbolBody { path, .. }
            | FileEdit::InsertBeforeSymbol { path, .. }
            | FileEdit::InsertAfterSymbol { path, .. }
            | FileEdit::ReplaceBlocks { path, .. }
            | FileEdit::ReplaceLines { path, .. }
            | FileEdit::CreateFile { path, .. }
            | FileEdit::FastApplyDraft { path, .. } => path,
        };
        let norm_key = {
            let n = olem_proto::norm_rel_path(rel_path);
            if cfg!(windows) {
                n.to_ascii_lowercase()
            } else {
                n
            }
        };
        edits_by_file
            .entry(norm_key.clone())
            .or_insert_with(|| {
                file_order.push((norm_key, rel_path));
                Vec::new()
            })
            .push(edit);
    }

    let mut prepared_owned: Vec<PreparedFile> = Vec::with_capacity(file_order.len());
    let (mut failed_files, mut all_ast_diagnostics) = (Vec::new(), Vec::new());
    let ignore_cfg = olem_proto::load_workspace_ignore_config(&canon_root);
    let mut shared_sidecar: Option<(Option<sidecar::SidecarConfig>, Option<std::time::Instant>)> =
        None;

    for (file_key, rel_path) in file_order {
        let file_edits = &edits_by_file[&file_key];
        let (first_is_create, first_overwrite) = match file_edits[0] {
            FileEdit::CreateFile { overwrite, .. } => (true, *overwrite),
            _ => (false, false),
        };
        let fail_err = |failed: &mut Vec<FailedFileEdit>, error: String| {
            failed.push(FailedFileEdit {
                path: rel_path.clone(),
                error,
                ast_diagnostic: None,
            });
        };
        let abs_path = match resolve_target_path(&canon_root, rel_path, first_is_create) {
            Ok(p) => p,
            Err(e) => {
                fail_err(&mut failed_files, e.to_string());
                continue;
            }
        };
        if is_sensitive_path(&abs_path) {
            fail_err(
                &mut failed_files,
                format!("refusing to edit sensitive credential file '{rel_path}'"),
            );
            continue;
        }
        if let Some(protected_dir) =
            olem_proto::protected_edit_ancestor_dir(&canon_root, &abs_path, Some(&ignore_cfg))
        {
            fail_err(
                &mut failed_files,
                format!(
                    "refusing to edit file '{rel_path}' inside ignored/non-source directory '{protected_dir}'"
                ),
            );
            continue;
        }
        let existed_before = match abs_path.try_exists() {
            Ok(exists) => exists,
            Err(err) => {
                fail_err(
                    &mut failed_files,
                    format!("cannot inspect '{rel_path}': {err}"),
                );
                continue;
            }
        };
        if first_is_create && existed_before && !first_overwrite {
            fail_err(
                &mut failed_files,
                format!("target file '{rel_path}' already exists (set overwrite=true to replace)"),
            );
            continue;
        }
        let (original_bytes, original_mode, decoded, original_hash) = if existed_before {
            let (bytes, meta) = match olem_proto::read_regular_file_with_metadata(&abs_path) {
                Ok(pair) => pair,
                Err(e) => {
                    fail_err(
                        &mut failed_files,
                        format!("failed to read '{rel_path}': {e}"),
                    );
                    continue;
                }
            };
            let dec = DecodedFile::from_bytes(&bytes);
            if dec.had_decode_errors {
                fail_err(
                    &mut failed_files,
                    format!(
                        "refusing lossy edit on binary or non-roundtrip-decodable file '{rel_path}'"
                    ),
                );
                continue;
            }
            let hash = blake3::hash(&bytes).to_hex().to_string();
            (bytes, get_unix_mode(&meta.permissions()), dec, hash)
        } else {
            (Vec::new(), 0o644, DecodedFile::empty_utf8(), String::new())
        };

        if let Err(rev_err) = validate_file_edit_revisions(
            rel_path,
            existed_before,
            &original_hash,
            &decoded.text,
            file_edits,
        ) {
            fail_err(&mut failed_files, rev_err.to_string());
            continue;
        }

        let current_text = decoded.text.clone();
        let position_map = PositionMap::new(current_text.len());
        let original_line_offsets = build_line_offsets(&current_text);
        let grammar = GrammarId::from_path(&abs_path);
        let syntax = StagedSyntax::new_lazy(grammar);
        let needs_ast_gate =
            syntax.grammar_supported || matches!(grammar, GrammarId::Vue | GrammarId::Svelte);
        let mut staged_file = StagedFile {
            rel_path: rel_path.clone(),
            abs_path,
            existed_before,
            grammar,
            syntax,
            decoded,
            original_bytes,
            original_hash,
            original_mode,
            line_offsets: original_line_offsets.clone(),
            original_line_offsets,
            current_text,
            position_map,
            track_position_map: true,
        };

        let (mut edit_err, mut edit_idx) = (None, 0usize);
        while edit_idx < file_edits.len() {
            if matches!(file_edits[edit_idx], FileEdit::ReplaceLines { .. }) {
                let run_start = edit_idx;
                while edit_idx < file_edits.len()
                    && matches!(file_edits[edit_idx], FileEdit::ReplaceLines { .. })
                {
                    edit_idx += 1;
                }
                staged_file.track_position_map = edit_idx < file_edits.len() || needs_ast_gate;
                if let Err(e) = apply_line_replacements_batch(
                    &mut staged_file,
                    &file_edits[run_start..edit_idx],
                ) {
                    edit_err = Some(e.to_string());
                    break;
                }
                continue;
            }
            let edit = file_edits[edit_idx];
            edit_idx += 1;
            staged_file.track_position_map = edit_idx < file_edits.len() || needs_ast_gate;
            let res = match edit {
                FileEdit::ReplaceSymbolBody {
                    symbol,
                    replacement,
                    ..
                } => apply_symbol_replacement(&mut staged_file, symbol, replacement),
                FileEdit::InsertBeforeSymbol { symbol, insert, .. } => {
                    apply_symbol_insert(&mut staged_file, symbol, insert, true)
                }
                FileEdit::InsertAfterSymbol { symbol, insert, .. } => {
                    apply_symbol_insert(&mut staged_file, symbol, insert, false)
                }
                FileEdit::ReplaceBlocks { blocks, .. } => {
                    apply_block_replacements(&mut staged_file, blocks)
                }
                FileEdit::ReplaceLines { .. } => unreachable!(),
                FileEdit::CreateFile {
                    create, overwrite, ..
                } => {
                    if !*overwrite
                        && (staged_file.existed_before || staged_file.position_map.has_edits())
                    {
                        Err(anyhow::anyhow!(
                            "target file '{}' already exists (set overwrite=true to replace)",
                            staged_file.rel_path
                        ))
                    } else {
                        if !staged_file.existed_before {
                            let is_batch_ext = Path::new(&staged_file.rel_path)
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| {
                                    e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd")
                                });
                            if create.contains("\r\n") || is_batch_ext {
                                staged_file.decoded.line_ending = olem_proto::LineEnding::CrLf;
                            }
                        }
                        let norm = normalize_lf(create);
                        staged_file.replace_range(0, staged_file.current_text.len(), &norm);
                        Ok(())
                    }
                }
                FileEdit::FastApplyDraft { draft, .. } => {
                    let (cfg_opt, deadline_opt) = shared_sidecar.get_or_insert_with(|| {
                        let cfg = sidecar::SidecarConfig::from_env_or_repo(&canon_root);
                        let dl = cfg
                            .as_ref()
                            .and_then(|c| sidecar::compute_request_deadline(c).ok());
                        (cfg, dl)
                    });
                    match (cfg_opt.as_ref(), *deadline_opt) {
                        (None, _) => Err(anyhow::anyhow!(
                            "fast_apply_draft unavailable: no inference sidecar configured"
                        )),
                        (_, None) => Err(anyhow::anyhow!(
                            "fast_apply_draft sidecar merge failed: invalid sidecar timeout"
                        )),
                        (Some(cfg), Some(dl)) => sidecar::merge_fast_apply_draft_with_deadline(
                            cfg,
                            &staged_file.rel_path,
                            &staged_file.current_text,
                            draft,
                            dl,
                        )
                        .map(|m| {
                            staged_file.replace_range(
                                0,
                                staged_file.current_text.len(),
                                &normalize_lf(&m),
                            )
                        })
                        .map_err(|e| {
                            anyhow::anyhow!("fast_apply_draft sidecar merge failed: {e:#}")
                        }),
                    }
                }
            };
            if let Err(e) = res {
                edit_err = Some(e.to_string());
                break;
            }
        }
        if let Some(err) = edit_err {
            fail_err(&mut failed_files, err);
            continue;
        }

        let mut snap_notes = Vec::new();
        let mut ast_diag = check_ast_regression(&mut staged_file);
        if ast_diag.is_some()
            && let Some(notes) = try_snap_trailing_closers(&mut staged_file, file_edits)
        {
            snap_notes = notes;
            ast_diag = None;
        }
        if let Some(diag) = ast_diag {
            let hint = if file_edits.iter().any(|ed| matches!(ed, FileEdit::ReplaceSymbolBody { symbol, replacement, .. } if symbol != "imports" && symbol != "__imports__" && !looks_like_declaration_start(replacement))) {
                "\nHint: 'symbol' replacement replaces the entire declaration including its signature (e.g. 'pub fn ... { ... }'). For a partial snippet edit inside a function, use {\"path\": \"...\", \"target\": \"<old lines>\", \"replacement\": \"<new lines>\"} instead."
            } else if file_edits.iter().any(|ed| matches!(ed, FileEdit::ReplaceLines { .. })) {
                "\nHint: verify inclusive start_line..=end_line bounds against surrounding closing braces in the snippet above, or use {\"path\": \"...\", \"target\": \"<old lines>\", \"replacement\": \"<new lines>\"}."
            } else { "" };
            let msg = format!(
                "AST syntax gate rejected '{}' at L{}:{} ({}): newly introduced syntax error{hint}",
                diag.path, diag.line, diag.column, diag.kind
            );
            all_ast_diagnostics.push(diag.clone());
            failed_files.push(FailedFileEdit {
                path: rel_path.clone(),
                error: msg,
                ast_diagnostic: Some(diag),
            });
            continue;
        }
        let new_bytes = match staged_file
            .decoded
            .try_encode_text(&staged_file.current_text)
        {
            Ok(b) => b,
            Err(err) => {
                fail_err(
                    &mut failed_files,
                    format!("encoding check failed for '{rel_path}': {err}"),
                );
                continue;
            }
        };
        let new_hash = blake3::hash(&new_bytes).to_hex().to_string();
        let (changed_ranges, modified_symbols) = compute_post_edit_locations(&mut staged_file);
        let summary = EditedFileSummary {
            path: staged_file.rel_path.clone(),
            encoding: staged_file.decoded.encoding_name.clone(),
            line_ending: match staged_file.decoded.line_ending {
                LineEnding::Lf => "lf".into(),
                LineEnding::CrLf => "crlf".into(),
            },
            old_hash: short_hash(&staged_file.original_hash),
            new_hash: short_hash(&new_hash),
            bytes_before: staged_file.original_bytes.len(),
            bytes_after: new_bytes.len(),
            changed_ranges,
            modified_symbols,
            notes: snap_notes,
        };
        let StagedFile {
            rel_path,
            abs_path,
            existed_before,
            original_mode,
            original_hash,
            original_bytes,
            ..
        } = staged_file;
        prepared_owned.push(PreparedFile {
            rel_path,
            abs_path,
            existed_before,
            original_mode,
            original_hash,
            original_bytes,
            new_bytes,
            new_hash,
            summary,
        });
    }

    if !failed_files.is_empty() && (!request.best_effort || prepared_owned.is_empty()) {
        if let Some(c) = failed_files.iter().find(|f| f.ast_diagnostic.is_none()) {
            let msg = c.error.clone();
            return Ok(make_aborted(
                EditStatus::AbortedConflict,
                msg,
                vec![],
                failed_files,
            ));
        }
        return Ok(make_aborted(
            EditStatus::AbortedAst,
            "AST syntax gate rejected edit: newly introduced ERROR or MISSING syntax node(s); 0 files modified on disk.".into(),
            all_ast_diagnostics, failed_files,
        ));
    }
    Ok(PreparedApply {
        staged: Ok(PreparedFiles {
            op_id: request.op_id.clone(),
            verify_requested,
            canon_root,
            files: prepared_owned,
            failed_files,
            ast_diagnostics: all_ast_diagnostics,
        }),
    })
}

pub fn commit_prepared_edits_with_hooks(
    prepared: PreparedApply,
    tx_dir: Option<&Path>,
    commit_meta: Option<&TxCommitMeta>,
    post_rename_hook: PostRenameHook<'_>,
    post_commit_hook: PostCommitJournalHook<'_>,
) -> Result<ApplyOutcome> {
    let PreparedFiles {
        op_id: request_id,
        verify_requested,
        canon_root,
        files: mut prepared_owned,
        mut failed_files,
        ast_diagnostics: all_ast_diagnostics,
    } = match prepared.staged {
        Ok(s) => s,
        Err(outcome) => return Ok(outcome),
    };
    for file in &prepared_owned {
        if let Err(err) = validate_prepared_file(&canon_root, file) {
            failed_files.push(FailedFileEdit {
                path: file.rel_path.clone(),
                error: err.to_string(),
                ast_diagnostic: None,
            });
            return Ok(aborted_outcome(
                request_id,
                verify_requested,
                EditStatus::AbortedConflict,
                err.to_string(),
                all_ast_diagnostics,
                failed_files,
            ));
        }
    }

    let (mut journal_entries, mut summaries, mut post_apply_hashes) = (
        Vec::with_capacity(prepared_owned.len()),
        Vec::with_capacity(prepared_owned.len()),
        BTreeMap::new(),
    );
    for file in &mut prepared_owned {
        let mut created_dirs = Vec::new();
        if !file.existed_before
            && let Some(mut cur) = file.abs_path.parent().map(Path::to_path_buf)
        {
            while !cur.exists() && cur.starts_with(&canon_root) && cur != canon_root {
                created_dirs.push(cur.clone());
                let Some(p) = cur.parent() else { break };
                cur = p.to_path_buf();
            }
        }
        journal_entries.push(TxJournalEntry {
            rel_path: file.rel_path.clone(),
            abs_path: file.abs_path.clone(),
            existed_before: file.existed_before,
            original_hash: file.original_hash.clone(),
            target_new_hash: file.new_hash.clone(),
            original_mode: file.original_mode,
            created_dirs,
            original_bytes: std::mem::take(&mut file.original_bytes),
        });
        post_apply_hashes.insert(file.rel_path.clone(), file.new_hash.clone());
        summaries.push(file.summary.clone());
    }

    let op_id = commit_meta
        .map(|m| m.op_id.clone())
        .or_else(|| request_id.clone());
    let final_response = if failed_files.is_empty() {
        ApplyResponse {
            op_id,
            edit_status: EditStatus::Committed,
            verify_status: VerifyStatus::NotRequested,
            files: summaries,
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: None,
            verify_report: None,
        }
    } else {
        let (committed_n, total) = (summaries.len(), summaries.len() + failed_files.len());
        ApplyResponse {
            op_id,
            edit_status: EditStatus::PartiallyCommitted,
            verify_status: if verify_requested {
                VerifyStatus::SkippedPartialCommit
            } else {
                VerifyStatus::NotRequested
            },
            files: summaries,
            failed_files: failed_files.clone(),
            ast_diagnostics: all_ast_diagnostics,
            error: Some(format!(
                "partially committed {committed_n}/{total} file(s); fix failed_files only (do NOT re-apply committed files)"
            )),
            verify_report: None,
        }
    };

    let tx_id = olem_proto::next_unique_id("tx");
    let journal_path = if let Some(dir) = tx_dir {
        fs::create_dir_all(dir)?;
        let (jpath, committed_target, state, op_id_field, receipt) = if let Some(meta) = commit_meta
        {
            let in_progress =
                final_response.edit_status == EditStatus::Committed && verify_requested;
            let rec = TxCommittedReceipt {
                op_id: meta.op_id.clone(),
                worktree_root: canon_root.clone(),
                edits_fingerprint: meta.edits_fingerprint.clone(),
                post_apply_hashes: post_apply_hashes.clone(),
                in_progress,
                active_verify_instance: if in_progress {
                    meta.active_verify_instance.clone()
                } else {
                    String::new()
                },
                active_verify_pid: if in_progress {
                    meta.active_verify_pid
                } else {
                    0
                },
                response: final_response.clone(),
                updated_at_secs: meta.updated_at_secs,
            };
            (
                prepared_journal_path_for_op(dir, &meta.op_id),
                Some(committed_journal_path_for_op(dir, &meta.op_id)),
                None,
                Some(meta.op_id.clone()),
                Some(rec),
            )
        } else {
            (
                dir.join(format!("{tx_id}.journal")),
                None,
                Some("prepared".into()),
                request_id.clone(),
                None,
            )
        };
        let journal = TxJournal {
            tx_id: tx_id.clone(),
            op_id: op_id_field,
            state,
            worktree_root: canon_root.clone(),
            entries: journal_entries,
            receipt,
        };
        let prep_tmp = dir.join(format!(".preparing-{tx_id}.tmp"));
        let stage_res = (|| -> Result<()> {
            {
                let mut jf = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&prep_tmp)?;
                write_journal_binary(&mut jf, &journal)?;
                sync_temp_file_ordered(&jf)?;
            }
            olem_proto::rename_with_windows_retry(&prep_tmp, &jpath)?;
            sync_dir_ordered(dir)
        })();
        journal_entries = journal.entries;
        if let Err(err) = stage_res {
            let _ = fs::remove_file(&prep_tmp);
            return Err(err).with_context(|| {
                format!("tx_id={tx_id} stage=prepare journal={}", jpath.display())
            });
        }
        Some((dir.to_path_buf(), jpath, committed_target))
    } else {
        None
    };

    let mut parent_dirs = BTreeSet::<PathBuf>::new();
    for (idx, file) in prepared_owned.iter().enumerate() {
        if let Err(err) = write_file_atomically(&canon_root, file) {
            let rb = rollback_journal_entries(&canon_root, &journal_entries[..idx]);
            let mut errs = rb.errors;
            if errs.is_empty()
                && let Some((ref dir, ref jpath, _)) = journal_path
            {
                if let Err(e) = olem_proto::remove_file_with_windows_retry(jpath) {
                    errs.push(format!("journal unlink '{}': {e}", jpath.display()));
                } else if let Err(e) = sync_dir_checked(dir) {
                    errs.push(format!("tx_dir sync '{}': {e}", dir.display()));
                }
            }
            let mut msg = format!(
                "atomic commit aborted on '{}' tx_id={tx_id} stage=publish completed={idx}: {err:#}",
                file.rel_path
            );
            if !rb.warnings.is_empty() {
                msg.push_str(&format!(" | rollback warnings: {}", rb.warnings.join("; ")));
            }
            if !errs.is_empty() {
                anyhow::bail!(
                    "{msg} | CRITICAL rollback/journal persistence failure: {}",
                    errs.join("; ")
                );
            }
            return Ok(aborted_outcome(
                request_id,
                verify_requested,
                EditStatus::AbortedConflict,
                msg,
                vec![],
                failed_files,
            ));
        }
        // Persist both the file and any newly created directory entries, children first.
        parent_dirs.extend(file.abs_path.parent().map(Path::to_path_buf));
        parent_dirs.extend(
            journal_entries[idx]
                .created_dirs
                .iter()
                .filter_map(|dir| dir.parent().map(Path::to_path_buf)),
        );
        if let Some(hook) = post_rename_hook {
            hook(idx, &file.rel_path)?;
        }
    }

    let finalize_res: Result<Option<PathBuf>> = (|| {
        let last_idx = parent_dirs.len().saturating_sub(1);
        for (i, pdir) in parent_dirs.iter().rev().enumerate() {
            let res = if journal_path.is_none() && i == last_idx {
                sync_dir_checked(pdir)
            } else {
                sync_dir_ordered(pdir)
            };
            res.with_context(|| format!("failed to fsync parent dir '{}'", pdir.display()))?;
        }
        if let Some((_, ref jpath, ref committed_target)) = journal_path {
            let ret = if let Some(cpath) = committed_target {
                olem_proto::rename_with_windows_retry(jpath, cpath).with_context(|| {
                    format!(
                        "failed to mark journal committed '{}' -> '{}'",
                        jpath.display(),
                        cpath.display()
                    )
                })?;
                Some(cpath.clone())
            } else {
                olem_proto::remove_file_with_windows_retry(jpath).with_context(|| {
                    format!("failed to unlink committed journal '{}'", jpath.display())
                })?;
                None
            };
            return Ok(ret);
        }
        Ok(None)
    })();

    let committed_journal_path = match finalize_res {
        Ok(cpath) => cpath,
        Err(fin_err) => {
            let mut rb = rollback_journal_entries(&canon_root, &journal_entries);
            if rb.errors.is_empty()
                && let Some((dir, jpath, _)) = &journal_path
            {
                if let Err(err) = olem_proto::remove_file_with_windows_retry(jpath) {
                    rb.errors.push(format!(
                        "failed to remove prepared journal '{}': {err}",
                        jpath.display()
                    ));
                } else if let Err(err) = sync_dir_checked(dir) {
                    rb.errors.push(format!(
                        "failed to sync journal directory '{}': {err:#}",
                        dir.display()
                    ));
                }
            }
            anyhow::bail!(
                "transaction durability finalization failed tx_id={tx_id} stage=finalize ({fin_err:#}), rollback_errors={:?}, rollback_warnings={:?}",
                rb.errors,
                rb.warnings
            );
        }
    };
    // The marker is already visible. Rolling files back here would contradict the receipt.
    if let Some((dir, _, _)) = &journal_path {
        sync_dir_checked(dir).with_context(|| format!(
            "tx_id={tx_id} op_id={:?} stage=sync_commit files published, durability unconfirmed for '{}'. Check operation status before retrying",
            final_response.op_id, dir.display()
        ))?;
    }
    if let (Some(hook), Some(cpath)) = (post_commit_hook, committed_journal_path.as_ref()) {
        hook(cpath)?;
    }
    Ok(ApplyOutcome {
        response: final_response,
        post_apply_hashes,
        committed_journal_path,
    })
}

pub fn recover_pending_journals(tx_dir: &Path) -> Result<Vec<String>> {
    if !tx_dir.try_exists()? {
        return Ok(vec![]);
    }
    let (mut notes, mut errors, mut unlinked_any) = (Vec::new(), Vec::new(), false);
    for entry in fs::read_dir(tx_dir)? {
        let path = entry?.path();
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|e| e.to_str());
        if ext == Some("tmp")
            && (fname.starts_with(".preparing-") || fname.starts_with(".committed-"))
        {
            if fs::remove_file(&path).is_ok() {
                unlinked_any = true;
            }
            continue;
        }
        if ext != Some("journal") || fname.starts_with("committed-") {
            continue;
        }
        let (mut journal, is_binary) = match read_journal_for_recovery(&path) {
            Ok(pair) => pair,
            Err(e) => {
                let msg = if e.downcast_ref::<std::io::Error>().is_some() {
                    format!("failed to read journal '{}': {e}", path.display())
                } else {
                    format!("corrupt journal '{}': {e}", path.display())
                };
                errors.push(msg);
                continue;
            }
        };
        if journal.state.as_deref() == Some("committed") {
            continue;
        }
        // Legacy JSON journals may use a workspace alias such as /var on macOS.
        // Normalize only the root, never follow a redirected directory below it.
        if !is_binary {
            let root = &journal.worktree_root;
            let canon = fs::canonicalize(root).with_context(|| {
                format!(
                    "stage=recover cannot resolve workspace for '{}'",
                    path.display()
                )
            })?;
            for entry in &mut journal.entries {
                for p in std::iter::once(&mut entry.abs_path).chain(&mut entry.created_dirs) {
                    if let Ok(suffix) = p.strip_prefix(root) {
                        *p = canon.join(suffix);
                    }
                }
            }
            journal.worktree_root = canon;
        }
        if let Some(entry) = journal.entries.iter().find(|entry| {
            entry.existed_before
                && blake3::hash(&entry.original_bytes).to_hex().as_str() != entry.original_hash
        }) {
            errors.push(format!(
                "corrupt journal '{}' original hash mismatch for '{}'",
                path.display(),
                entry.rel_path
            ));
            continue;
        }
        let rb = rollback_journal_entries(&journal.worktree_root, &journal.entries);
        if !rb.errors.is_empty() {
            errors.extend(
                rb.errors
                    .into_iter()
                    .map(|e| format!("stage=recover tx_id={}: {e}", journal.tx_id)),
            );
            continue;
        }
        notes.push(format!("recovered journal {}", journal.tx_id));
        notes.extend(rb.warnings);
        match fs::remove_file(&path) {
            Ok(()) => unlinked_any = true,
            Err(e) => errors.push(format!(
                "failed to remove recovered journal '{}': {e}",
                path.display()
            )),
        }
    }
    if unlinked_any && let Err(e) = sync_dir_checked(tx_dir) {
        errors.push(format!("failed to sync tx_dir '{}': {e}", tx_dir.display()));
    }
    anyhow::ensure!(
        errors.is_empty(),
        "journal recovery incomplete: {}",
        errors.join("; ")
    );
    Ok(notes)
}

fn short_hash(h: &str) -> String {
    h.get(..16).unwrap_or(h).to_string()
}

fn sync_dir_ordered(dir: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    if std::env::var("OLEM_STRICT_FSYNC").ok().as_deref() != Some("1")
        && let Ok(d) = fs::File::open(dir)
        && unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&d), libc::F_BARRIERFSYNC) } == 0
    {
        return Ok(());
    }
    sync_dir_checked(dir)
}

fn sync_dir_checked(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let d = fs::File::open(dir)
            .with_context(|| format!("failed to open directory '{}' for fsync", dir.display()))?;
        d.sync_all()
            .with_context(|| format!("failed to fsync directory '{}'", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn get_unix_mode(perms: &fs::Permissions) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.mode()
    }
    #[cfg(not(unix))]
    {
        let _ = perms;
        0o644
    }
}

fn apply_unix_mode(file: &fs::File, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

fn resolve_target_path(canon_root: &Path, rel: &str, allow_missing: bool) -> Result<PathBuf> {
    anyhow::ensure!(
        !olem_proto::is_drive_relative_path(rel),
        "drive-relative path '{rel}' is not allowed"
    );
    #[cfg(windows)]
    {
        anyhow::ensure!(
            !olem_proto::has_ntfs_ads_str(rel),
            "NTFS alternate data stream path '{rel}' is not allowed"
        );
        anyhow::ensure!(
            !olem_proto::has_windows_reserved_device_name(Path::new(rel)),
            "Windows reserved device name in path '{rel}' is not allowed"
        );
    }
    let candidate = if Path::new(rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        canon_root.join(rel)
    };
    if candidate
        .try_exists()
        .with_context(|| format!("cannot inspect target '{rel}'"))?
    {
        let canon = fs::canonicalize(&candidate)
            .with_context(|| format!("failed to canonicalize '{rel}'"))?;
        anyhow::ensure!(
            canon.starts_with(canon_root),
            "path '{rel}' escapes workspace root"
        );
        return Ok(canon);
    }
    anyhow::ensure!(allow_missing, "target file '{rel}' does not exist");
    let mut ancestor = candidate.parent();
    while let Some(anc) = ancestor {
        if anc
            .try_exists()
            .with_context(|| format!("cannot inspect parent of '{rel}'"))?
        {
            let canon_anc = fs::canonicalize(anc)?;
            anyhow::ensure!(
                canon_anc.starts_with(canon_root),
                "path '{rel}' escapes workspace root"
            );
            let suffix = candidate.strip_prefix(anc)?;
            anyhow::ensure!(
                !suffix
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir)),
                "path '{rel}' contains '..' components"
            );
            return Ok(canon_anc.join(suffix));
        }
        ancestor = anc.parent();
    }
    anyhow::bail!("cannot resolve parent directory for '{rel}'")
}

#[inline]
fn line_slice_indexed<'a>(text: &'a str, offsets: &[usize], idx: usize) -> &'a str {
    let end = offsets.get(idx + 1).copied().unwrap_or(text.len());
    let line = &text[offsets[idx]..end];
    match line.strip_suffix('\n') {
        Some(body) => body.strip_suffix('\r').unwrap_or(body),
        None => line,
    }
}

fn indexed_lines<'a>(
    text: &'a str,
    offsets: &'a [usize],
) -> impl DoubleEndedIterator<Item = &'a str> + Clone {
    (0..line_count_from_offsets(offsets, text.len()))
        .map(move |i| line_slice_indexed(text, offsets, i))
}

fn compute_post_edit_locations(file: &mut StagedFile) -> (Vec<String>, Vec<String>) {
    let old_text = &file.decoded.text;
    let new_text = &file.current_text;
    let new_count = line_count_from_offsets(&file.line_offsets, new_text.len());
    if new_count == 0 || new_text == old_text {
        return (vec![], vec![]);
    }
    let old_count = file.original_line_count();
    let common_byte_prefix = old_text
        .as_bytes()
        .iter()
        .zip(new_text.as_bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let mut prefix = file
        .original_line_offsets
        .partition_point(|&o| o <= common_byte_prefix)
        .saturating_sub(1)
        .min(old_count.min(new_count));
    while prefix < old_count.min(new_count)
        && line_slice_indexed(old_text, &file.original_line_offsets, prefix)
            == line_slice_indexed(new_text, &file.line_offsets, prefix)
    {
        prefix += 1;
    }

    let max_suffix = old_count.min(new_count) - prefix;
    let common_byte_suffix = old_text.as_bytes()[common_byte_prefix..]
        .iter()
        .rev()
        .zip(new_text.as_bytes()[common_byte_prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let new_suffix_start_byte = new_text.len() - common_byte_suffix;
    let first_full_suffix_line = file
        .line_offsets
        .partition_point(|&o| o < new_suffix_start_byte);
    let mut suffix = new_count
        .saturating_sub(first_full_suffix_line)
        .min(max_suffix);
    while suffix < max_suffix
        && line_slice_indexed(
            old_text,
            &file.original_line_offsets,
            old_count - 1 - suffix,
        ) == line_slice_indexed(new_text, &file.line_offsets, new_count - 1 - suffix)
    {
        suffix += 1;
    }

    let start_line = (prefix + 1).min(new_count);
    let end_line = (new_count - suffix).max(start_line);
    let range = if start_line == end_line {
        format!("L{start_line}")
    } else {
        format!("L{start_line}-L{end_line}")
    };
    let old_sym_fingerprints: std::collections::HashSet<(String, [u8; 32])> =
        olem_graph::collect_symbol_spans(file.grammar, &file.decoded.text)
            .into_iter()
            .filter(|s| s.kind != "impl")
            .filter_map(|s| {
                let body = file.decoded.text.get(s.start_byte..s.end_byte)?;
                Some((s.qualified_name, *blake3::hash(body.as_bytes()).as_bytes()))
            })
            .collect();
    let overlapping: Vec<(String, usize, usize, usize, usize)> = file
        .symbols()
        .iter()
        .filter(|s| s.kind != "impl" && s.start_line <= end_line && s.end_line >= start_line)
        .map(|s| {
            (
                s.qualified_name.clone(),
                s.start_line,
                s.end_line,
                s.start_byte,
                s.end_byte,
            )
        })
        .collect();
    let mut syms: Vec<String> = overlapping
        .iter()
        .filter(|(qname, _, _, sb, eb)| {
            file.current_text.get(*sb..*eb).is_none_or(|body| {
                !old_sym_fingerprints
                    .contains(&(qname.clone(), *blake3::hash(body.as_bytes()).as_bytes()))
            })
        })
        .take(8)
        .map(|(qname, sl, el, _, _)| format!("{qname} (L{sl}-L{el})"))
        .collect();
    if syms.is_empty() {
        syms = overlapping
            .into_iter()
            .take(8)
            .map(|(qname, sl, el, _, _)| format!("{qname} (L{sl}-L{el})"))
            .collect();
    }
    (vec![range], syms)
}

/// Advances past the remainder of the current line and any following blank lines.
fn skip_to_next_content_line(text: &str, mut pos: usize) -> usize {
    let bytes = text.as_bytes();
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r') {
        pos += 1;
    }
    if bytes.get(pos) == Some(&b'\n') {
        pos += 1;
        while let Some(nl) = text[pos..].find('\n') {
            if !text[pos..pos + nl].trim().is_empty() {
                break;
            }
            pos += nl + 1;
        }
    }
    pos
}

/// PHP import anchor from the syntax tree: after the opening tag, file-level comments,
/// `declare(...)` and a `namespace X;` statement, or just inside the first braced
/// `namespace X { ... }` body, so a first `use` never lands outside PHP or before the namespace.
fn php_import_insert_offset(text: &str) -> Option<usize> {
    let tree = olem_graph::parse_tree(GrammarId::Php, text)?;
    let root = tree.root_node();
    let (mut pos, mut seen_tag) = (None, false);
    let mut c = root.walk();
    for ch in root.children(&mut c) {
        match ch.kind() {
            "php_tag" => {
                seen_tag = true;
                pos = Some(ch.end_byte());
            }
            "text" if !seen_tag => {}
            "comment" | "declare_statement" if seen_tag => pos = Some(ch.end_byte()),
            "namespace_definition" if seen_tag => {
                if let Some(body) = ch.child_by_field_name("body") {
                    let open = body.start_byte() + 1;
                    let line_end = text[open..].find('\n').map_or(text.len(), |i| open + i + 1);
                    return Some(if text[open..line_end].trim().is_empty() {
                        line_end
                    } else {
                        open
                    });
                }
                pos = Some(ch.end_byte());
                break;
            }
            _ => break,
        }
    }
    pos.map(|p| skip_to_next_content_line(text, p))
}

fn find_import_insert_offset(grammar: GrammarId, text: &str) -> usize {
    if grammar == GrammarId::Php
        && let Some(pos) = php_import_insert_offset(text)
    {
        return pos;
    }
    let mut pos = 0usize;
    for seg in text.split_inclusive('\n') {
        let t = seg.trim();
        let keep = t.is_empty()
            || t.starts_with("#!")
            || t.starts_with("//!")
            || (grammar == GrammarId::Rust && t.starts_with("#!["))
            || (matches!(grammar, GrammarId::Go | GrammarId::Java) && t.starts_with("package "))
            || (grammar == GrammarId::Gdscript
                && (t == "@tool"
                    || t == "tool"
                    || t.starts_with("@icon(")
                    || t.starts_with("class_name ")
                    || t.starts_with("extends ")))
            || (grammar == GrammarId::Php
                && (t == "<?php"
                    || t == "<?"
                    || t.starts_with("declare(")
                    || (t.starts_with("namespace ") && t.ends_with(';'))));
        if keep {
            pos += seg.len();
        } else {
            break;
        }
    }
    pos
}

fn format_symbol_not_found_err(file: &mut StagedFile, symbol: &str) -> String {
    let available: Vec<String> = file
        .symbols()
        .iter()
        .take(12)
        .map(|s| format!("{} (L{}-L{})", s.qualified_name, s.start_line, s.end_line))
        .collect();
    let lower = symbol.to_ascii_lowercase();
    let extra = if lower.contains("import") || lower.contains("use") {
        format!(
            "\nHint: use symbol=\"imports\" to edit the top-of-file import block.\nFile header:\n{}",
            numbered_context_snippet_indexed(&file.current_text, &file.line_offsets, 4, 4)
        )
    } else {
        String::new()
    };
    format!(
        "symbol '{symbol}' not found in '{}'. Available symbols: [{}]{extra}",
        file.rel_path,
        available.join(", ")
    )
}

fn insert_imports_at_top(file: &mut StagedFile, text: &str) {
    let pos = find_import_insert_offset(file.grammar, &file.current_text);
    let mut payload = String::new();
    if pos > 0 && !file.current_text[..pos].ends_with('\n') {
        payload.push('\n');
    }
    payload.push_str(text.trim_end_matches('\n'));
    payload.push('\n');
    if pos < file.current_text.len() && !file.current_text[pos..].starts_with('\n') {
        payload.push('\n');
    }
    file.replace_range(pos, pos, &payload);
}

fn find_unique_symbol(file: &mut StagedFile, symbol: &str) -> Result<olem_graph::SymbolSpan> {
    let spans = file.find_symbols(symbol);
    if spans.is_empty() {
        anyhow::bail!("{}", format_symbol_not_found_err(file, symbol));
    }
    if spans.len() > 1 {
        let desc: Vec<String> = spans
            .iter()
            .map(|s| format!("{} (L{}-L{})", s.qualified_name, s.start_line, s.end_line))
            .collect();
        anyhow::bail!(
            "ambiguous symbol '{}' in '{}': matched {} spans [{}]; specify a qualified name",
            symbol,
            file.rel_path,
            spans.len(),
            desc.join(", ")
        );
    }
    Ok(spans.into_iter().next().unwrap())
}

fn apply_symbol_replacement(file: &mut StagedFile, symbol: &str, replacement: &str) -> Result<()> {
    let normalized_rep = replacement.replace("\r\n", "\n");
    if symbol == "imports" || symbol == "__imports__" {
        if let Some(span) = file.import_span() {
            file.replace_range(
                span.start_byte,
                span.end_byte,
                normalized_rep.trim_end_matches('\n'),
            );
        } else {
            insert_imports_at_top(file, &normalized_rep);
        }
        return Ok(());
    }
    let span = find_unique_symbol(file, symbol)?;
    let (attr_start_byte, _) = leading_attributed_start_byte_with_offsets(
        &file.current_text,
        &file.line_offsets,
        span.start_byte,
    );
    let sym_line_start_byte = file.current_text[..span.start_byte]
        .rfind('\n')
        .map_or(0, |i| i + 1);
    let line_indent = &file.current_text[sym_line_start_byte..span.start_byte];
    let is_pure_indent =
        !line_indent.is_empty() && line_indent.chars().all(|c| c == ' ' || c == '\t');
    let mut final_rep = normalized_rep;
    if final_rep.ends_with('\n') && file.current_text.as_bytes().get(span.end_byte) == Some(&b'\n')
    {
        final_rep.pop();
    }
    let rep_trimmed = final_rep.trim_start_matches([' ', '\t']);
    let rep_has_doc_or_attr = ["///", "/**", "#[", "@"]
        .iter()
        .any(|p| rep_trimmed.starts_with(p));
    let effective_start = if attr_start_byte < sym_line_start_byte && rep_has_doc_or_attr {
        if !final_rep.starts_with([' ', '\t'])
            && is_pure_indent
            && file.current_text[attr_start_byte..].starts_with(line_indent)
        {
            final_rep = format!("{line_indent}{final_rep}");
        }
        attr_start_byte
    } else if is_pure_indent && final_rep.starts_with(line_indent) {
        sym_line_start_byte
    } else {
        span.start_byte
    };
    file.replace_range(effective_start, span.end_byte, &final_rep);
    Ok(())
}

fn looks_like_declaration_start(rep: &str) -> bool {
    let first_code = rep
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !["//", "#", "/*", "*", "@"].iter().any(|p| l.starts_with(p)))
        .unwrap_or("");
    const DECL_PREFIXES: &[&str] = &[
        "pub ",
        "pub(",
        "async ",
        "unsafe ",
        "const ",
        "extern ",
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "impl",
        "type ",
        "static ",
        "mod ",
        "def ",
        "class ",
        "function ",
        "export ",
        "interface ",
        "func ",
        "public ",
        "private ",
        "protected ",
        "default ",
    ];
    DECL_PREFIXES.iter().any(|p| first_code.starts_with(p))
}

fn apply_symbol_insert(
    file: &mut StagedFile,
    symbol: &str,
    insert: &str,
    before: bool,
) -> Result<()> {
    let normalized_ins = insert.replace("\r\n", "\n");
    let span = if symbol == "imports" || symbol == "__imports__" {
        match file.import_span() {
            Some(s) => s,
            None => {
                insert_imports_at_top(file, &normalized_ins);
                return Ok(());
            }
        }
    } else {
        find_unique_symbol(file, symbol)?
    };
    let (pos, mut payload) = if before {
        (
            leading_attributed_start_byte_with_offsets(
                &file.current_text,
                &file.line_offsets,
                span.start_byte,
            )
            .0,
            normalized_ins,
        )
    } else {
        let line_end = file.current_text[span.end_byte..]
            .find('\n')
            .map_or(file.current_text.len(), |nl| span.end_byte + nl + 1);
        let mut p = String::new();
        if line_end > 0 && !file.current_text[..line_end].ends_with('\n') {
            p.push('\n');
        }
        p.push_str(&normalized_ins);
        (line_end, p)
    };
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    file.replace_range(pos, pos, &payload);
    Ok(())
}

fn format_block_failure_context(
    text: &str,
    line_offsets: &[usize],
    target: &str,
    hint_line: Option<usize>,
) -> String {
    let total_lines = line_count_from_offsets(line_offsets, text.len());
    if total_lines == 0 {
        return "\nActual file is empty.".into();
    }
    let center = hint_line
        .map(|h| h.clamp(1, total_lines))
        .unwrap_or_else(|| {
            let toks: Vec<&str> = target
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|t| t.len() >= 2)
                .collect();
            if toks.is_empty() {
                return 1;
            }
            indexed_lines(text, line_offsets)
                .enumerate()
                .max_by_key(|(_, l)| toks.iter().filter(|t| l.contains(**t)).count())
                .map_or(1, |(i, _)| i + 1)
        });
    format!(
        "\nActual file lines near L{}-L{}:\n{}",
        center.saturating_sub(2).max(1),
        (center + 2).min(total_lines),
        numbered_context_snippet_indexed(text, line_offsets, center, 2)
    )
}

struct BlockMatches {
    ranges: Vec<(usize, usize)>,
    tolerant: bool,
}

fn resolve_block_spans(
    file: &StagedFile,
    idx: usize,
    block: &TextBlock,
    target: &str,
) -> Result<BlockMatches> {
    const MAX_DRIFT_LINES: usize = 50;
    let check_ambiguity = |hits: &[(usize, usize)], kind: &str| -> Result<()> {
        if hits.len() > 1 && !block.replace_all {
            let mut locations = hits
                .iter()
                .take(12)
                .map(|&(s, _)| format!("L{}", file.byte_offset_to_line(s)))
                .collect::<Vec<_>>()
                .join(", ");
            if hits.len() > 12 {
                locations.push_str(", ...");
            }
            anyhow::bail!(
                "ambiguous {kind} in '{}' (block #{idx}): matched {} occurrences at [{locations}]; provide more context, line bounds, or replace_all=true{}",
                file.rel_path,
                hits.len(),
                format_block_failure_context(
                    &file.current_text,
                    &file.line_offsets,
                    target,
                    block.start_line
                )
            );
        }
        Ok(())
    };
    let (scope_start, scope_end) = file.line_bounds_to_byte_range(block.start_line, block.end_line);
    let exact_hits: Vec<_> = file.current_text[scope_start..scope_end]
        .match_indices(target)
        .map(|(o, _)| (scope_start + o, scope_start + o + target.len()))
        .collect();
    if !exact_hits.is_empty() {
        check_ambiguity(&exact_hits, "target")?;
        return Ok(BlockMatches {
            ranges: exact_hits,
            tolerant: false,
        });
    }
    let tolerant_hits = find_whitespace_tolerant_matches(
        &file.current_text,
        &file.line_offsets,
        target,
        block.start_line,
        block.end_line,
    );
    if !tolerant_hits.is_empty() {
        check_ambiguity(&tolerant_hits, "whitespace-tolerant match")?;
        return Ok(BlockMatches {
            ranges: tolerant_hits,
            tolerant: true,
        });
    }
    if block.start_line.is_some() || block.end_line.is_some() {
        let hint_line = block.start_line.or(block.end_line).unwrap_or(1);
        let mut full_exact = file.current_text.match_indices(target);
        if let Some((pos, _)) = full_exact.next()
            && full_exact.next().is_none()
            && file.byte_offset_to_line(pos).abs_diff(hint_line) <= MAX_DRIFT_LINES
        {
            return Ok(BlockMatches {
                ranges: vec![(pos, pos + target.len())],
                tolerant: false,
            });
        }
        let full_tol = find_whitespace_tolerant_matches(
            &file.current_text,
            &file.line_offsets,
            target,
            None,
            None,
        );
        if full_tol.len() == 1
            && file.byte_offset_to_line(full_tol[0].0).abs_diff(hint_line) <= MAX_DRIFT_LINES
        {
            return Ok(BlockMatches {
                ranges: full_tol,
                tolerant: true,
            });
        }
    }
    let sym_hint = if !target.contains('\n')
        && (target.contains("::")
            || ["impl ", "fn ", "pub fn "]
                .iter()
                .any(|p| target.starts_with(p)))
    {
        "\nHint: 'target' matches literal source lines; to replace a function/type by name, use {\"path\": \"...\", \"symbol\": \"...\", \"replacement\": \"...\"} instead."
    } else {
        ""
    };
    anyhow::bail!(
        "target block #{idx} not found in '{}' (tried exact, whitespace-tolerant, and <=50-line drift recovery){sym_hint}{}",
        file.rel_path,
        format_block_failure_context(
            &file.current_text,
            &file.line_offsets,
            target,
            block.start_line
        )
    );
}

fn apply_block_replacements(file: &mut StagedFile, blocks: &[TextBlock]) -> Result<()> {
    anyhow::ensure!(
        !blocks.is_empty(),
        "empty blocks list for '{}'",
        file.rel_path
    );
    for (idx, block) in blocks.iter().enumerate() {
        block
            .validate()
            .map_err(|reason| anyhow::anyhow!("{} blocks[{idx}] {reason}", file.rel_path))?;
        let target = normalize_lf(&block.target);
        let replacement = normalize_lf(&block.replacement);
        let hits = resolve_block_spans(file, idx, block, &target)?;
        // Tolerant matches span entire lines. Only the last line can lack LF.
        let preserve_lf = hits.tolerant && !replacement.ends_with('\n');
        let text_len = file.current_text.len();
        let final_lf = file.current_text.ends_with('\n');
        file.replace_ranges_batch(hits.ranges.iter().map(|&(start, end)| Replacement {
            start,
            end,
            text: &replacement,
            append_lf: preserve_lf && (end < text_len || final_lf),
        }));
    }
    Ok(())
}

fn short_rev(hash: &str) -> String {
    hash.chars().take(6).collect()
}

fn infer_blocks_reread_range_for_text(text: &str, blocks: &[TextBlock]) -> (usize, usize) {
    let line_offsets = build_line_offsets(text);
    let total = line_count_from_offsets(&line_offsets, text.len()).max(1);
    if total <= 60 {
        return (1, total);
    }
    let mut min_l = usize::MAX;
    let mut max_l = 0usize;
    for b in blocks {
        if b.start_line.is_some() || b.end_line.is_some() {
            let s = b.start_line.unwrap_or(1).clamp(1, total);
            let e = b.end_line.unwrap_or(s.saturating_add(20)).clamp(s, total);
            min_l = min_l.min(s);
            max_l = max_l.max(e);
            continue;
        }
        let norm_t = normalize_lf(&b.target);
        if let Some(pos) = text.find(norm_t.as_ref()) {
            let text_len = text.len();
            let s = byte_offset_to_line_indexed(&line_offsets, text_len, pos);
            let e = byte_offset_to_line_indexed(
                &line_offsets,
                text_len,
                pos.saturating_add(norm_t.len().saturating_sub(1)),
            );
            min_l = min_l.min(s);
            max_l = max_l.max(e);
        } else if let Some(anchor) = norm_t.lines().map(str::trim).find(|l| l.len() >= 3) {
            for (idx, src_line) in text.lines().enumerate() {
                if src_line.trim().contains(anchor) {
                    let s = idx + 1;
                    let e = s.saturating_add(norm_t.lines().count()).min(total);
                    min_l = min_l.min(s);
                    max_l = max_l.max(e);
                    break;
                }
            }
        }
    }
    if min_l <= max_l && min_l != usize::MAX {
        (
            min_l.saturating_sub(5).max(1),
            max_l.saturating_add(5).min(total),
        )
    } else {
        (1, total.min(60))
    }
}

fn validate_file_edit_revisions(
    rel_path: &str,
    existed_before: bool,
    original_hash: &str,
    decoded_text: &str,
    file_edits: &[&FileEdit],
) -> Result<()> {
    let current = short_rev(original_hash);
    for edit in file_edits {
        let rev = match edit {
            FileEdit::ReplaceLines {
                start_line,
                end_line,
                rev,
                ..
            } => {
                let Some(rev_s) = rev.as_deref().map(str::trim).filter(|r| !r.is_empty()) else {
                    anyhow::bail!(
                        "line-range edit needs \"rev\" from the \"=== Slice … rev=xxxxxx ===\" header of the read that showed these lines; re-read \"{rel_path}:{start_line}-{end_line}\" or use {{path,target,replacement}}"
                    );
                };
                rev_s
            }
            FileEdit::ReplaceBlocks {
                rev: Some(raw_rev), ..
            }
            | FileEdit::ReplaceSymbolBody {
                rev: Some(raw_rev), ..
            } => {
                let rev_s = raw_rev.trim();
                if rev_s.is_empty() {
                    anyhow::bail!(
                        "invalid blank \"rev\" for \"{rel_path}\": omit \"rev\" for unversioned target/blocks/symbol edits, or pass the 6-char hex revision from the \"=== Slice … rev=xxxxxx ===\" header"
                    );
                }
                rev_s
            }
            _ => continue,
        };
        if !existed_before || !rev.eq_ignore_ascii_case(&current) {
            anyhow::ensure!(
                rev.len() == 6 && rev.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid rev for '{rel_path}': re-read the file and pass the 6 hex digits from its slice header"
            );
            let (start, end) = match edit {
                FileEdit::ReplaceLines {
                    start_line,
                    end_line,
                    ..
                } => (*start_line, *end_line),
                FileEdit::ReplaceBlocks { blocks, .. } => {
                    infer_blocks_reread_range_for_text(decoded_text, blocks)
                }
                FileEdit::ReplaceSymbolBody { symbol, .. } => {
                    let total = decoded_text.lines().count().max(1);
                    olem_graph::collect_symbol_spans(
                        GrammarId::from_path(Path::new(rel_path)),
                        decoded_text,
                    )
                    .into_iter()
                    .find(|s| s.qualified_name == *symbol || s.name == *symbol)
                    .map(|s| {
                        let st = s.start_line.max(1);
                        (st, s.end_line.clamp(st, total))
                    })
                    .unwrap_or((1, total.min(60)))
                }
                _ => unreachable!(),
            };
            anyhow::bail!(
                "stale rev {rev} (file is now {current}): \"{rel_path}\" changed since it was read; re-read \"{rel_path}:{start}-{end}\""
            );
        }
    }
    Ok(())
}

const SNAP_CLOSERS: &[&str] = &[
    "}", "};", "},", "})", "});", "}),", ")", ");", "),", "]", "];", "],",
];

fn try_snap_trailing_closers(
    file: &mut StagedFile,
    file_edits: &[&FileEdit],
) -> Option<Vec<String>> {
    if !file_edits
        .iter()
        .all(|e| matches!(e, FileEdit::ReplaceLines { .. }))
    {
        return None;
    }
    let line_count = file.original_line_count();
    let (mut notes, mut owned) = (Vec::new(), Vec::with_capacity(file_edits.len()));
    for edit in file_edits {
        let FileEdit::ReplaceLines {
            path,
            start_line,
            end_line,
            replacement,
            rev,
        } = edit
        else {
            return None;
        };
        let mut end = *end_line;
        if end < line_count {
            let norm = normalize_lf(replacement);
            let last = norm
                .trim_end_matches('\n')
                .rsplit('\n')
                .next()
                .unwrap_or("")
                .trim_end();
            let (s, e) = file.original_line_bounds_to_byte_range(Some(end + 1), Some(end + 1));
            let next = file.decoded.text[s..e].trim_end();
            if last == next && SNAP_CLOSERS.contains(&last.trim()) {
                notes.push(format!("end_line auto-extended L{start_line}-L{end} -> L{start_line}-L{}: replacement already ends with the closing `{}` found at L{}", end + 1, last.trim(), end + 1));
                end += 1;
            }
        }
        owned.push(FileEdit::ReplaceLines {
            path: path.clone(),
            start_line: *start_line,
            end_line: end,
            replacement: replacement.clone(),
            rev: rev.clone(),
        });
    }
    if notes.is_empty() {
        return None;
    }
    file.current_text = file.decoded.text.clone();
    file.line_offsets = file.original_line_offsets.clone();
    file.position_map.reset();
    file.track_position_map = true;
    file.syntax.reset_to_baseline(&file.decoded.text);
    let refs: Vec<&FileEdit> = owned.iter().collect();
    (apply_line_replacements_batch(file, &refs).is_ok() && check_ast_regression(file).is_none())
        .then_some(notes)
}

fn apply_line_replacements_batch(file: &mut StagedFile, edits: &[&FileEdit]) -> Result<()> {
    let (path, line_count) = (&file.rel_path, file.original_line_count());
    let mut batch = Vec::with_capacity(edits.len());
    for edit in edits {
        let FileEdit::ReplaceLines {
            start_line,
            end_line,
            replacement,
            ..
        } = edit
        else {
            continue;
        };
        anyhow::ensure!(
            *start_line >= 1 && *start_line <= *end_line && *end_line <= line_count,
            "line range L{start_line}-L{end_line} is out of range for '{path}' ({line_count} lines)"
        );
        let (old_s, old_e) =
            file.original_line_bounds_to_byte_range(Some(*start_line), Some(*end_line));
        let append_lf = !replacement.is_empty()
            && !replacement.ends_with('\n')
            && file.decoded.text[old_s..old_e].ends_with('\n');
        batch.push((
            old_s,
            old_e,
            (start_line, end_line),
            normalize_lf(replacement),
            append_lf,
        ));
    }
    batch.sort_by_key(|(s, e, ..)| (*s, *e));
    if let Some(pair) = batch.windows(2).find(|pair| pair[0].1 > pair[1].0) {
        let line = file
            .original_line_offsets
            .partition_point(|&offset| offset <= pair[1].0);
        anyhow::bail!(
            "{path} line range starting at L{line} overlaps an earlier edit in this request"
        );
    }

    if let Err(conflict_idx) = file
        .position_map
        .map_original_ranges_in_place(&mut batch, |(s, e, ..)| (s, e))
    {
        let (_, _, (first, last), ..) = batch[conflict_idx];
        anyhow::bail!(
            "{path} L{first}-L{last} overlaps an earlier edit in this request; combine the overlapping edits or re-read the file"
        );
    }
    file.replace_ranges_batch(batch.iter().map(|&(start, end, _, ref text, append_lf)| {
        Replacement {
            start,
            end,
            text,
            append_lf,
        }
    }));
    Ok(())
}

fn find_whitespace_tolerant_matches(
    text: &str,
    line_offsets: &[usize],
    target: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> Vec<(usize, usize)> {
    let pattern: Vec<_> = target.lines().map(str::trim).collect();
    let first = start_line.unwrap_or(1).saturating_sub(1);
    let total = line_count_from_offsets(line_offsets, text.len());
    let limit = end_line.unwrap_or(total).min(total);
    if pattern.is_empty() || pattern.len() > limit.saturating_sub(first) {
        return Vec::new();
    }
    let mut prefix = vec![0; pattern.len()];
    let advance = |mut matched: usize, line: &str, prefix: &[usize]| {
        while matched > 0 && pattern[matched] != line {
            matched = prefix[matched - 1];
        }
        matched + usize::from(pattern[matched] == line)
    };
    for index in 1..pattern.len() {
        prefix[index] = advance(prefix[index - 1], pattern[index], &prefix);
    }
    let mut matches = Vec::new();
    let mut matched = 0;
    for index in first..limit {
        let end = line_offsets.get(index + 1).copied().unwrap_or(text.len());
        matched = advance(matched, text[line_offsets[index]..end].trim(), &prefix);
        if matched == pattern.len() {
            matches.push((line_offsets[index + 1 - matched], end));
            matched = 0;
        }
    }
    matches
}

fn char_col_at_byte(text: &str, line_offsets: &[usize], row: usize, byte_offset: usize) -> usize {
    let ls = line_offsets.get(row).copied().unwrap_or(0);
    let mut end = byte_offset.min(text.len());
    while end > ls && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[ls..end].chars().count() + 1
}

fn collect_syntax_errors(
    root: Node<'_>,
    text: &str,
    line_offsets: &[usize],
    out: &mut Vec<SyntaxErrorSite>,
) {
    walk_preorder(root, |node, _| {
        if !node.is_missing() && !node.is_error() {
            return node.has_error();
        }
        let pos = node.start_position();
        out.push(SyntaxErrorSite {
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            line: pos.row + 1,
            column: char_col_at_byte(text, line_offsets, pos.row, node.start_byte()),
            kind: if node.is_missing() {
                format!("MISSING({})", node.kind())
            } else {
                "ERROR".into()
            },
        });
        false
    });
}

fn delimiter_imbalance(grammar: GrammarId, tree: &Tree, text: &str) -> [usize; 3] {
    let mut bal = [0i64; 3];
    walk_preorder(tree.root_node(), |node, _| {
        let kind = node.kind();
        if kind.contains("comment")
            || kind.contains("string")
            || matches!(
                kind,
                "char_literal" | "heredoc" | "nowdoc" | "heredoc_body" | "nowdoc_body"
            )
            || (grammar == GrammarId::Php && kind == "text")
        {
            return false;
        }
        if node.child_count() > 0 {
            return true;
        }
        match &text[node.byte_range()] {
            "{" | "${" => bal[0] += 1,
            "}" => bal[0] -= 1,
            "(" | "$(" => {
                if !(grammar == GrammarId::Bash
                    && node.parent().is_some_and(|p| p.kind() == "case_item"))
                {
                    bal[1] += 1;
                }
            }
            ")" => {
                if !(grammar == GrammarId::Bash
                    && node.parent().is_some_and(|p| p.kind() == "case_item"))
                {
                    bal[1] -= 1;
                }
            }
            "[" => bal[2] += 1,
            "]" => bal[2] -= 1,
            _ => {}
        }
        false
    });
    bal.map(|count| count.unsigned_abs() as usize)
}

fn script_errors(text: &str) -> std::result::Result<Vec<SyntaxErrorSite>, usize> {
    let mut sites = Vec::new();
    for block in olem_graph::extract_sfc_script_blocks(text) {
        if ts_language(block.grammar).is_none() {
            continue;
        }
        let body = &text[block.body_start_byte..block.body_end_byte];
        let Some(tree) = parse_with_pooled_parser(block.grammar, body, None) else {
            return Err(block.start_line_offset + 1);
        };
        if !tree.root_node().has_error() {
            continue;
        }
        let first = sites.len();
        collect_syntax_errors(
            tree.root_node(),
            body,
            &build_line_offsets(body),
            &mut sites,
        );
        for site in &mut sites[first..] {
            site.line += block.start_line_offset;
            site.start_byte += block.body_start_byte;
            site.end_byte += block.body_start_byte;
        }
    }
    Ok(sites)
}

fn parser_error_diagnostic(file: &StagedFile, line: usize) -> AstDiagnostic {
    let max_line = line_count_from_offsets(&file.line_offsets, file.current_text.len()).max(1);
    let clamped_line = line.clamp(1, max_line);
    AstDiagnostic {
        path: file.rel_path.clone(),
        grammar: file.grammar,
        baseline_errors: 0,
        new_errors: 1,
        line: clamped_line,
        column: 1,
        kind: "PARSER_ERROR".into(),
        context_snippet: numbered_context_snippet_indexed(
            &file.current_text,
            &file.line_offsets,
            clamped_line,
            5,
        ),
    }
}

fn check_ast_regression(file: &mut StagedFile) -> Option<AstDiagnostic> {
    let (baseline, current, delim_regressed) =
        if matches!(file.grammar, GrammarId::Vue | GrammarId::Svelte) {
            let current = match script_errors(&file.current_text) {
                Ok(sites) => sites,
                Err(line) => return Some(parser_error_diagnostic(file, line)),
            };
            if current.is_empty() {
                return None;
            }
            let baseline = match script_errors(&file.decoded.text) {
                Ok(sites) => sites,
                Err(line) => return Some(parser_error_diagnostic(file, line)),
            };
            (baseline, current, false)
        } else {
            if !file.syntax.grammar_supported {
                return None;
            }
            file.syntax.refresh(&file.current_text);
            let Some(new_tree) = file.syntax.current.as_ref() else {
                let first = file.position_map.first_edit_current_offset();
                let line = file.byte_offset_to_line(first).max(1);
                return Some(parser_error_diagnostic(file, line));
            };
            if file.syntax.baseline_parsed && file.syntax.baseline.is_none() {
                let first = file.position_map.first_edit_current_offset();
                let line = file.byte_offset_to_line(first).max(1);
                return Some(parser_error_diagnostic(file, line));
            }
            if !new_tree.root_node().has_error() {
                return None;
            }
            file.syntax.ensure_baseline(&file.decoded.text);
            let (Some(old_tree), Some(new_tree)) =
                (file.syntax.baseline.as_ref(), file.syntax.current.as_ref())
            else {
                let first = file.position_map.first_edit_current_offset();
                let line = file.byte_offset_to_line(first).max(1);
                return Some(parser_error_diagnostic(file, line));
            };
            let mut current = Vec::new();
            collect_syntax_errors(
                new_tree.root_node(),
                &file.current_text,
                &file.line_offsets,
                &mut current,
            );
            let new_imbalance = delimiter_imbalance(file.grammar, new_tree, &file.current_text);
            if current.is_empty() && new_imbalance == [0, 0, 0] {
                return None;
            }
            let mut baseline = Vec::new();
            collect_syntax_errors(
                old_tree.root_node(),
                &file.decoded.text,
                &file.original_line_offsets,
                &mut baseline,
            );
            let regressed = new_imbalance
                .iter()
                .zip(delimiter_imbalance(
                    file.grammar,
                    old_tree,
                    &file.decoded.text,
                ))
                .any(|(&new, old)| new > old);
            (baseline, current, regressed)
        };
    if current.is_empty() && !delim_regressed {
        return None;
    }
    let mut previous = BTreeMap::new();
    for site in &baseline {
        let range = (site.start_byte, site.end_byte);
        let original = &file.decoded.text[site.start_byte..site.end_byte];
        *previous
            .entry((range, site.kind.as_str(), original))
            .or_insert(0usize) += 1;
    }
    let offending = current.iter().find(|site| {
        let Some(range) = file
            .position_map
            .map_current_error_to_original(site.start_byte, site.end_byte)
        else {
            return true;
        };
        let snippet = &file.current_text[site.start_byte..site.end_byte];
        match previous.get_mut(&(range, site.kind.as_str(), snippet)) {
            Some(remaining) if *remaining > 0 => {
                *remaining -= 1;
                false
            }
            _ => true,
        }
    });
    let (line, column, kind, new_errors) = if let Some(site) = offending {
        (site.line, site.column, site.kind.clone(), current.len())
    } else if delim_regressed {
        let first = file.position_map.first_edit_current_offset();
        (
            file.byte_offset_to_line(first),
            1,
            "DELIMITER_IMBALANCE".into(),
            current.len().max(baseline.len() + 1),
        )
    } else {
        return None;
    };
    Some(AstDiagnostic {
        path: file.rel_path.clone(),
        grammar: file.grammar,
        baseline_errors: baseline.len(),
        new_errors,
        line,
        column,
        kind,
        context_snippet: numbered_context_snippet_indexed(
            &file.current_text,
            &file.line_offsets,
            line,
            5,
        ),
    })
}

fn numbered_context_snippet_indexed(
    text: &str,
    line_offsets: &[usize],
    center_line: usize,
    radius: usize,
) -> String {
    let total_lines = line_count_from_offsets(line_offsets, text.len());
    if total_lines == 0 {
        return String::new();
    }
    let start = center_line.saturating_sub(radius + 1).min(total_lines);
    let end = (center_line + radius).min(total_lines);
    if start >= end {
        return String::new();
    }
    let window = (start..end)
        .map(|i| line_slice_indexed(text, line_offsets, i))
        .collect::<Vec<_>>()
        .join("\n");
    let (safe, _) = olem_firewall::redact_secrets_keep_lines(&window);
    let mut out = String::new();
    for (idx, line) in safe.lines().enumerate() {
        let ln = start + idx + 1;
        out.push_str(&format!(
            "{}{ln}|{line}\n",
            if ln == center_line { ">" } else { " " }
        ));
    }
    out.trim_end().to_string()
}

fn sync_temp_file_ordered(f: &fs::File) -> std::io::Result<()> {
    if std::env::var("OLEM_STRICT_FSYNC").ok().as_deref() == Some("1") {
        return f.sync_all();
    }
    #[cfg(target_os = "macos")]
    if unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(f), libc::F_BARRIERFSYNC) } == 0 {
        return Ok(());
    }
    f.sync_all()
}

fn open_file_nonblocking(path: &Path, nofollow: bool) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_NONBLOCK;
        if nofollow {
            flags |= libc::O_NOFOLLOW;
        }
        opts.custom_flags(flags);
    }
    #[cfg(windows)]
    if nofollow {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = nofollow;
    opts.open(path)
}

fn hash_reader_blake3(file: &mut fs::File) -> std::io::Result<blake3::Hash> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
    Ok(hasher.finalize())
}

fn open_and_hash_regular_nofollow(
    path: &Path,
) -> std::io::Result<Option<(blake3::Hash, u64, u32)>> {
    let mut file = match open_file_nonblocking(path, true) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EOPNOTSUPP)) => {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(None);
        }
    }
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    let mode = get_unix_mode(&meta.permissions()) & 0o7777;
    let hash = hash_reader_blake3(&mut file)?;
    Ok(Some((hash, meta.len(), mode)))
}

fn validate_prepared_file(canon_root: &Path, file: &PreparedFile) -> Result<()> {
    let resolved = resolve_target_path(canon_root, &file.rel_path, !file.existed_before)?;
    anyhow::ensure!(
        olem_proto::paths_eq_platform(&resolved, &file.abs_path)
            && !is_sensitive_path(&resolved)
            && olem_proto::protected_edit_ancestor_dir(canon_root, &resolved, None).is_none(),
        "concurrent target path change detected on '{}'",
        file.rel_path
    );
    if file.existed_before {
        let mut f = open_file_nonblocking(&resolved, false)
            .with_context(|| format!("failed to open '{}' for validation", file.rel_path))?;
        let meta = f
            .metadata()
            .with_context(|| format!("failed to stat '{}' for validation", file.rel_path))?;
        anyhow::ensure!(
            meta.is_file(),
            "'{}' is not a regular file",
            resolved.display()
        );
        let (exp_m, cur_m) = (
            file.original_mode & 0o7777,
            get_unix_mode(&meta.permissions()) & 0o7777,
        );
        anyhow::ensure!(
            cur_m == exp_m,
            "concurrent external permission change detected on '{}' ({exp_m:o} -> {cur_m:o}) before rename",
            file.rel_path
        );
        let cur_hash = hash_reader_blake3(&mut f)
            .with_context(|| format!("failed to read '{}' for validation", file.rel_path))?;
        anyhow::ensure!(
            cur_hash.to_hex().as_str() == file.original_hash,
            "concurrent external modification detected on '{}' before rename",
            file.rel_path
        );
    } else {
        match fs::symlink_metadata(&resolved) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("cannot check target '{}'", file.rel_path));
            }
            Ok(_) => anyhow::bail!(
                "concurrent external file creation detected on '{}' before rename",
                file.rel_path
            ),
        }
    }
    Ok(())
}

fn write_file_atomically(canon_root: &Path, file: &PreparedFile) -> Result<()> {
    let parent = file
        .abs_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("target file has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let tmp_path = parent.join(format!(
        ".olem-atomic-stage-{}-{}.tmp",
        std::process::id(),
        olem_proto::next_unique_id("")
    ));
    let res = (|| -> Result<()> {
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            f.write_all(&file.new_bytes)?;
            apply_unix_mode(&f, file.original_mode)?;
            sync_temp_file_ordered(&f)?;
        }
        validate_prepared_file(canon_root, file)?;
        if file.existed_before {
            olem_proto::rename_with_windows_retry(&tmp_path, &file.abs_path)?;
        } else {
            match fs::hard_link(&tmp_path, &file.abs_path) {
                Ok(()) => {}
                Err(err)
                    if err.kind() == std::io::ErrorKind::Unsupported
                        || matches!(err.raw_os_error(), Some(1 | 50)) =>
                {
                    // Non-NTFS volumes (FAT32, exFAT, some SMB/VM shares) do not support hard links;
                    // fall back to exclusive O_CREAT|O_EXCL creation.
                    let mut dst = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&file.abs_path)
                        .context("exclusive file creation fallback failed")?;
                    dst.write_all(&file.new_bytes)?;
                    apply_unix_mode(&dst, file.original_mode)?;
                    sync_temp_file_ordered(&dst)?;
                }
                Err(err) => {
                    return Err(err).context("exclusive file creation failed");
                }
            }
            if let Err(err) = olem_proto::remove_file_with_windows_retry(&tmp_path) {
                olem_proto::log_daemon_event(
                    "warn",
                    "apply_temp_cleanup",
                    &format!("{}: {err}", tmp_path.display()),
                );
            }
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn rollback_journal_entries(root: &Path, entries: &[TxJournalEntry]) -> RollbackOutcome {
    let (mut outcome, mut dirty_parents) = (RollbackOutcome::default(), BTreeSet::<PathBuf>::new());
    for entry in entries.iter().rev() {
        match fs::symlink_metadata(&entry.abs_path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                outcome.warnings.push(format!(
                    "preserved non-regular file '{}' during rollback",
                    entry.rel_path
                ));
                continue;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if entry.existed_before {
                    outcome.warnings.push(format!(
                        "target '{}' was externally removed before rollback",
                        entry.rel_path
                    ));
                }
                continue;
            }
            Err(e) => {
                outcome.errors.push(format!(
                    "failed to stat '{}' during rollback: {e}",
                    entry.rel_path
                ));
                continue;
            }
        }
        // A parent directory may have been replaced between publication and recovery.
        // A matching content hash alone does not establish ownership of the new path.
        let Some(parent) = entry.abs_path.parent() else {
            outcome.errors.push(format!(
                "missing parent directory for '{}' during rollback",
                entry.rel_path
            ));
            continue;
        };
        let norm_parent = match fs::canonicalize(parent) {
            Ok(path) => path,
            Err(err) => {
                outcome.errors.push(format!(
                    "cannot resolve parent of '{}' during rollback: {err}",
                    entry.rel_path
                ));
                continue;
            }
        };
        if !parent.starts_with(root)
            || norm_parent != parent
            || entry
                .created_dirs
                .iter()
                .any(|dir| dir == root || !dir.starts_with(root) || !parent.starts_with(dir))
        {
            outcome.errors.push(format!("unsafe rollback path for '{}': check workspace and parent directories before retrying recovery", entry.rel_path));
            continue;
        }
        let (disk_hash, disk_len, cur_m) = match open_and_hash_regular_nofollow(&entry.abs_path) {
            Ok(Some(info)) => info,
            Ok(None) => {
                outcome.warnings.push(format!(
                    "preserved non-regular file '{}' during rollback",
                    entry.rel_path
                ));
                continue;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if entry.existed_before {
                    outcome.warnings.push(format!(
                        "target '{}' was externally removed before rollback",
                        entry.rel_path
                    ));
                }
                continue;
            }
            Err(e) => {
                outcome.errors.push(format!(
                    "failed to read '{}' during rollback: {e}",
                    entry.rel_path
                ));
                continue;
            }
        };
        let (disk_hash_hex, exp_m) = (disk_hash.to_hex(), entry.original_mode & 0o7777);
        if entry.existed_before && disk_hash_hex.as_str() == entry.original_hash && cur_m == exp_m {
            continue;
        }
        if disk_hash_hex.as_str() != entry.target_new_hash {
            outcome.warnings.push(format!(
                "preserved concurrent user version of '{}' during three-state rollback",
                entry.rel_path
            ));
            continue;
        }
        let mode_ok = if entry.existed_before {
            cur_m == exp_m
        } else {
            (cur_m & 0o777) == (exp_m & 0o777)
        };
        if !mode_ok {
            outcome.warnings.push(format!("preserved concurrent user permission change on '{}' ({exp_m:o} -> {cur_m:o}) during three-state rollback", entry.rel_path));
            continue;
        }
        if !entry.existed_before {
            if let Err(e) = olem_proto::remove_file_with_windows_retry(&entry.abs_path) {
                outcome.errors.push(format!(
                    "failed to unlink newly created '{}' during rollback: {e}",
                    entry.rel_path
                ));
                continue;
            }
            dirty_parents.insert(norm_parent);
            for dir in &entry.created_dirs {
                match fs::remove_dir(dir) {
                    Ok(()) => {
                        dirty_parents.remove(dir);
                        dirty_parents.extend(dir.parent().map(Path::to_path_buf));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::DirectoryNotEmpty => break,
                    Err(err) => {
                        outcome.errors.push(format!(
                            "failed to remove directory '{}' during rollback: {err}",
                            dir.display()
                        ));
                        break;
                    }
                }
            }
            continue;
        }
        let tmp = parent.join(format!(
            ".olem-atomic-stage-rb-{}-{}.tmp",
            std::process::id(),
            olem_proto::next_unique_id("")
        ));
        let restore_res = (|| -> Result<()> {
            {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)?;
                f.write_all(&entry.original_bytes)?;
                apply_unix_mode(&f, entry.original_mode)?;
                sync_temp_file_ordered(&f)?;
            }
            // Staging and syncing the backup may take long enough for an editor to save again.
            match open_and_hash_regular_nofollow(&entry.abs_path)? {
                Some((now_hash, now_len, now_m))
                    if now_m == cur_m && now_len == disk_len && now_hash == disk_hash => {}
                _ => anyhow::bail!(
                    "target changed while staging rollback, preserved concurrent version"
                ),
            }
            olem_proto::rename_with_windows_retry(&tmp, &entry.abs_path)?;
            Ok(())
        })();
        match restore_res {
            Ok(()) => {
                dirty_parents.insert(norm_parent);
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                outcome.errors.push(format!(
                    "failed to restore '{}' during rollback: {e}",
                    entry.rel_path
                ));
            }
        }
    }
    for parent in dirty_parents {
        if let Err(e) = sync_dir_checked(&parent) {
            outcome.errors.push(format!(
                "failed to sync parent dir '{}' during rollback: {e}",
                parent.display()
            ));
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn run_edits(root: &Path, edits: Vec<FileEdit>) -> ApplyResponse {
        apply_edits(
            root,
            &ApplyRequest {
                op_id: None,
                worktree_root: None,
                edits,
                verify: None,
                best_effort: false,
            },
        )
        .unwrap()
    }
    fn blk(
        target: &str,
        replacement: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> TextBlock {
        TextBlock {
            target: target.into(),
            replacement: replacement.into(),
            start_line,
            end_line,
            replace_all: false,
        }
    }

    #[cfg(unix)]
    #[test]
    fn edit_targeting_a_fifo_fails_fast_instead_of_blocking() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(root.join("pipe.fifo"))
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let resp = run_edits(
                &root,
                vec![FileEdit::ReplaceBlocks {
                    path: "pipe.fifo".into(),
                    blocks: vec![blk("a", "b", None, None)],
                    rev: None,
                }],
            );
            let _ = tx.send(resp);
        });
        let resp = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("apply on a FIFO must not hang");
        assert_ne!(resp.edit_status, EditStatus::Committed);
        let errors = format!("{resp:?}");
        assert!(errors.contains("not a regular file"), "{errors}");
    }

    #[test]
    fn line_edit_must_not_erase_a_prior_edit_inside_its_bounds() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("data.txt");
        let source = "first\n  a\n  a\n  a\n  b\nlast\n";
        assert!(
            find_whitespace_tolerant_matches("a\nb\n", &[0, 2, 4], "a\nb", Some(usize::MAX), None)
                .is_empty()
        );
        fs::write(&path, source).unwrap();
        let block = FileEdit::ReplaceBlocks {
            path: "data.txt".into(),
            blocks: vec![blk("a\na\nb", "变更", None, None)],
            rev: None,
        };
        let lines = |end_line| FileEdit::ReplaceLines {
            path: "data.txt".into(),
            start_line: 1,
            end_line,
            replacement: "updated".into(),
            rev: Some(short_rev(&blake3::hash(source.as_bytes()).to_hex())),
        };
        let conflict = run_edits(dir.path(), vec![block.clone(), lines(6)]);
        assert_eq!(conflict.edit_status, EditStatus::AbortedConflict);
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
        let valid = run_edits(dir.path(), vec![block, lines(2)]);
        assert_eq!(valid.edit_status, EditStatus::Committed, "{valid:?}");
        assert_eq!(fs::read_to_string(path).unwrap(), "updated\n变更\nlast\n");
    }

    #[test]
    fn simultaneous_creates_publish_exactly_one_complete_file() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let workers = 12;
        let barrier = std::sync::Barrier::new(workers);
        let winners = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|index| {
                    let ready = &barrier;
                    scope.spawn(move || {
                        let create = format!("writer-{index}\n").repeat(256);
                        let request = ApplyRequest {
                            edits: vec![FileEdit::CreateFile {
                                path: "winner.txt".into(),
                                create: create.clone(),
                                overwrite: false,
                            }],
                            ..Default::default()
                        };
                        let prepared = prepare_edits(root, &request).unwrap();
                        ready.wait();
                        let result =
                            commit_prepared_edits_with_hooks(prepared, None, None, None, None)
                                .unwrap();
                        match result.response.edit_status {
                            EditStatus::Committed => Some(create),
                            EditStatus::AbortedConflict => None,
                            other => panic!("unexpected outcome {other:?}"),
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            winners,
            [fs::read_to_string(root.join("winner.txt")).unwrap()]
        );
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    #[test]
    fn atomic_multi_file_rollback_and_binary_journal_crash_recovery() {
        let dir = tempdir().unwrap();
        let (root, tx_dir) = (dir.path(), dir.path().join(".tx"));
        fs::create_dir_all(root.join("src")).unwrap();
        let (a_path, b_path) = (root.join("src/a.rs"), root.join("src/b.rs"));
        fs::write(&a_path, "pub fn a() -> i32 { 1 }\n").unwrap();
        fs::write(&b_path, "pub fn b() -> i32 { 2 }\n").unwrap();
        let req = ApplyRequest {
            op_id: Some("op-crash-1".into()),
            worktree_root: None,
            verify: None,
            best_effort: false,
            edits: vec![
                FileEdit::ReplaceBlocks {
                    path: "src/a.rs".into(),
                    blocks: vec![blk("{ 1 }", "{ 10 }", None, None)],
                    rev: None,
                },
                FileEdit::CreateFile {
                    path: "src/newdir/c.rs".into(),
                    create: "pub fn c() -> i32 { 3 }\n".into(),
                    overwrite: false,
                },
                FileEdit::ReplaceBlocks {
                    path: "src/b.rs".into(),
                    blocks: vec![blk("{ 2 }", "{ 20 }", None, None)],
                    rev: None,
                },
            ],
        };
        let hook = |idx: usize, _: &str| {
            if idx == 1 {
                anyhow::bail!("simulated power loss")
            } else {
                Ok(())
            }
        };
        assert!(apply_edits_with_tx_and_hook(root, Some(&tx_dir), &req, Some(&hook)).is_err());
        assert_eq!(
            fs::read_to_string(&a_path).unwrap(),
            "pub fn a() -> i32 { 10 }\n"
        );
        assert!(root.join("src/newdir/c.rs").exists());
        let jfiles: Vec<_> = fs::read_dir(&tx_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("journal"))
            .collect();
        assert!(
            jfiles.len() == 1
                && fs::read(jfiles[0].path())
                    .unwrap()
                    .starts_with(JOURNAL_BIN_MAGIC)
        );
        assert!(!recover_pending_journals(&tx_dir).unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(&a_path).unwrap(),
            "pub fn a() -> i32 { 1 }\n"
        );
        assert!(!root.join("src/newdir/c.rs").exists() && !root.join("src/newdir").exists());

        // Legacy JSON journals store the original bytes inline. Reject damaged originals before rollback.
        let original = fs::read(&a_path).unwrap();
        let changed = b"pub fn a() -> i32 { 10 }\n";
        fs::write(&a_path, changed).unwrap();
        let journal = tx_dir.join("legacy.journal");
        let mut legacy = serde_json::json!({
            "tx_id": "legacy", "state": "prepared", "worktree_root": root,
            "entries": [{"rel_path": "src/a.rs", "abs_path": a_path, "existed_before": true,
                "original_hash": blake3::hash(&original).to_hex().as_str(),
                "target_new_hash": blake3::hash(changed).to_hex().as_str(),
                "original_mode": get_unix_mode(&fs::metadata(&a_path).unwrap().permissions()),
                "created_dirs": [], "original_bytes": [1]}]
        });
        fs::write(&journal, legacy.to_string()).unwrap();
        assert!(
            recover_pending_journals(&tx_dir)
                .unwrap_err()
                .to_string()
                .contains("original hash mismatch")
        );
        assert_eq!(fs::read(&a_path).unwrap(), changed);
        legacy["entries"][0]["original_bytes"] = serde_json::json!(original);
        fs::write(&journal, legacy.to_string()).unwrap();
        recover_pending_journals(&tx_dir).unwrap();
        assert_eq!(fs::read(&a_path).unwrap(), original);
    }

    #[test]
    fn preserves_crlf_bom_and_gb18030_encoding_and_whitespace_tolerant_blocks() {
        let dir = tempdir().unwrap();
        let crlf_path = dir.path().join("win.rs");
        fs::write(
            &crlf_path,
            "\u{feff}pub fn f() -> i32 {\r\n    let x = 1;\r\n    x\r\n}\r\n",
        )
        .unwrap();
        let resp = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "win.rs".into(),
                blocks: vec![blk(
                    "let x = 1;\nx",
                    "    let x = 42;\n    x",
                    Some(1),
                    Some(4),
                )],
                rev: None,
            }],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        let raw = fs::read(&crlf_path).unwrap();
        assert!(raw.starts_with(&[0xEF, 0xBB, 0xBF]));
        let s = std::str::from_utf8(&raw[3..]).unwrap();
        assert!(s.contains("let x = 42;\r\n") && !s.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn qualified_symbol_editing_and_replace_lines_rev_enforcement() {
        let dir = tempdir().unwrap();
        let go_file = dir.path().join("srv.go");
        fs::write(&go_file, "package srv\n\ntype Server struct{}\ntype Client struct{}\n\nfunc (s *Server) Close() error {\n\treturn nil\n}\n\nfunc (c *Client) Close() error {\n\treturn nil\n}\n").unwrap();
        let resp = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceSymbolBody {
                path: "srv.go".into(),
                symbol: "Server.Close".into(),
                replacement: "func (s *Server) Close() error {\n\tprintln(\"ok\")\n\treturn nil\n}"
                    .into(),
                rev: None,
            }],
        );
        assert!(
            resp.edit_status == EditStatus::Committed
                && fs::read_to_string(&go_file)
                    .unwrap()
                    .contains("println(\"ok\")")
        );
        let stale = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceLines {
                path: "srv.go".into(),
                start_line: 1,
                end_line: 1,
                replacement: "package other".into(),
                rev: Some("000000".into()),
            }],
        );
        assert_eq!(stale.edit_status, EditStatus::AbortedConflict);
    }

    const SNAP_BASE: &str =
        "pub fn f(x: i32) -> i32 {\n    if x > 0 {\n        return x + 1;\n    }\n    0\n}\n";

    fn snap_edit(end_line: usize, replacement: &str) -> FileEdit {
        let rev = short_rev(&blake3::hash(SNAP_BASE.as_bytes()).to_hex());
        FileEdit::ReplaceLines {
            path: "s.rs".into(),
            start_line: 3,
            end_line,
            replacement: replacement.into(),
            rev: Some(rev),
        }
    }

    #[test]
    fn trailing_closer_under_inclusion_is_auto_snapped_with_note() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("s.rs");
        fs::write(&file, SNAP_BASE).unwrap();
        let resp = run_edits(
            dir.path(),
            vec![snap_edit(3, "        return x + 2;\n    }")],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "pub fn f(x: i32) -> i32 {\n    if x > 0 {\n        return x + 2;\n    }\n    0\n}\n"
        );
        assert_eq!(resp.files[0].notes.len(), 1, "{resp:?}");
    }

    #[test]
    fn correct_end_line_needs_no_snap_note() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("s.rs");
        fs::write(&file, SNAP_BASE).unwrap();
        let resp = run_edits(
            dir.path(),
            vec![snap_edit(4, "        return x + 2;\n    }")],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        assert!(resp.files[0].notes.is_empty());
    }

    #[test]
    fn snap_is_rejected_when_replacement_has_other_syntax_errors_or_indent_differs() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("s.rs");
        fs::write(&file, SNAP_BASE).unwrap();
        let broken = run_edits(
            dir.path(),
            vec![snap_edit(
                3,
                "        let = ;\n        return x + 2;\n    }",
            )],
        );
        assert_eq!(broken.edit_status, EditStatus::AbortedAst, "{broken:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), SNAP_BASE);
        let indent = run_edits(dir.path(), vec![snap_edit(3, "        return x + 2;\n  }")]);
        assert_eq!(indent.edit_status, EditStatus::AbortedAst, "{indent:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), SNAP_BASE);
    }

    #[test]
    fn test_ast_gate_rejects_error_coalescing_and_delimiter_imbalance() {
        let dir = tempdir().unwrap();
        let rs_file = dir.path().join("broken_base.rs");
        let baseline = "fn broken_existing() {\n    let = ;\n}\n\npub fn healthy(x: i32) -> i32 {\n    if x > 0 {\n        return x + 1;\n    }\n    0\n}\n";
        fs::write(&rs_file, baseline).unwrap();
        let bad_brace = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "broken_base.rs".into(),
                blocks: vec![blk(
                    "    if x > 0 {\n        return x + 1;\n    }",
                    "    if x > 0 {\n        return x + 1;",
                    None,
                    None,
                )],
                rev: None,
            }],
        );
        assert!(
            bad_brace.edit_status == EditStatus::AbortedAst
                && fs::read_to_string(&rs_file).unwrap() == baseline
        );
        let coalesced = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "broken_base.rs".into(),
                blocks: vec![blk("    let = ;", "    let = ; let ??? = ((", None, None)],
                rev: None,
            }],
        );
        assert_eq!(coalesced.edit_status, EditStatus::AbortedAst);
        let valid = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "broken_base.rs".into(),
                blocks: vec![blk("return x + 1;", "return x + 2;", None, None)],
                rev: None,
            }],
        );
        assert!(
            valid.edit_status == EditStatus::Committed
                && fs::read_to_string(&rs_file)
                    .unwrap()
                    .contains("return x + 2;")
        );

        let nested = format!(
            "fn nested() {{ let _ = {}1{}; }}\nfn after() {{}}\n",
            "(".repeat(12_000),
            ")".repeat(12_000)
        );
        fs::write(&rs_file, &nested).unwrap();
        let edited = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "broken_base.rs".into(),
                blocks: vec![blk("1", "2", None, None)],
                rev: None,
            }],
        );
        assert_eq!(edited.edit_status, EditStatus::Committed, "{edited:?}");
        assert_eq!(
            fs::read_to_string(rs_file).unwrap(),
            nested.replace('1', "2")
        );
    }

    #[test]
    fn vue_script_ast_gate_rejects_broken_ts_with_mapped_line() {
        let dir = tempdir().unwrap();
        let vue_file = dir.path().join("Card.vue");
        let baseline = "<template>\n  <div>hi</div>\n</template>\n<script lang=\"ts\">\nexport function compute(x: number): number {\n  return x + 1;\n}\n</script>\n";
        fs::write(&vue_file, baseline).unwrap();
        let broken = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "Card.vue".into(),
                blocks: vec![blk("return x + 1;", "return x + ((;", None, None)],
                rev: None,
            }],
        );
        assert_eq!(broken.edit_status, EditStatus::AbortedAst);
        assert_eq!(fs::read_to_string(&vue_file).unwrap(), baseline);
        assert!(
            broken
                .ast_diagnostics
                .iter()
                .any(|d| d.line >= 5 && d.line <= 7),
            "{:?}",
            broken.ast_diagnostics
        );

        let fixed = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceSymbolBody {
                path: "Card.vue".into(),
                symbol: "compute".into(),
                replacement: "function compute(x: number): number {\n  return x + 2;\n}".into(),
                rev: None,
            }],
        );
        assert_eq!(fixed.edit_status, EditStatus::Committed);
        assert!(
            fs::read_to_string(&vue_file)
                .unwrap()
                .contains("return x + 2;")
        );
    }

    #[test]
    fn replacing_one_existing_script_error_with_another_must_abort() {
        let dir = tempdir().unwrap();
        for name in ["Card.vue", "Card.svelte"] {
            let source = "<script>\nconst first = ;\nconst second = 2;\n</script>\n";
            let file = dir.path().join(name);
            fs::write(&file, source).unwrap();
            let response = run_edits(
                dir.path(),
                vec![FileEdit::ReplaceBlocks {
                    path: name.into(),
                    blocks: vec![
                        blk("first = ;", "first = 1;", None, None),
                        blk("second = 2;", "second = ;", None, None),
                    ],
                    rev: None,
                }],
            );
            assert_eq!(response.edit_status, EditStatus::AbortedAst, "{response:?}");
            let diag = &response.ast_diagnostics[0];
            assert_eq!(
                (diag.baseline_errors, diag.new_errors, diag.line),
                (1, 1, 3)
            );
            assert_eq!(fs::read_to_string(file).unwrap(), source);
        }
    }

    #[test]
    fn replace_blocks_supports_optional_file_rev_and_rejects_stale_ambiguity_and_syntax() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("handlers.rs");
        let src = "pub fn a() -> i32 {\n    1\n}\n\npub fn b() -> i32 {\n    2\n}\n";
        fs::write(&file, src).unwrap();
        let cur_rev = short_rev(&blake3::hash(src.as_bytes()).to_hex());

        // 1. Stale rev on ReplaceBlocks is rejected before modifying anything and reports current rev + range
        let stale = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "handlers.rs".into(),
                blocks: vec![blk("    1", "    10", None, None)],
                rev: Some("000000".into()),
            }],
        );
        assert_eq!(stale.edit_status, EditStatus::AbortedConflict);
        let err_msg = &stale.failed_files[0].error;
        assert!(
            err_msg.contains("stale rev 000000")
                && err_msg.contains(&format!("file is now {cur_rev}"))
                && err_msg.contains("handlers.rs:1-"),
            "unexpected stale error: {err_msg}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), src);

        // 2. If second edit on same file has stale rev, ALL edits on that file abort cleanly before mutation
        let multi_same_file_stale = run_edits(
            dir.path(),
            vec![
                FileEdit::ReplaceBlocks {
                    path: "handlers.rs".into(),
                    blocks: vec![blk("    1", "    10", None, None)],
                    rev: Some(cur_rev.clone()),
                },
                FileEdit::ReplaceBlocks {
                    path: "handlers.rs".into(),
                    blocks: vec![blk("    2", "    20", None, None)],
                    rev: Some("deadbe".into()),
                },
            ],
        );
        assert_eq!(
            multi_same_file_stale.edit_status,
            EditStatus::AbortedConflict
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), src);

        // 3. Valid rev + ambiguous target is still rejected
        let ambig_src = "pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 1 }\n";
        fs::write(&file, ambig_src).unwrap();
        let ambig_rev = short_rev(&blake3::hash(ambig_src.as_bytes()).to_hex());
        let ambig = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "handlers.rs".into(),
                blocks: vec![blk("{ 1 }", "{ 2 }", None, None)],
                rev: Some(ambig_rev.clone()),
            }],
        );
        assert_eq!(ambig.edit_status, EditStatus::AbortedConflict);

        // 4. Valid rev + AST syntax error is still rejected
        fs::write(&file, src).unwrap();
        let bad_ast = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "handlers.rs".into(),
                blocks: vec![blk("    1", "    let = ;", None, None)],
                rev: Some(cur_rev.clone()),
            }],
        );
        assert_eq!(bad_ast.edit_status, EditStatus::AbortedAst);
        assert_eq!(fs::read_to_string(&file).unwrap(), src);

        // 5. Valid rev on single target AND batched blocks both commit cleanly
        let ok_single: FileEdit = serde_json::from_str(&format!(
            r#"{{"path":"handlers.rs","target":"    1","replacement":"    10","rev":"{cur_rev}"}}"#
        ))
        .unwrap();
        let r1 = run_edits(dir.path(), vec![ok_single]);
        assert_eq!(r1.edit_status, EditStatus::Committed, "{r1:?}");
        let rev2 = &r1.files[0].new_hash[..6];
        let ok_batch: FileEdit = serde_json::from_str(&format!(
            r#"{{"path":"handlers.rs","rev":"{rev2}","blocks":[{{"target":"    10","replacement":"    100"}},{{"target":"    2","replacement":"    200"}}]}}"#
        ))
        .unwrap();
        let r2 = run_edits(dir.path(), vec![ok_batch]);
        assert_eq!(r2.edit_status, EditStatus::Committed, "{r2:?}");
        let post_r2_src = "pub fn a() -> i32 {\n    100\n}\n\npub fn b() -> i32 {\n    200\n}\n";
        assert_eq!(fs::read_to_string(&file).unwrap(), post_r2_src);
        let rev3 = short_rev(&blake3::hash(post_r2_src.as_bytes()).to_hex());

        // 6. Batch block overlap conflict within a single ReplaceBlocks (with valid rev) aborts cleanly
        let overlap_batch = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "handlers.rs".into(),
                blocks: vec![
                    blk(
                        "pub fn a() -> i32 {\n    100\n}",
                        "pub fn a() -> i32 {\n    101\n}",
                        None,
                        None,
                    ),
                    blk("    100\n}", "    102\n}", None, None),
                ],
                rev: Some(rev3.clone()),
            }],
        );
        assert_eq!(overlap_batch.edit_status, EditStatus::AbortedConflict);
        assert_eq!(fs::read_to_string(&file).unwrap(), post_r2_src);

        // 7. Multi-file atomic rollback: valid rev on handlers.rs + stale rev on peer.rs leaves BOTH untouched
        let peer = dir.path().join("peer.rs");
        let peer_src = "pub fn peer() -> i32 {\n    7\n}\n";
        fs::write(&peer, peer_src).unwrap();
        let multi_rollback = run_edits(
            dir.path(),
            vec![
                FileEdit::ReplaceBlocks {
                    path: "handlers.rs".into(),
                    blocks: vec![blk("    100", "    999", None, None)],
                    rev: Some(rev3),
                },
                FileEdit::ReplaceBlocks {
                    path: "peer.rs".into(),
                    blocks: vec![blk("    7", "    77", None, None)],
                    rev: Some("badrev".into()),
                },
            ],
        );
        assert_eq!(multi_rollback.edit_status, EditStatus::AbortedConflict);
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            post_r2_src,
            "handlers.rs must roll back when peer.rs has stale rev"
        );
        assert_eq!(
            fs::read_to_string(&peer).unwrap(),
            peer_src,
            "peer.rs must stay untouched on stale rev"
        );

        // 8. Explicit blank/whitespace rev on target/blocks is rejected as parameter error, while omitted rev succeeds
        for blank in ["", "   ", "\t\n"] {
            let blank_target = run_edits(
                dir.path(),
                vec![FileEdit::ReplaceBlocks {
                    path: "peer.rs".into(),
                    blocks: vec![blk("    7", "    77", None, None)],
                    rev: Some(blank.into()),
                }],
            );
            assert_eq!(blank_target.edit_status, EditStatus::AbortedConflict);
            assert!(
                blank_target.failed_files[0].error.contains("blank \"rev\""),
                "unexpected blank rev error: {:?}",
                blank_target.failed_files
            );
            assert_eq!(fs::read_to_string(&peer).unwrap(), peer_src);
        }
        let omitted_rev = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "peer.rs".into(),
                blocks: vec![blk("    7", "    88", None, None)],
                rev: None,
            }],
        );
        assert_eq!(omitted_rev.edit_status, EditStatus::Committed);
        assert!(fs::read_to_string(&peer).unwrap().contains("88"));
    }

    #[test]
    fn streaming_binary_journal_matches_olemjrn1_spec_and_rejects_truncation_or_corruption() {
        let dir = tempdir().unwrap();
        let (root, tx_dir) = (dir.path(), dir.path().join(".tx"));
        fs::create_dir_all(&tx_dir).unwrap();
        let a_path = root.join("a.rs");
        let b_path = root.join("b.bin");
        let orig_a = b"pub fn a() -> i32 { 1 }\n".to_vec();
        let new_a = b"pub fn a() -> i32 { 99 }\n".to_vec();
        let orig_b: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let new_b: Vec<u8> = (0..20_000u32).map(|i| ((i + 7) % 251) as u8).collect();
        fs::write(&a_path, &new_a).unwrap();
        fs::write(&b_path, &new_b).unwrap();
        let canon_root = fs::canonicalize(root).unwrap();
        let canon_a = fs::canonicalize(&a_path).unwrap();
        let canon_b = fs::canonicalize(&b_path).unwrap();
        let mode_a = get_unix_mode(&fs::metadata(&canon_a).unwrap().permissions());
        let mode_b = get_unix_mode(&fs::metadata(&canon_b).unwrap().permissions());

        let journal = TxJournal {
            tx_id: "tx-spec-check".into(),
            op_id: Some("op-spec-1".into()),
            state: Some("prepared".into()),
            worktree_root: canon_root.clone(),
            entries: vec![
                TxJournalEntry {
                    rel_path: "a.rs".into(),
                    abs_path: canon_a.clone(),
                    existed_before: true,
                    original_hash: blake3::hash(&orig_a).to_hex().to_string(),
                    target_new_hash: blake3::hash(&new_a).to_hex().to_string(),
                    original_mode: mode_a,
                    created_dirs: vec![],
                    original_bytes: orig_a.clone(),
                },
                TxJournalEntry {
                    rel_path: "b.bin".into(),
                    abs_path: canon_b.clone(),
                    existed_before: true,
                    original_hash: blake3::hash(&orig_b).to_hex().to_string(),
                    target_new_hash: blake3::hash(&new_b).to_hex().to_string(),
                    original_mode: mode_b,
                    created_dirs: vec![],
                    original_bytes: orig_b.clone(),
                },
                TxJournalEntry {
                    rel_path: "created.txt".into(),
                    abs_path: canon_root.join("created.txt"),
                    existed_before: false,
                    original_hash: String::new(),
                    target_new_hash: blake3::hash(b"new").to_hex().to_string(),
                    original_mode: 0o644,
                    created_dirs: vec![],
                    original_bytes: vec![],
                },
            ],
            receipt: None,
        };

        let expected_bytes = encode_journal_binary(&journal).unwrap();
        let jpath = tx_dir.join("tx-spec-check.journal");
        {
            let mut jf = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&jpath)
                .unwrap();
            write_journal_binary(&mut jf, &journal).unwrap();
        }
        let streamed_bytes = fs::read(&jpath).unwrap();
        assert_eq!(
            streamed_bytes, expected_bytes,
            "streamed journal must match OLEMJRN1 byte-for-byte"
        );

        let decoded = decode_journal_bytes(&streamed_bytes).unwrap();
        assert_eq!(decoded.entries.len(), 3);
        assert_eq!(decoded.entries[0].original_bytes, orig_a);
        assert_eq!(decoded.entries[1].original_bytes, orig_b);
        assert!(decoded.entries[2].original_bytes.is_empty());

        // 1. Truncated / half-written binary journals at various offsets must fail without modifying target files
        for cut in [8usize, 39, 40, 42, 60, expected_bytes.len() - 1] {
            fs::write(&jpath, &expected_bytes[..cut]).unwrap();
            assert!(
                recover_pending_journals(&tx_dir).is_err(),
                "cut={cut} must fail"
            );
            assert_eq!(fs::read(&canon_a).unwrap(), new_a);
            assert_eq!(fs::read(&canon_b).unwrap(), new_b);
        }

        // 2. Trailing garbage bytes must fail without modifying target files
        let mut with_trailing = expected_bytes.clone();
        with_trailing.push(0xAA);
        fs::write(&jpath, &with_trailing).unwrap();
        assert!(recover_pending_journals(&tx_dir).is_err());
        assert_eq!(fs::read(&canon_a).unwrap(), new_a);

        // 3. Checksum mismatch (corrupted digest or corrupted payload) aborts before touching target files
        for flip_pos in [12usize, expected_bytes.len() - 5] {
            let mut corrupted = expected_bytes.clone();
            corrupted[flip_pos] ^= 0x01;
            fs::write(&jpath, &corrupted).unwrap();
            let err = recover_pending_journals(&tx_dir).unwrap_err().to_string();
            assert!(
                err.contains("checksum mismatch"),
                "unexpected err at {flip_pos}: {err}"
            );
            assert_eq!(fs::read(&canon_a).unwrap(), new_a);
            assert_eq!(fs::read(&canon_b).unwrap(), new_b);
        }

        // 4. Unfinished .preparing-*.tmp is unlinked while valid binary journal recovers both files
        let stale_tmp = tx_dir.join(".preparing-tx-interrupted.tmp");
        fs::write(&stale_tmp, &expected_bytes[..55]).unwrap();
        fs::write(&jpath, &expected_bytes).unwrap();
        let notes = recover_pending_journals(&tx_dir).unwrap();
        assert!(!notes.is_empty());
        assert!(!stale_tmp.exists());
        assert!(!jpath.exists());
        assert_eq!(fs::read(&canon_a).unwrap(), orig_a);
        assert_eq!(fs::read(&canon_b).unwrap(), orig_b);
    }

    #[test]
    fn batch_incremental_input_edit_and_symbol_import_reuse_across_thresholds() {
        let dir = tempdir().unwrap();
        let rs_path = dir.path().join("lib.rs");
        let mut src = String::from("use std::collections::HashMap;\nuse std::fmt;\n\n");
        for i in 0..320 {
            src.push_str(&format!(
                "/// Doc for func_{i}\n#[inline]\npub fn func_{i}(x: i32) -> i32 {{\n    let v = x + 1;\n    v\n}}\n\n"
            ));
        }
        fs::write(&rs_path, &src).unwrap();

        // Moderate batch:
        // 1) replace_all=true whitespace-tolerant TextBlock hitting 12 tagged functions (exercises replace_ranges_batch with edits.len() == 12 and append_lf == true)
        // 2) ReplaceSymbolBody on imports (exercises import_span tree reuse)
        // 3) InsertBeforeSymbol & ReplaceSymbolBody on attributed symbols (exercises leading_attributed_start_byte_with_offsets)
        for i in (0..24).step_by(2) {
            src = src.replacen(
                &format!("pub fn func_{i}(x: i32) -> i32 {{\n    let v = x + 1;\n    v"),
                &format!("pub fn func_{i}(x: i32) -> i32 {{\n    let tagged_batch = x + 1;\n    tagged_batch"),
                1,
            );
        }
        fs::write(&rs_path, &src).unwrap();

        let resp = run_edits(
            dir.path(),
            vec![
                FileEdit::ReplaceBlocks {
                    path: "lib.rs".into(),
                    blocks: vec![TextBlock {
                        target: "let tagged_batch = x + 1;\ntagged_batch".into(),
                        replacement: "    let v = x + 100;\n    v".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: true,
                    }],
                    rev: None,
                },
                FileEdit::ReplaceSymbolBody {
                    path: "lib.rs".into(),
                    symbol: "imports".into(),
                    replacement: "use std::collections::{BTreeMap, HashMap};\nuse std::fmt;".into(),
                    rev: None,
                },
                FileEdit::InsertBeforeSymbol {
                    path: "lib.rs".into(),
                    symbol: "func_5".into(),
                    insert: "pub const EXTRA_5: i32 = 5;".into(),
                },
                FileEdit::ReplaceSymbolBody {
                    path: "lib.rs".into(),
                    symbol: "func_7".into(),
                    replacement: "/// Updated doc for func_7\n#[inline]\npub fn func_7(x: i32) -> i32 {\n    x * 7\n}".into(),
                    rev: None,
                },
            ],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        let after = fs::read_to_string(&rs_path).unwrap();
        assert!(after.starts_with("use std::collections::{BTreeMap, HashMap};\nuse std::fmt;\n\n"));
        assert_eq!(after.matches("let v = x + 100;").count(), 12);
        assert!(
            after.contains(
                "pub const EXTRA_5: i32 = 5;\n/// Doc for func_5\n#[inline]\npub fn func_5"
            )
        );
        assert!(after.contains(
            "/// Updated doc for func_7\n#[inline]\npub fn func_7(x: i32) -> i32 {\n    x * 7\n}"
        ));
        assert!(!after.contains("/// Doc for func_7\n"));
        let reparsed = olem_graph::parse_tree(GrammarId::Rust, &after).unwrap();
        assert!(!reparsed.root_node().has_error());

        // Large batch (> 256 edits: all 319 remaining `let v = x +` sites) exercises full-reparse fallback
        let mass_resp = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "lib.rs".into(),
                blocks: vec![TextBlock {
                    target: "let v = x +".into(),
                    replacement: "let v = x -".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: true,
                }],
                rev: None,
            }],
        );
        assert_eq!(
            mass_resp.edit_status,
            EditStatus::Committed,
            "{mass_resp:?}"
        );
        let after_mass = fs::read_to_string(&rs_path).unwrap();
        assert!(
            !olem_graph::parse_tree(GrammarId::Rust, &after_mass)
                .unwrap()
                .root_node()
                .has_error()
        );

        // Broken edit inside a moderate batch is caught by AST gate without modifying disk
        let bad_batch = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "lib.rs".into(),
                blocks: vec![
                    blk(
                        "pub fn func_1(x: i32)",
                        "pub fn func_1(x: i64) -> i32 { 1 } //",
                        None,
                        None,
                    ),
                    blk(
                        "pub fn func_3(x: i32) -> i32 {",
                        "pub fn func_3(x: i32) -> i32 { let = ;",
                        None,
                        None,
                    ),
                ],
                rev: None,
            }],
        );
        assert_eq!(bad_batch.edit_status, EditStatus::AbortedAst);
        assert_eq!(fs::read_to_string(&rs_path).unwrap(), after_mass);
    }

    #[test]
    fn ast_gate_fails_closed_on_parser_none_and_skips_data_grammars() {
        let dir = tempdir().unwrap();
        let src = "pub fn ok() -> i32 {\n    42\n}\n";
        let offsets = build_line_offsets(src);

        // 1. Supported grammar with current == None (dirty == false) must fail closed with PARSER_ERROR
        let mut missing_current = StagedFile {
            rel_path: "ok.rs".into(),
            abs_path: dir.path().join("ok.rs"),
            existed_before: true,
            grammar: GrammarId::Rust,
            decoded: DecodedFile::from_bytes(src.as_bytes()),
            original_bytes: src.as_bytes().to_vec(),
            original_hash: blake3::hash(src.as_bytes()).to_hex().to_string(),
            original_mode: 0o644,
            original_line_offsets: offsets.clone(),
            current_text: src.into(),
            line_offsets: offsets.clone(),
            position_map: {
                let mut pm = PositionMap::new(src.len());
                pm.record_replace(0, 3, 3);
                pm
            },
            track_position_map: true,
            syntax: StagedSyntax::new(GrammarId::Rust, src),
        };
        assert!(missing_current.syntax.grammar_supported);
        missing_current.syntax.current = None;
        missing_current.syntax.dirty = false;
        let diag = check_ast_regression(&mut missing_current)
            .expect("must fail closed when current tree is None");
        assert_eq!(diag.kind, "PARSER_ERROR");

        // 2. Supported grammar with baseline == None must also fail closed with PARSER_ERROR
        let mut missing_baseline = StagedFile {
            rel_path: "ok.rs".into(),
            abs_path: dir.path().join("ok.rs"),
            existed_before: true,
            grammar: GrammarId::Rust,
            decoded: DecodedFile::from_bytes(src.as_bytes()),
            original_bytes: src.as_bytes().to_vec(),
            original_hash: blake3::hash(src.as_bytes()).to_hex().to_string(),
            original_mode: 0o644,
            original_line_offsets: offsets.clone(),
            current_text: src.into(),
            line_offsets: offsets,
            position_map: PositionMap::new(src.len()),
            track_position_map: true,
            syntax: StagedSyntax::new(GrammarId::Rust, src),
        };
        missing_baseline.syntax.baseline = None;
        let diag_base = check_ast_regression(&mut missing_baseline)
            .expect("must fail closed when baseline tree is None");
        assert_eq!(diag_base.kind, "PARSER_ERROR");

        // 3. Grammars without ts_language (PlainText, Json, Toml, Markdown) skip cleanly
        for (name, content) in [
            ("notes.txt", "unbalanced {{{ [[[ (((\n"),
            ("data.json", "{ \"a\": [1, 2 }\n"),
            ("cfg.toml", "[section\nx = 1\n"),
            ("doc.md", "# Title\n```rust\nfn broken(\n```\n"),
        ] {
            let p = dir.path().join(name);
            fs::write(&p, "initial\n").unwrap();
            let resp = run_edits(
                dir.path(),
                vec![FileEdit::ReplaceBlocks {
                    path: name.into(),
                    blocks: vec![blk("initial", content.trim_end(), None, None)],
                    rev: None,
                }],
            );
            assert_eq!(
                resp.edit_status,
                EditStatus::Committed,
                "failed on {name}: {resp:?}"
            );
        }
    }

    #[test]
    fn indexed_context_snippet_matches_reference_across_edge_cases() {
        fn reference_snippet(text: &str, center_line: usize, radius: usize) -> String {
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                return String::new();
            }
            let (start, end) = (
                center_line.saturating_sub(radius + 1),
                (center_line + radius).min(lines.len()),
            );
            if start >= end {
                return String::new();
            }
            let (safe, _) = olem_firewall::redact_secrets_keep_lines(&lines[start..end].join("\n"));
            let mut out = String::new();
            for (idx, line) in safe.lines().enumerate() {
                let ln = start + idx + 1;
                out.push_str(&format!(
                    "{}{ln}|{line}\n",
                    if ln == center_line { ">" } else { " " }
                ));
            }
            out.trim_end().to_string()
        }

        for sample in [
            "",
            "\n",
            "single",
            "a\n\nb\n",
            "one\r\ntwo\r\n\r\nfour",
            &"line\n".repeat(200),
        ] {
            let offsets = build_line_offsets(sample);
            for center in [1, 2, 3, 50, 200, 500] {
                for radius in [0, 2, 5] {
                    assert_eq!(
                        numbered_context_snippet_indexed(sample, &offsets, center, radius),
                        reference_snippet(sample, center, radius),
                        "mismatch for center={center} radius={radius} sample_len={}",
                        sample.len()
                    );
                }
            }
        }
    }

    #[test]
    fn position_map_preserves_insert_then_delete_seam_and_rejects_crossing_replace_lines() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("seam.txt");
        let source = "line1\nline2\nline3\nline4\n";
        fs::write(&path, source).unwrap();
        let rev = short_rev(&blake3::hash(source.as_bytes()).to_hex());

        // Insert a temporary line between line2 and line3, then delete that exact insertion back.
        // Even though the current text matches `source`, an edit seam exists between L2 and L3.
        let crossing = run_edits(
            dir.path(),
            vec![
                FileEdit::ReplaceBlocks {
                    path: "seam.txt".into(),
                    blocks: vec![blk("line2\nline3", "line2\nTEMP_INSERT\nline3", None, None)],
                    rev: None,
                },
                FileEdit::ReplaceBlocks {
                    path: "seam.txt".into(),
                    blocks: vec![blk("TEMP_INSERT\n", "", None, None)],
                    rev: None,
                },
                FileEdit::ReplaceLines {
                    path: "seam.txt".into(),
                    start_line: 1,
                    end_line: 4,
                    replacement: "wiped".into(),
                    rev: Some(rev.clone()),
                },
            ],
        );
        assert_eq!(
            crossing.edit_status,
            EditStatus::AbortedConflict,
            "{crossing:?}"
        );
        assert!(
            crossing
                .error
                .as_deref()
                .unwrap_or("")
                .contains("L1-L4 overlaps an earlier edit")
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), source);

        // Non-crossing ReplaceLines on L1..=L1 and L4..=L4 (outside the modified L2..=L3 block) commit cleanly.
        let non_crossing = run_edits(
            dir.path(),
            vec![
                FileEdit::ReplaceBlocks {
                    path: "seam.txt".into(),
                    blocks: vec![blk("line2\nline3", "line2\nTEMP_INSERT\nline3", None, None)],
                    rev: None,
                },
                FileEdit::ReplaceBlocks {
                    path: "seam.txt".into(),
                    blocks: vec![blk("TEMP_INSERT\n", "", None, None)],
                    rev: None,
                },
                FileEdit::ReplaceLines {
                    path: "seam.txt".into(),
                    start_line: 1,
                    end_line: 1,
                    replacement: "FIRST".into(),
                    rev: Some(rev.clone()),
                },
                FileEdit::ReplaceLines {
                    path: "seam.txt".into(),
                    start_line: 4,
                    end_line: 4,
                    replacement: "FOURTH".into(),
                    rev: Some(rev),
                },
            ],
        );
        assert_eq!(
            non_crossing.edit_status,
            EditStatus::Committed,
            "{non_crossing:?}"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "FIRST\nline2\nline3\nFOURTH\n"
        );

        // Pure zero-width insertion (`InsertAfterSymbol`) followed by deleting those exact inserted bytes:
        // neither `fn two` nor `fn three` lost any original bytes, yet crossing the seam L2-L3 must abort,
        // while replacing L2 and L3 individually (abutting the seam on each side) must succeed.
        let rs_path = dir.path().join("pure_seam.rs");
        let rs_src = "pub fn one() {}\npub fn two() {}\npub fn three() {}\npub fn four() {}\n";
        fs::write(&rs_path, rs_src).unwrap();
        let rs_rev = short_rev(&blake3::hash(rs_src.as_bytes()).to_hex());

        let pure_crossing = run_edits(
            dir.path(),
            vec![
                FileEdit::InsertAfterSymbol {
                    path: "pure_seam.rs".into(),
                    symbol: "two".into(),
                    insert: "pub fn temp_mid() {}".into(),
                },
                FileEdit::ReplaceBlocks {
                    path: "pure_seam.rs".into(),
                    blocks: vec![blk("pub fn temp_mid() {}\n", "", None, None)],
                    rev: None,
                },
                FileEdit::ReplaceLines {
                    path: "pure_seam.rs".into(),
                    start_line: 2,
                    end_line: 3,
                    replacement: "pub fn merged() {}".into(),
                    rev: Some(rs_rev.clone()),
                },
            ],
        );
        assert_eq!(
            pure_crossing.edit_status,
            EditStatus::AbortedConflict,
            "{pure_crossing:?}"
        );
        assert!(
            pure_crossing
                .error
                .as_deref()
                .unwrap_or("")
                .contains("L2-L3 overlaps an earlier edit")
        );
        assert_eq!(fs::read_to_string(&rs_path).unwrap(), rs_src);

        let pure_abutting = run_edits(
            dir.path(),
            vec![
                FileEdit::InsertAfterSymbol {
                    path: "pure_seam.rs".into(),
                    symbol: "two".into(),
                    insert: "pub fn temp_mid() {}".into(),
                },
                FileEdit::ReplaceBlocks {
                    path: "pure_seam.rs".into(),
                    blocks: vec![blk("pub fn temp_mid() {}\n", "", None, None)],
                    rev: None,
                },
                FileEdit::ReplaceLines {
                    path: "pure_seam.rs".into(),
                    start_line: 2,
                    end_line: 2,
                    replacement: "pub fn two() { let _ = 2; }".into(),
                    rev: Some(rs_rev.clone()),
                },
                FileEdit::ReplaceLines {
                    path: "pure_seam.rs".into(),
                    start_line: 3,
                    end_line: 3,
                    replacement: "pub fn three() { let _ = 3; }".into(),
                    rev: Some(rs_rev),
                },
            ],
        );
        assert_eq!(
            pure_abutting.edit_status,
            EditStatus::Committed,
            "{pure_abutting:?}"
        );
        assert_eq!(
            fs::read_to_string(&rs_path).unwrap(),
            "pub fn one() {}\npub fn two() { let _ = 2; }\npub fn three() { let _ = 3; }\npub fn four() {}\n"
        );
    }

    #[test]
    fn ast_gate_accepts_valid_bash_expansions_and_case_arms_even_with_existing_errors() {
        let dir = tempdir().unwrap();
        let sh_path = dir.path().join("deploy.sh");
        fs::write(&sh_path, "#!/usr/bin/env bash\necho start\n").unwrap();

        let clean_resp = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "deploy.sh".into(),
                blocks: vec![blk(
                    "echo start",
                    "CUR=$(pwd)\nTARGET=${DEPLOY_ENV}\ncase \"$TARGET\" in\n  prod|staging)\n    echo \"$CUR -> $TARGET\"\n    ;;\n  *)\n    echo default\n    ;;\nesac",
                    None,
                    None,
                )],
                rev: None,
            }],
        );
        assert_eq!(
            clean_resp.edit_status,
            EditStatus::Committed,
            "{clean_resp:?}"
        );

        // Even when a Bash script has a pre-existing localized syntax error (`has_error() == true`),
        // adding valid `$(...)`, `${...}`, and `case` arms must not trip DELIMITER_IMBALANCE.
        let broken_sh = dir.path().join("partial.sh");
        let broken_src =
            "#!/usr/bin/env bash\nbroken() { for in a; do :; done; }\n\nrun_ok() {\n  echo hi\n}\n";
        fs::write(&broken_sh, broken_src).unwrap();
        let partial_ok = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "partial.sh".into(),
                blocks: vec![blk(
                    "  echo hi",
                    "  local d=$(pwd)\n  local v=${HOME}\n  case \"$v\" in\n    /*) echo \"$d\" ;;\n  esac",
                    None,
                    None,
                )],
                rev: None,
            }],
        );
        assert_eq!(
            partial_ok.edit_status,
            EditStatus::Committed,
            "{partial_ok:?}"
        );
    }

    #[test]
    fn stale_or_blank_rev_and_failed_lookup_skip_tree_sitter_parsing_completely() {
        let dir = tempdir().unwrap();
        let rs_path = dir.path().join("fast_fail.rs");
        let src = "pub fn compute(x: i32) -> i32 {\n    x + 1\n}\n";
        fs::write(&rs_path, src).unwrap();

        PARSE_CALL_COUNT.with(|c| c.set(0));
        let stale = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "fast_fail.rs".into(),
                blocks: vec![blk("x + 1", "x + 2", None, None)],
                rev: Some("000000".into()),
            }],
        );
        assert_eq!(stale.edit_status, EditStatus::AbortedConflict);
        assert_eq!(
            PARSE_CALL_COUNT.with(|c| c.get()),
            0,
            "stale rev must not invoke parser"
        );

        let blank_json: FileEdit = serde_json::from_str(
            r#"{"path":"fast_fail.rs","target":"x + 1","replacement":"x + 2","rev":"   "}"#,
        )
        .unwrap();
        let blank = run_edits(dir.path(), vec![blank_json]);
        assert_eq!(blank.edit_status, EditStatus::AbortedConflict);
        assert_eq!(
            PARSE_CALL_COUNT.with(|c| c.get()),
            0,
            "blank rev must not invoke parser"
        );

        let missing_block = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "fast_fail.rs".into(),
                blocks: vec![blk("nonexistent_snippet()", "x + 2", None, None)],
                rev: None,
            }],
        );
        assert_eq!(missing_block.edit_status, EditStatus::AbortedConflict);
        assert_eq!(
            PARSE_CALL_COUNT.with(|c| c.get()),
            0,
            "failed block lookup must not eagerly parse baseline AST"
        );

        let clean = run_edits(
            dir.path(),
            vec![FileEdit::ReplaceBlocks {
                path: "fast_fail.rs".into(),
                blocks: vec![blk("x + 1", "x + 2", None, None)],
                rev: None,
            }],
        );
        assert_eq!(clean.edit_status, EditStatus::Committed);
        assert_eq!(
            PARSE_CALL_COUNT.with(|c| c.get()),
            1,
            "clean block edit should parse post-edit AST once without parsing baseline"
        );
    }

    #[test]
    fn committed_journal_header_reader_validates_payload_checksum_without_loading_entries() {
        let dir = tempdir().unwrap();
        let (root, tx_dir) = (dir.path(), dir.path().join(".tx"));
        let target = root.join("large.txt");
        let mut payload = String::from("UNIQUE_HEADER_MARKER\n");
        payload.push_str(&"0123456789abcdef\n".repeat(64 * 1024)); // > 1 MiB
        fs::write(&target, &payload).unwrap();

        let meta = TxCommitMeta {
            op_id: "op-stream-hdr-1".into(),
            edits_fingerprint: "fp-stream-1".into(),
            active_verify_instance: String::new(),
            active_verify_pid: 0,
            updated_at_secs: 100,
        };
        let req = ApplyRequest {
            op_id: Some("op-stream-hdr-1".into()),
            edits: vec![FileEdit::ReplaceBlocks {
                path: "large.txt".into(),
                blocks: vec![blk(
                    "UNIQUE_HEADER_MARKER",
                    "UPDATED_HEADER_MARKER",
                    Some(1),
                    Some(1),
                )],
                rev: None,
            }],
            ..Default::default()
        };
        let outcome = apply_edits_with_tx_receipt_and_hooks(
            root,
            Some(&tx_dir),
            &req,
            Some(&meta),
            None,
            None,
        )
        .unwrap();
        assert_eq!(outcome.response.edit_status, EditStatus::Committed);
        let cpath = outcome.committed_journal_path.unwrap();

        let (read_path, receipt) = read_committed_journal(&tx_dir, "op-stream-hdr-1")
            .unwrap()
            .expect("committed journal must exist");
        assert_eq!(read_path, cpath);
        assert_eq!(receipt.op_id, "op-stream-hdr-1");
        assert_eq!(list_committed_journals(&tx_dir).unwrap().len(), 1);

        // Flip 1 bit near the end of the streamed 1 MiB payload: streaming reader MUST still reject!
        let mut raw = fs::read(&cpath).unwrap();
        let tail_idx = raw.len() - 17;
        raw[tail_idx] ^= 0x04;
        fs::write(&cpath, &raw).unwrap();
        let err = read_committed_journal(&tx_dir, "op-stream-hdr-1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("checksum mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn post_edit_modified_symbols_excludes_untouched_middle_symbols_between_top_and_bottom_edits() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let src = "\
pub struct Record {
    pub a: i64,
}

pub const UNTOUCHED_CONST: i64 = 1;

pub fn untouched_helper_1(x: i64) -> i64 {
    x + 1
}

pub fn untouched_helper_2(x: i64) -> i64 {
    x + 2
}

pub fn target_fn(x: i64) -> i64 {
    x * 2
}

#[test]
fn bottom_test() {
    assert_eq!(target_fn(2), 4);
}
";
        fs::write(root.join("sample.rs"), src).unwrap();
        let req = ApplyRequest {
            edits: vec![FileEdit::ReplaceBlocks {
                path: "sample.rs".into(),
                blocks: vec![
                    blk(
                        "    pub a: i64,\n}",
                        "    pub a: i64,\n    pub b: i64,\n}",
                        None,
                        None,
                    ),
                    blk(
                        "    assert_eq!(target_fn(2), 4);",
                        "    assert_eq!(target_fn(3), 6);",
                        None,
                        None,
                    ),
                ],
                rev: None,
            }],
            ..Default::default()
        };
        let resp = apply_edits(root, &req).unwrap();
        assert_eq!(resp.edit_status, EditStatus::Committed);
        let syms = &resp.files[0].modified_symbols;
        assert!(
            syms.iter().any(|s| s.starts_with("Record (L")),
            "Record must be reported: {syms:?}"
        );
        assert!(
            syms.iter().any(|s| s.starts_with("bottom_test (L")),
            "bottom_test must be reported: {syms:?}"
        );
        assert!(
            !syms.iter().any(|s| s.contains("UNTOUCHED_CONST") || s.contains("untouched_helper")),
            "untouched middle symbols must not pollute modified_symbols: {syms:?}"
        );
    }

    #[test]
    fn replace_symbol_body_honors_optional_rev_and_rejects_stale_rev() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let src = "pub fn compute(x: i32) -> i32 {\n    x + 1\n}\n";
        fs::write(root.join("calc.rs"), src).unwrap();
        let good_rev = short_rev(&blake3::hash(src.as_bytes()).to_hex());

        let stale = run_edits(
            root,
            vec![FileEdit::ReplaceSymbolBody {
                path: "calc.rs".into(),
                symbol: "compute".into(),
                replacement: "pub fn compute(x: i32) -> i32 {\n    x + 2\n}".into(),
                rev: Some("000000".into()),
            }],
        );
        assert_eq!(stale.edit_status, EditStatus::AbortedConflict);
        assert!(
            stale.failed_files[0].error.contains("stale rev"),
            "{:?}",
            stale.failed_files
        );

        let ok = run_edits(
            root,
            vec![FileEdit::ReplaceSymbolBody {
                path: "calc.rs".into(),
                symbol: "compute".into(),
                replacement: "pub fn compute(x: i32) -> i32 {\n    x + 2\n}".into(),
                rev: Some(good_rev),
            }],
        );
        assert_eq!(ok.edit_status, EditStatus::Committed, "{ok:?}");
        assert!(fs::read_to_string(root.join("calc.rs")).unwrap().contains("x + 2"));
    }

    #[test]
    fn apply_edits_refuses_vcs_ide_cache_and_ignored_dirs_while_allowing_legit_paths() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::write(
            root.join(".olem/config.toml"),
            "[ignore]\nextra_dirs = [\"generated_out\"]\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("my_cache")).unwrap();
        fs::write(
            root.join("my_cache/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();

        for (rel, body) in [
            (".idea/workspace.xml", "<old/>"),
            (".olem/config.toml", "[ignore]\nextra_dirs = [\"generated_out\"]\n"),
            (".svn/pristine/app.rs.svn-base", "old"),
            (".git/config", "old"),
            (".venv/lib/site.py", "old"),
            ("target/out.txt", "old"),
            ("my_cache/data.txt", "old"),
            ("generated_out/gen.rs", "old"),
        ] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();

            let res = run_edits(
                root,
                vec![FileEdit::ReplaceBlocks {
                    path: rel.into(),
                    blocks: vec![TextBlock {
                        target: body.into(),
                        replacement: "new".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                    rev: None,
                }],
            );
            assert_eq!(
                res.edit_status,
                EditStatus::AbortedConflict,
                "expected refusal for {rel}: {res:?}"
            );
            assert!(
                res.failed_files[0]
                    .error
                    .contains("ignored/non-source directory"),
                "unexpected error for {rel}: {:?}",
                res.failed_files
            );
            assert_eq!(fs::read_to_string(&p).unwrap(), body);
        }

        // Legitimate files (including .github, .vscode, shared .idea/runConfigurations, src/target, build/scripts) remain editable.
        for (rel, body) in [
            ("src/lib.rs", "pub fn a() -> i32 { 1 }\n"),
            ("src/target/mod.rs", "pub fn b() -> i32 { 1 }\n"),
            ("src/target/debug/mod.rs", "pub fn c() -> i32 { 1 }\n"),
            ("build/scripts/deploy.sh", "echo old\n"),
            ("_build/deploy.sh", "echo old\n"),
            (".github/workflows/ci.yml", "name: old\n"),
            (".vscode/settings.json", "{\"old\": true}\n"),
            (".idea/runConfigurations/Server.xml", "<cfg>old</cfg>\n"),
        ] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();

            let res = run_edits(
                root,
                vec![FileEdit::ReplaceBlocks {
                    path: rel.into(),
                    blocks: vec![TextBlock {
                        target: body.into(),
                        replacement: body.replace("1", "2").replace("old", "new"),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                    rev: None,
                }],
            );
            assert_eq!(
                res.edit_status,
                EditStatus::Committed,
                "expected edit to succeed for {rel}: {res:?}"
            );
        }
    }

    #[test]
    fn php_first_import_is_anchored_by_syntax_tree() {
        let insert = |src: &str| {
            let pos = find_import_insert_offset(GrammarId::Php, src);
            let mut payload = String::new();
            if pos > 0 && !src[..pos].ends_with('\n') {
                payload.push('\n');
            }
            payload.push_str("use App\\Models\\Order;\n");
            if pos < src.len() && !src[pos..].starts_with('\n') {
                payload.push('\n');
            }
            let out = format!("{}{payload}{}", &src[..pos], &src[pos..]);
            assert!(
                !olem_graph::parse_tree(GrammarId::Php, &out)
                    .unwrap()
                    .root_node()
                    .has_error(),
                "import insertion produced invalid PHP:\n{out}"
            );
            out
        };

        // `<?php namespace App;` on one line: `use` must stay inside PHP and after the namespace.
        let same_line = insert("<?php namespace App;\nclass A {}\n");
        assert!(
            same_line.starts_with("<?php namespace App;\nuse App\\Models\\Order;\n"),
            "{same_line}"
        );

        // Braced namespace: `use` goes inside the namespace body, never before `namespace`.
        let braced = insert("<?php\nnamespace App {\n    class A {}\n}\n");
        let ns_at = braced.find("namespace App {").unwrap();
        let use_at = braced.find("use App\\Models\\Order;").unwrap();
        assert!(use_at > ns_at, "{braced}");

        // Docblock + declare + namespace across lines keeps the previous layout.
        let multi = insert(
            "<?php\n\n/** File doc */\n\ndeclare(strict_types=1);\n\nnamespace App\\Http;\n\nclass C {}\n",
        );
        assert!(
            multi.contains("namespace App\\Http;\n\nuse App\\Models\\Order;\n\nclass C {}"),
            "{multi}"
        );

        // Leading inline HTML before the opening tag.
        let html = insert("<html>\n<?php\nnamespace App;\n$x = 1;\n");
        assert!(
            html.contains("namespace App;\nuse App\\Models\\Order;\n"),
            "{html}"
        );
    }

    #[test]
    fn apply_edits_refuses_fingerprinted_build_dist_out_obj_coverage_dirs() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        fs::write(root.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
        fs::write(root.join(".gitignore"), "node_modules/\n").unwrap();
        fs::create_dir_all(root.join("build/debug")).unwrap();
        fs::create_dir_all(root.join("dist")).unwrap();
        fs::create_dir_all(root.join("out")).unwrap();
        fs::create_dir_all(root.join("obj/Debug")).unwrap();
        fs::create_dir_all(root.join("bin/Debug")).unwrap();
        fs::create_dir_all(root.join("coverage")).unwrap();
        fs::write(root.join("coverage/index.html"), "<html/>\n").unwrap();

        for (rel, body) in [
            ("build/debug/gen.rs", "pub fn junk() {}\n"),
            ("dist/app.js", "export const x = 1;\n"),
            ("out/x.js", "export const y = 2;\n"),
            ("obj/Debug/x.cs", "class X {}\n"),
            ("bin/Debug/app.txt", "bin\n"),
            ("coverage/lcov.info", "TN:\n"),
        ] {
            let p = root.join(rel);
            fs::write(&p, body).unwrap();
            let res = run_edits(
                root,
                vec![FileEdit::ReplaceBlocks {
                    path: rel.into(),
                    blocks: vec![TextBlock {
                        target: body.into(),
                        replacement: "new\n".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                    rev: None,
                }],
            );
            assert_eq!(
                res.edit_status,
                EditStatus::AbortedConflict,
                "expected refusal for {rel}: {res:?}"
            );
            assert!(
                res.failed_files[0]
                    .error
                    .contains("ignored/non-source directory"),
                "unexpected error for {rel}: {:?}",
                res.failed_files
            );
            assert_eq!(fs::read_to_string(&p).unwrap(), body);
        }
    }
}
