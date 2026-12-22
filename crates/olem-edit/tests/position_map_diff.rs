#[path = "../src/position_map.rs"]
mod position_map;

use position_map::{PositionMap, SeamKind};

#[test]
fn diagnostic_anchors_map_to_original_text_after_replacements() {
    let mut mapping = PositionMap::new(100);
    mapping.record_replace(10, 40, 5);
    assert_eq!(mapping.original_anchor(12), 10);
    assert_eq!(mapping.original_anchor(15), 40);
    assert_eq!(mapping.original_anchor(35), 60);
    mapping.record_replace(0, 3, 10);
    assert_eq!(mapping.original_anchor(2), 0);
    assert_eq!(mapping.original_anchor(42), 60);
}

/// Verbatim reference `ByteEdit` model from `crates/olem-edit/src/lib.rs`.
#[derive(Debug, Clone, Copy)]
struct ByteEdit {
    pos: usize,
    deleted_len: usize,
    inserted_len: usize,
}

#[derive(Debug, Clone, Default)]
struct ReferenceEditLog {
    edits_log: Vec<ByteEdit>,
}

impl ReferenceEditLog {
    fn clear(&mut self) {
        self.edits_log.clear();
    }

    fn has_edits(&self) -> bool {
        !self.edits_log.is_empty()
    }

    /// Verbatim from `lib.rs:1483`.
    fn first_edit_pos(&self) -> usize {
        self.edits_log
            .iter()
            .map(|edit| edit.pos)
            .min()
            .unwrap_or(0)
    }

    /// Verbatim from `lib.rs:112`.
    fn record_replace(&mut self, start: usize, end: usize, inserted_len: usize) {
        self.edits_log.push(ByteEdit {
            pos: start,
            deleted_len: end - start,
            inserted_len,
        });
    }

    /// Verbatim from `lib.rs:143-148`.
    fn record_replacements_batch(&mut self, edits: &[(usize, usize, usize)]) {
        if edits.is_empty() {
            return;
        }
        if edits.len() == 1 {
            let (start, end, ins) = edits[0];
            self.record_replace(start, end, ins);
            return;
        }
        self.edits_log.reserve(edits.len());
        for &(start, end, inserted_len) in edits.iter().rev() {
            let deleted_len = end - start;
            self.edits_log.push(ByteEdit {
                pos: start,
                deleted_len,
                inserted_len,
            });
        }
    }

    /// Verbatim `chunk_by` forward mapper from `lib.rs:1328-1342`.
    fn map_original_ranges_batch(
        &self,
        ranges: &[(usize, usize)],
    ) -> Result<Vec<(usize, usize)>, usize> {
        let mut batch: Vec<(usize, usize, usize)> = ranges
            .iter()
            .copied()
            .enumerate()
            .map(|(idx, (s, e))| (s, e, idx))
            .collect();

        for run in self
            .edits_log
            .chunk_by(|right, left| left.pos + left.deleted_len <= right.pos)
        {
            let mut previous = run.iter().rev().peekable();
            let (mut removed, mut added) = (0usize, 0usize);
            for (start, end, idx) in &mut batch {
                while let Some(edit) =
                    previous.next_if(|edit| edit.pos + edit.deleted_len <= *start)
                {
                    removed += edit.deleted_len;
                    added += edit.inserted_len;
                }
                if previous.peek().is_some_and(|edit| edit.pos < *end) {
                    return Err(*idx);
                }
                *start = *start - removed + added;
                *end = *end - removed + added;
            }
        }

        Ok(batch.into_iter().map(|(s, e, _)| (s, e)).collect())
    }

    /// Verbatim reverse AST error mapper from `lib.rs:1459-1470`.
    fn map_current_error_to_original(
        &self,
        cur_start: usize,
        cur_end: usize,
    ) -> Option<(usize, usize)> {
        let (mut start, mut end) = (cur_start, cur_end);
        for edit in self.edits_log.iter().rev() {
            let inserted_end = edit.pos + edit.inserted_len;
            if (start == end || edit.inserted_len == 0) && start <= inserted_end && end >= edit.pos
            {
                return None;
            }
            if end <= edit.pos {
                continue;
            }
            if start < inserted_end {
                return None;
            }
            start = start - edit.inserted_len + edit.deleted_len;
            end = end - edit.inserted_len + edit.deleted_len;
        }
        Some((start, end))
    }
}

/// Deterministic SplitMix64 PRNG (zero external dependencies).
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper_exclusive
        }
    }

    fn gen_inclusive(&mut self, lo: usize, hi: usize) -> usize {
        debug_assert!(lo <= hi);
        lo + self.gen_usize(hi - lo + 1)
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.gen_usize(den) < num
    }
}

fn assert_invariants_and_oracles(
    pm: &PositionMap,
    oracle: &ReferenceEditLog,
    orig_buf: &[u8],
    cur_buf: &[u8],
    rng: &mut Rng,
    seq_id: usize,
    round_id: usize,
) {
    assert_eq!(
        pm.has_edits(),
        oracle.has_edits(),
        "seq={seq_id} round={round_id}: has_edits mismatch"
    );
    assert_eq!(
        pm.first_edit_current_offset(),
        oracle.first_edit_pos(),
        "seq={seq_id} round={round_id}: first_edit_current_offset mismatch"
    );
    assert_eq!(
        pm.original_len(),
        orig_buf.len(),
        "seq={seq_id} round={round_id}: original_len mismatch"
    );
    assert_eq!(
        pm.current_len(),
        cur_buf.len(),
        "seq={seq_id} round={round_id}: current_len mismatch"
    );

    // Structural & shadow byte-slice invariants on `spans`.
    let spans = pm.spans();
    for (i, s) in spans.iter().enumerate() {
        assert!(
            s.original_start() < s.original_end() && s.original_end() <= orig_buf.len(),
            "seq={seq_id} round={round_id}: bad original bounds in span[{i}]={s:?}"
        );
        assert!(
            s.current_end() <= cur_buf.len(),
            "seq={seq_id} round={round_id}: bad current bounds in span[{i}]={s:?}"
        );
        assert_eq!(
            &orig_buf[s.original_start()..s.original_end()],
            &cur_buf[s.current_start()..s.current_end()],
            "seq={seq_id} round={round_id}: shadow buffer mismatch in span[{i}]={s:?}"
        );
        if i > 0 {
            let prev = &spans[i - 1];
            assert!(
                prev.original_end() <= s.original_start(),
                "seq={seq_id} round={round_id}: overlapping original spans {prev:?} vs {s:?}"
            );
            assert!(
                prev.current_end() <= s.current_start(),
                "seq={seq_id} round={round_id}: overlapping current spans {prev:?} vs {s:?}"
            );
            if prev.current_end() == s.current_start() {
                // Zero-width current gap invariant: both sides must carry sticky Deleted seam.
                assert_eq!(prev.right_seam(), SeamKind::Deleted);
                assert_eq!(s.left_seam(), SeamKind::Deleted);
            }
        }
    }

    // 1. Forward single & batch queries across non-empty ranges `0 <= orig_s < orig_e <= orig_len`.
    let orig_len = orig_buf.len();
    if orig_len > 0 {
        // Test boundary & seam-targeted single ranges.
        let mut single_candidates = Vec::with_capacity(16);
        single_candidates.push((0, orig_len));
        single_candidates.push((0, 1));
        single_candidates.push((orig_len - 1, orig_len));
        for s in spans.iter().take(4) {
            single_candidates.push((s.original_start(), s.original_end()));
            if s.original_start() > 0 && s.original_end() <= orig_len {
                single_candidates.push((s.original_start() - 1, s.original_end()));
            }
            if s.original_end() < orig_len {
                single_candidates.push((s.original_start(), s.original_end() + 1));
            }
        }
        for _ in 0..6 {
            let a = rng.gen_usize(orig_len);
            let b = rng.gen_inclusive(a + 1, orig_len);
            single_candidates.push((a, b));
        }
        for (os, oe) in single_candidates {
            let pm_single = pm.map_original_range(os, oe);
            let ref_single = oracle
                .map_original_ranges_batch(&[(os, oe)])
                .ok()
                .map(|v| v[0]);
            assert_eq!(
                pm_single, ref_single,
                "seq={seq_id} round={round_id}: forward single ({os}, {oe}) mismatch"
            );
        }

        // Test sorted non-overlapping forward batches (including touching `prev_end == next_start`).
        for _ in 0..3 {
            let target_n = rng.gen_inclusive(1, 8);
            let mut batch = Vec::with_capacity(target_n);
            let mut cursor = 0usize;
            while batch.len() < target_n && cursor < orig_len {
                let start = if rng.chance(1, 3) {
                    cursor
                } else {
                    rng.gen_inclusive(cursor, orig_len - 1)
                };
                let max_len = (orig_len - start).clamp(1, 16);
                let end = start + rng.gen_inclusive(1, max_len);
                batch.push((start, end));
                cursor = end;
            }
            let pm_batch = pm.map_original_ranges_batch(&batch);
            let ref_batch = oracle.map_original_ranges_batch(&batch);
            assert_eq!(
                pm_batch.is_ok(),
                ref_batch.is_ok(),
                "seq={seq_id} round={round_id}: forward batch ok/err mismatch for {batch:?}: pm={pm_batch:?} ref={ref_batch:?}"
            );
            match (pm_batch, ref_batch) {
                (Ok(pm_v), Ok(ref_v)) => {
                    assert_eq!(
                        pm_v, ref_v,
                        "seq={seq_id} round={round_id}: forward batch value mismatch for {batch:?}"
                    );
                }
                (Err(pm_idx), Err(ref_idx)) => {
                    // The reported conflicting range must genuinely conflict individually in the oracle.
                    assert!(
                        oracle.map_original_ranges_batch(&[batch[pm_idx]]).is_err(),
                        "seq={seq_id} round={round_id}: pm reported non-conflicting index {pm_idx} in {batch:?} (ref_idx={ref_idx})"
                    );
                }
                _ => unreachable!(),
            }
        }
    }

    // 2. Reverse AST error mapping (`map_current_error_to_original`), including zero-width MISSING
    //    nodes (`cur_start == cur_end`) and boundary-touching non-empty ERROR nodes.
    let cur_len = cur_buf.len();
    let mut rev_queries = Vec::with_capacity(32);
    rev_queries.push((0, 0));
    rev_queries.push((cur_len, cur_len));
    if cur_len > 0 {
        rev_queries.push((0, cur_len));
        rev_queries.push((0, 1));
        rev_queries.push((cur_len - 1, cur_len));
    }
    for s in spans.iter().take(6) {
        let cs_start = s.current_start();
        let ce = s.current_end();
        rev_queries.push((cs_start, cs_start));
        rev_queries.push((ce, ce));
        rev_queries.push((cs_start, ce));
        if s.len() >= 2 {
            rev_queries.push((cs_start, cs_start + 1));
            rev_queries.push((ce - 1, ce));
            rev_queries.push((cs_start + 1, cs_start + 1));
        }
        if s.len() >= 3 {
            rev_queries.push((cs_start + 1, ce - 1));
        }
        if cs_start > 0 {
            rev_queries.push((cs_start - 1, cs_start));
            rev_queries.push((cs_start - 1, ce));
        }
        if ce < cur_len {
            rev_queries.push((ce, ce + 1));
            rev_queries.push((cs_start, ce + 1));
        }
    }
    for _ in 0..8 {
        let a = rng.gen_inclusive(0, cur_len);
        let b = if rng.chance(1, 3) {
            a
        } else {
            rng.gen_inclusive(a, cur_len)
        };
        rev_queries.push((a, b));
    }

    for (cs, ce) in rev_queries {
        let pm_rev = pm.map_current_error_to_original(cs, ce);
        let ref_rev = oracle.map_current_error_to_original(cs, ce);
        assert_eq!(
            pm_rev, ref_rev,
            "seq={seq_id} round={round_id}: reverse ({cs}, {ce}) mismatch (cur_len={cur_len}, spans={spans:?})"
        );
    }
}

#[test]
fn empty_file_and_reset_edge_cases() {
    let mut pm = PositionMap::new(0);
    let mut oracle = ReferenceEditLog::default();

    assert!(!pm.has_edits());
    assert_eq!(pm.first_edit_current_offset(), 0);
    assert_eq!(pm.map_original_range(0, 0), Some((0, 0)));
    assert_eq!(pm.map_original_ranges_batch(&[]), Ok(vec![]));
    assert_eq!(
        pm.map_current_error_to_original(0, 0),
        oracle.map_current_error_to_original(0, 0)
    );
    assert_eq!(pm.map_current_error_to_original(0, 0), Some((0, 0)));

    // Zero-length edit on empty file still marks `has_edits = true` (critical for duplicate CreateFile check)
    // and rejects zero-width MISSING at offset 0.
    pm.record_replace(0, 0, 0);
    oracle.record_replace(0, 0, 0);
    assert!(pm.has_edits());
    assert_eq!(pm.first_edit_current_offset(), oracle.first_edit_pos());
    assert_eq!(
        pm.map_current_error_to_original(0, 0),
        oracle.map_current_error_to_original(0, 0)
    );
    assert_eq!(pm.map_current_error_to_original(0, 0), None);

    // Insert 5 bytes, then delete them back to empty.
    pm.record_replace(0, 0, 5);
    oracle.record_replace(0, 0, 5);
    assert_eq!(pm.current_len(), 5);
    for p in 0..=5 {
        assert_eq!(
            pm.map_current_error_to_original(p, p),
            oracle.map_current_error_to_original(p, p)
        );
    }
    pm.record_replace(0, 5, 0);
    oracle.record_replace(0, 5, 0);
    assert_eq!(pm.current_len(), 0);
    assert_eq!(
        pm.map_current_error_to_original(0, 0),
        oracle.map_current_error_to_original(0, 0)
    );

    // Reset restores clean unedited state.
    pm.reset();
    oracle.clear();
    assert!(!pm.has_edits());
    assert_eq!(pm.map_current_error_to_original(0, 0), Some((0, 0)));
}

#[test]
fn never_merges_across_insert_then_delete_back_or_zero_op_seam() {
    // Original: "line1\nline2\n" (12 bytes: L1 = 0..6, L2 = 6..12).
    let mut pm = PositionMap::new(12);
    let mut oracle = ReferenceEditLog::default();

    // Insert "temp\n" (5 bytes) at offset 6, then delete those exact 5 bytes.
    pm.record_replace(6, 6, 5);
    oracle.record_replace(6, 6, 5);
    pm.record_replace(6, 11, 0);
    oracle.record_replace(6, 11, 0);

    // Even though current text equals original text byte-for-byte, the two spans [0..6) and [6..12)
    // must NEVER merge across the edited seam at offset 6.
    assert_eq!(pm.spans().len(), 2);
    assert_eq!(pm.current_len(), 12);

    // L1 (0..6) and L2 (6..12) individually succeed, even together in one batch!
    assert_eq!(
        pm.map_original_ranges_batch(&[(0, 6), (6, 12)]),
        oracle.map_original_ranges_batch(&[(0, 6), (6, 12)])
    );
    assert_eq!(
        pm.map_original_ranges_batch(&[(0, 6), (6, 12)]),
        Ok(vec![(0, 6), (6, 12)])
    );

    // Spanning L1..L2 (0..12) or (4..8) across the seam MUST fail with conflict!
    assert_eq!(pm.map_original_range(0, 12), None);
    assert_eq!(pm.map_original_ranges_batch(&[(0, 6), (4, 8)]), Err(1));
    assert_eq!(oracle.map_original_ranges_batch(&[(0, 6), (4, 8)]), Err(1));

    // Reverse mapping: deleting back had `inserted_len == 0`, so non-empty ERRORs touching 6
    // from either left (2..6) or right (6..10) MUST return None!
    for &(cs, ce) in &[(2, 6), (6, 10), (4, 8), (6, 6), (0, 5), (7, 12)] {
        assert_eq!(
            pm.map_current_error_to_original(cs, ce),
            oracle.map_current_error_to_original(cs, ce),
            "mismatch at ({cs}, {ce})"
        );
    }
    assert_eq!(pm.map_current_error_to_original(2, 6), None);
    assert_eq!(pm.map_current_error_to_original(6, 10), None);
    assert_eq!(pm.map_current_error_to_original(0, 5), Some((0, 5)));
    assert_eq!(pm.map_current_error_to_original(7, 12), Some((7, 12)));
}

#[test]
fn sticky_deleted_seam_vs_trimmed_seam_and_asymmetric_gap_seams() {
    // 1. Pure deletion at offset 4 (`del=2, ins=0`), followed by non-empty insertion at 4 (`del=0, ins=3`).
    //    `Deleted` must remain sticky on BOTH sides of the new 3-byte gap!
    let mut pm = PositionMap::new(10);
    let mut oracle = ReferenceEditLog::default();
    pm.record_replace(4, 6, 0);
    oracle.record_replace(4, 6, 0);
    pm.record_replace(4, 4, 3);
    oracle.record_replace(4, 4, 3);

    for cs in 0..=pm.current_len() {
        for ce in cs..=pm.current_len() {
            assert_eq!(
                pm.map_current_error_to_original(cs, ce),
                oracle.map_current_error_to_original(cs, ce),
                "sticky deleted seam mismatch on ({cs}, {ce})"
            );
        }
    }
    assert_eq!(pm.map_current_error_to_original(2, 4), None);
    assert_eq!(pm.map_current_error_to_original(7, 9), None);

    // 2. Now strictly trim 1 byte off the left of the right span (7..8) with a non-empty replacement (`ins=2`),
    //    and strictly trim 1 byte off the right of the left span (3..4) with a non-empty replacement (`ins=2`).
    //    Both trimmed boundaries move to fresh original offsets and reset from `Deleted` to `Inserted`!
    pm.record_replace(7, 8, 2);
    oracle.record_replace(7, 8, 2);
    pm.record_replace(3, 4, 2);
    oracle.record_replace(3, 4, 2);

    for cs in 0..=pm.current_len() {
        for ce in cs..=pm.current_len() {
            assert_eq!(
                pm.map_current_error_to_original(cs, ce),
                oracle.map_current_error_to_original(cs, ce),
                "trimmed seam reset mismatch on ({cs}, {ce})"
            );
        }
    }
    assert_eq!(pm.map_current_error_to_original(1, 3), Some((1, 3)));
    assert_eq!(pm.map_current_error_to_original(10, 12), Some((7, 9)));

    // 3. Asymmetric gap: insert 3 bytes at 4 (`4..7`), then pure-delete 1 byte at right edge of gap (`6..7, ins=0`).
    //    Left span's right seam stays `Inserted` (so `(2, 4)` maps!), while right span's left seam becomes `Deleted`
    //    (so `(6, 8)` returns `None`!).
    let mut pm2 = PositionMap::new(8);
    let mut oracle2 = ReferenceEditLog::default();
    pm2.record_replace(4, 4, 3);
    oracle2.record_replace(4, 4, 3);
    pm2.record_replace(6, 7, 0);
    oracle2.record_replace(6, 7, 0);

    assert_eq!(pm2.map_current_error_to_original(2, 4), Some((2, 4)));
    assert_eq!(pm2.map_current_error_to_original(6, 8), None);
    for cs in 0..=pm2.current_len() {
        for ce in cs..=pm2.current_len() {
            assert_eq!(
                pm2.map_current_error_to_original(cs, ce),
                oracle2.map_current_error_to_original(cs, ce),
                "asymmetric gap mismatch on ({cs}, {ce})"
            );
        }
    }
}

#[test]
fn unicode_crlf_and_large_galloping_batch_mapping() {
    let text = "第一行：你好\r\n第二行：世界\r\n第三行：🦀 Rust\r\n第四行：结尾";
    let orig_bytes = text.as_bytes().to_vec();
    let mut cur_bytes = orig_bytes.clone();
    let mut pm = PositionMap::new(orig_bytes.len());
    let mut oracle = ReferenceEditLog::default();

    // Replace "世界" with longer UTF-8 text, then insert before "🦀".
    let target1 = "世界".as_bytes();
    let p1 = cur_bytes
        .windows(target1.len())
        .position(|w| w == target1)
        .unwrap();
    let rep1 = "多字节UTF-8替换内容".as_bytes();
    pm.record_replace(p1, p1 + target1.len(), rep1.len());
    oracle.record_replace(p1, p1 + target1.len(), rep1.len());
    cur_bytes.splice(p1..p1 + target1.len(), rep1.iter().copied());

    let target2 = "🦀".as_bytes();
    let p2 = cur_bytes
        .windows(target2.len())
        .position(|w| w == target2)
        .unwrap();
    let rep2 = "✨".as_bytes();
    pm.record_replace(p2, p2, rep2.len());
    oracle.record_replace(p2, p2, rep2.len());
    cur_bytes.splice(p2..p2, rep2.iter().copied());

    let mut rng = Rng::new(0xC0DE_CAFE_2026_1213);
    assert_invariants_and_oracles(&pm, &oracle, &orig_bytes, &cur_bytes, &mut rng, 0, 0);

    // Large scale galloping & linear scan check: 20,000 replacements followed by sparse (N=50)
    // and dense (N=20,000) line range lookups.
    let rows = 20_000usize;
    let total_len = rows * 9; // "old\nkeep\n" = 9 bytes per row
    let mut big_pm = PositionMap::new(total_len);
    let mut big_oracle = ReferenceEditLog::default();

    let batch_edits: Vec<(usize, usize, usize)> =
        (0..rows).map(|r| (r * 9, r * 9 + 3, 7)).collect(); // "old" (3) -> "updated" (7)
    big_pm.record_replacements_batch(batch_edits.iter().copied());
    big_oracle.record_replacements_batch(&batch_edits);

    let sparse_ranges: Vec<(usize, usize)> = (0..50)
        .map(|i| {
            let r = i * 400;
            (r * 9 + 4, r * 9 + 9)
        })
        .collect();
    assert_eq!(
        big_pm.map_original_ranges_batch(&sparse_ranges),
        big_oracle.map_original_ranges_batch(&sparse_ranges)
    );

    let dense_ranges: Vec<(usize, usize)> = (0..rows).map(|r| (r * 9 + 4, r * 9 + 9)).collect();
    assert_eq!(
        big_pm.map_original_ranges_batch(&dense_ranges),
        big_oracle.map_original_ranges_batch(&dense_ranges)
    );

    // Explicitly verify `record_batch_on_unedited` against reverse-order `record_replace`
    // (`shadow_pm`) and `ReferenceEditLog` on boundary/touching/full-cover batches.
    type RawEdit = (usize, usize, usize);
    let unedited_cases: &[(usize, &[RawEdit])] = &[
        (20, &[(0, 0, 3), (5, 7, 2), (20, 20, 4)]),
        (
            20,
            &[(0, 0, 3), (0, 4, 0), (4, 8, 5), (15, 20, 0), (20, 20, 2)],
        ),
        (12, &[(0, 6, 0), (6, 12, 0)]),
        (12, &[(0, 6, 4), (6, 12, 0)]),
        (16, &[(4, 4, 0), (4, 4, 3), (10, 12, 0), (12, 12, 5)]),
    ];
    for &(orig_len, edits) in unedited_cases {
        let mut fast = PositionMap::new(orig_len);
        let mut shadow = PositionMap::new(orig_len);
        let mut ref_log = ReferenceEditLog::default();
        fast.record_replacements_batch(edits.iter().copied());
        for &(s, e, ins) in edits.iter().rev() {
            shadow.record_replace(s, e, ins);
        }
        ref_log.record_replacements_batch(edits);
        assert_eq!(fast, shadow, "unedited fast-path mismatch on {edits:?}");
        for cs in 0..=fast.current_len() {
            for ce in cs..=fast.current_len() {
                assert_eq!(
                    fast.map_current_error_to_original(cs, ce),
                    ref_log.map_current_error_to_original(cs, ce)
                );
            }
        }
    }
}

#[test]
fn differential_fuzz_25000_multi_round_interleaved_sequences() {
    const NUM_SEQUENCES: usize = 25_000;
    let mut rng = Rng::new(0x517C_C1B7_2722_0A95);
    let mut next_byte: u8 = 1;

    for seq in 0..NUM_SEQUENCES {
        // Cover empty files, tiny files (high collision density!), medium files, and multi-hundred-byte files.
        let orig_len = match seq % 16 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4..=7 => rng.gen_inclusive(4, 16),
            8..=12 => rng.gen_inclusive(17, 64),
            13..=14 => rng.gen_inclusive(65, 160),
            _ => rng.gen_inclusive(161, 512),
        };

        let orig_buf: Vec<u8> = (0..orig_len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
            .collect();
        let mut cur_buf = orig_buf.clone();
        let mut pm = PositionMap::new(orig_len);
        let mut oracle = ReferenceEditLog::default();

        // Check unedited state occasionally.
        if seq < 64 {
            assert_invariants_and_oracles(&pm, &oracle, &orig_buf, &cur_buf, &mut rng, seq, 0);
        }

        let rounds = if seq < 200 {
            rng.gen_inclusive(12, 32)
        } else {
            rng.gen_inclusive(1, 10)
        };

        let mut last_inserted_range: Option<(usize, usize)> = None;

        for round in 1..=rounds {
            // Occasionally exercise `reset()` mid-sequence (simulating `try_snap_trailing_closers`).
            if round > 1 && rng.chance(1, 40) {
                pm.reset();
                oracle.clear();
                cur_buf.clear();
                cur_buf.extend_from_slice(&orig_buf);
                last_inserted_range = None;
            }

            let cur_len = cur_buf.len();
            let mode = rng.gen_usize(10);

            if mode < 6 {
                // Single `record_replace` covering:
                // - delete-back of exact previously inserted slice
                // - same-offset consecutive insertion
                // - zero-length insertion / zero-op `(p, p, 0)` / pure deletion / general replace
                let (cs, ce, ins) = if let Some((ls, le)) = last_inserted_range
                    && ls <= le
                    && le <= cur_len
                    && rng.chance(1, 3)
                {
                    if rng.chance(1, 2) {
                        // Exact delete-back of previously inserted bytes!
                        (ls, le, 0)
                    } else {
                        // Consecutive edit at exact same boundary!
                        (ls, ls, rng.gen_inclusive(0, 6))
                    }
                } else {
                    let cs = rng.gen_inclusive(0, cur_len);
                    let ce = if rng.chance(2, 5) {
                        cs // pure insertion or zero-op
                    } else {
                        let max_del = (cur_len - cs).min(24);
                        cs + rng.gen_inclusive(0, max_del)
                    };
                    let ins = match rng.gen_usize(4) {
                        0 => 0, // pure deletion or zero-op
                        1 => 1,
                        2 => rng.gen_inclusive(2, 8),
                        _ => rng.gen_inclusive(0, 16),
                    };
                    (cs, ce, ins)
                };

                pm.record_replace(cs, ce, ins);
                oracle.record_replace(cs, ce, ins);
                next_byte = next_byte.wrapping_add(1);
                cur_buf.splice(cs..ce, std::iter::repeat_n(next_byte, ins));
                last_inserted_range = Some((cs, cs + ins));
            } else {
                // Sorted non-overlapping batch `record_replacements_batch` (including touching
                // edits `prev_end == next_start`, multiple zero-width inserts at the same offset,
                // empty batches, and 1-element batches).
                let count = rng.gen_inclusive(0, 7);
                let mut batch = Vec::with_capacity(count);
                let mut cursor = 0usize;
                for _ in 0..count {
                    let cs = if cursor == cur_len || rng.chance(2, 5) {
                        cursor // intentionally touch previous edit!
                    } else {
                        rng.gen_inclusive(cursor, cur_len)
                    };
                    let ce = if cs == cur_len || rng.chance(2, 5) {
                        cs
                    } else {
                        let max_del = (cur_len - cs).min(12);
                        cs + rng.gen_inclusive(0, max_del)
                    };
                    let ins = if rng.chance(2, 5) {
                        0
                    } else {
                        rng.gen_inclusive(1, 10)
                    };
                    batch.push((cs, ce, ins));
                    cursor = ce;
                }

                // Also verify `record_replacements_batch` matches reverse-order `record_replace`
                // structurally on `PositionMap` itself!
                let mut shadow_pm = pm.clone();
                for &(cs, ce, ins) in batch.iter().rev() {
                    shadow_pm.record_replace(cs, ce, ins);
                }

                pm.record_replacements_batch(batch.iter().copied());
                oracle.record_replacements_batch(&batch);
                assert_eq!(
                    pm, shadow_pm,
                    "seq={seq} round={round}: batch vs reverse-single PositionMap divergence on {batch:?}"
                );

                for &(cs, ce, ins) in batch.iter().rev() {
                    next_byte = next_byte.wrapping_add(1);
                    cur_buf.splice(cs..ce, std::iter::repeat_n(next_byte, ins));
                }
                last_inserted_range = batch.first().map(|&(cs, _, ins)| (cs, cs + ins));
            }

            assert_invariants_and_oracles(&pm, &oracle, &orig_buf, &cur_buf, &mut rng, seq, round);
        }
    }
}
