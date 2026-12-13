/// Tracks how an [`UnchangedSpan`] boundary has interacted with edits since reaching its current
/// original byte offset.
///
/// The ordering `Unedited < Inserted < Deleted` forms a join-semilattice under [`SeamKind::merge`]:
/// once a pure-deletion edit (`inserted_len == 0`) touches a surviving original byte boundary
/// without trimming past it, `Deleted` remains sticky across subsequent insertions at that same
/// boundary so reverse AST error mapping matches `Vec<ByteEdit>` replay 100%.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SeamKind {
    Unedited = 0,
    Inserted = 1,
    Deleted = 2,
}

impl SeamKind {
    #[inline]
    const fn from_inserted_len(inserted_len: usize) -> Self {
        if inserted_len == 0 {
            Self::Deleted
        } else {
            Self::Inserted
        }
    }

    #[inline]
    const fn from_u8(bits: u8) -> Self {
        match bits {
            0 => Self::Unedited,
            1 => Self::Inserted,
            _ => Self::Deleted,
        }
    }

    #[inline]
    fn merge(self, other: Self) -> Self {
        self.max(other)
    }
}

const LEN_MASK: u64 = (1u64 << 60) - 1;
const RIGHT_SEAM_SHIFT: u32 = 60;
const LEFT_SEAM_SHIFT: u32 = 62;

/// A non-empty contiguous slice of original file bytes `[original_start, original_end)` that
/// remains unmodified at `[current_start, current_start + len)`.
///
/// Packs the 60-bit byte length and both 2-bit boundary [`SeamKind`] flags into one `u64` so
/// `size_of::<UnchangedSpan>() == 24` on 64-bit targets (matching the legacy 24-byte `ByteEdit`).
/// Adjacent spans are **never** merged across an edit seam, even if inserted bytes are later
/// deleted back to zero width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnchangedSpan {
    original_start: usize,
    current_start: usize,
    len_and_seams: u64,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<UnchangedSpan>() == 24);

impl UnchangedSpan {
    #[inline]
    pub(crate) const fn new(
        original_start: usize,
        original_end: usize,
        current_start: usize,
        left_seam: SeamKind,
        right_seam: SeamKind,
    ) -> Self {
        let len = (original_end - original_start) as u64;
        debug_assert!(len <= LEN_MASK);
        let len_and_seams = len
            | ((left_seam as u64) << LEFT_SEAM_SHIFT)
            | ((right_seam as u64) << RIGHT_SEAM_SHIFT);
        Self {
            original_start,
            current_start,
            len_and_seams,
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn original_start(&self) -> usize {
        self.original_start
    }

    #[inline]
    pub(crate) const fn original_end(&self) -> usize {
        self.original_start + self.len()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn current_start(&self) -> usize {
        self.current_start
    }

    #[inline]
    pub(crate) const fn len(&self) -> usize {
        (self.len_and_seams & LEN_MASK) as usize
    }

    #[inline]
    pub(crate) const fn current_end(&self) -> usize {
        self.current_start + self.len()
    }

    #[inline]
    pub(crate) const fn left_seam(&self) -> SeamKind {
        SeamKind::from_u8((self.len_and_seams >> LEFT_SEAM_SHIFT) as u8)
    }

    #[inline]
    pub(crate) const fn right_seam(&self) -> SeamKind {
        SeamKind::from_u8(((self.len_and_seams >> RIGHT_SEAM_SHIFT) & 0b11) as u8)
    }

    #[inline]
    fn with_left_seam(mut self, seam: SeamKind) -> Self {
        self.len_and_seams =
            (self.len_and_seams & !(0b11u64 << LEFT_SEAM_SHIFT)) | ((seam as u64) << LEFT_SEAM_SHIFT);
        self
    }

    #[inline]
    fn with_right_seam(mut self, seam: SeamKind) -> Self {
        self.len_and_seams = (self.len_and_seams & !(0b11u64 << RIGHT_SEAM_SHIFT))
            | ((seam as u64) << RIGHT_SEAM_SHIFT);
        self
    }
}

/// Piecewise-linear bidirectional coordinate map between a file's initial decoded text and its
/// current staged text, replacing `Vec<ByteEdit>` replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PositionMap {
    spans: Vec<UnchangedSpan>,
    original_len: usize,
    current_len: usize,
    has_edits: bool,
    min_edit_pos: Option<usize>,
}

impl PositionMap {
    /// Creates an unedited map over `[0, original_len)`.
    #[inline]
    pub(crate) fn new(original_len: usize) -> Self {
        let mut spans = Vec::with_capacity(usize::from(original_len > 0));
        if original_len > 0 {
            spans.push(UnchangedSpan::new(
                0,
                original_len,
                0,
                SeamKind::Unedited,
                SeamKind::Unedited,
            ));
        }
        Self {
            spans,
            original_len,
            current_len: original_len,
            has_edits: false,
            min_edit_pos: None,
        }
    }

    /// Resets the map back to the initial unedited `[0, original_len)` state.
    #[allow(dead_code)]
    pub(crate) fn reset(&mut self) {
        self.spans.clear();
        if self.original_len > 0 {
            self.spans.push(UnchangedSpan::new(
                0,
                self.original_len,
                0,
                SeamKind::Unedited,
                SeamKind::Unedited,
            ));
        }
        self.current_len = self.original_len;
        self.has_edits = false;
        self.min_edit_pos = None;
    }

    /// Resets the map to an unedited state with a new `original_len`.
    #[allow(dead_code)]
    pub(crate) fn reset_with_len(&mut self, original_len: usize) {
        self.original_len = original_len;
        self.reset();
    }

    /// Returns `true` if at least one edit (even a zero-length replacement) has been recorded.
    #[inline]
    pub(crate) const fn has_edits(&self) -> bool {
        self.has_edits
    }

    /// Returns the earliest byte offset touched by any recorded edit (or `0` when unedited),
    /// matching `edits_log.iter().map(|e| e.pos).min().unwrap_or(0)`.
    #[inline]
    pub(crate) fn first_edit_current_offset(&self) -> usize {
        self.min_edit_pos.unwrap_or(0)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn original_len(&self) -> usize {
        self.original_len
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn current_len(&self) -> usize {
        self.current_len
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn spans(&self) -> &[UnchangedSpan] {
        &self.spans
    }

    /// Records a single replacement of `[cur_start, cur_end)` (in current byte coordinates) with
    /// `inserted_len` bytes.
    pub(crate) fn record_replace(&mut self, cur_start: usize, cur_end: usize, inserted_len: usize) {
        debug_assert!(cur_start <= cur_end && cur_end <= self.current_len);
        let deleted_len = cur_end - cur_start;
        let delta = inserted_len as isize - deleted_len as isize;
        let touch = SeamKind::from_inserted_len(inserted_len);

        self.has_edits = true;
        self.min_edit_pos = Some(self.min_edit_pos.map_or(cur_start, |m| m.min(cur_start)));
        self.current_len = self.current_len.wrapping_add_signed(delta);

        if self.spans.is_empty() {
            return;
        }

        let lo = self.spans.partition_point(|s| s.current_end() < cur_start);
        let hi = lo + self.spans[lo..].partition_point(|s| s.current_start <= cur_end);

        let mut replacement = [UnchangedSpan::new(
            0,
            0,
            0,
            SeamKind::Unedited,
            SeamKind::Unedited,
        ); 2];
        let mut rep_len = 0usize;

        for &s in &self.spans[lo..hi] {
            let s_end = s.current_end();
            if s_end == cur_start {
                replacement[rep_len] = s.with_right_seam(s.right_seam().merge(touch));
                rep_len += 1;
            } else if s.current_start == cur_end {
                let mut moved = s.with_left_seam(s.left_seam().merge(touch));
                moved.current_start = moved.current_start.wrapping_add_signed(delta);
                replacement[rep_len] = moved;
                rep_len += 1;
            } else {
                if s.current_start < cur_start {
                    let keep_len = cur_start - s.current_start;
                    replacement[rep_len] = UnchangedSpan::new(
                        s.original_start,
                        s.original_start + keep_len,
                        s.current_start,
                        s.left_seam(),
                        touch,
                    );
                    rep_len += 1;
                }
                if cur_end < s_end {
                    let right_offset = cur_end - s.current_start;
                    replacement[rep_len] = UnchangedSpan::new(
                        s.original_start + right_offset,
                        s.original_end(),
                        cur_start + inserted_len,
                        touch,
                        s.right_seam(),
                    );
                    rep_len += 1;
                }
            }
        }

        self.spans
            .splice(lo..hi, replacement[..rep_len].iter().copied());
        if delta != 0 {
            for s in &mut self.spans[lo + rep_len..] {
                s.current_start = s.current_start.wrapping_add_signed(delta);
            }
        }
    }

    /// Records a sorted, non-overlapping batch of `(cur_start, cur_end, inserted_len)` edits
    /// expressed in pre-batch current byte coordinates, in `O(K + M)` time.
    ///
    /// Semantics match applying each edit in reverse order (as `replace_ranges_batch` did with
    /// `edits_log`).
    pub(crate) fn record_replacements_batch<I>(&mut self, edits: I)
    where
        I: IntoIterator<Item = (usize, usize, usize)>,
    {
        let mut iter = edits.into_iter();
        let Some((first_start, first_end, first_ins)) = iter.next() else {
            return;
        };
        let Some((second_start, second_end, second_ins)) = iter.next() else {
            // Fast path for a single-item batch: update in place without allocating a new span Vec.
            self.record_replace(first_start, first_end, first_ins);
            return;
        };

        // Dedicated tight fast path when recording the first batch on a non-empty unedited file
        // (`[0, original_len)` single span): avoids the general `span_iter`/`opt_s` state machine
        // and `Peekable` overhead entirely.
        if !self.has_edits && self.original_len > 0 {
            self.record_batch_on_unedited(
                (first_start, first_end, first_ins),
                (second_start, second_end, second_ins),
                iter,
            );
            return;
        }

        self.has_edits = true;
        self.min_edit_pos = Some(self.min_edit_pos.map_or(first_start, |m| m.min(first_start)));

        let extra_cap = iter.size_hint().0.saturating_add(2);
        let mut out = Vec::with_capacity(self.spans.len().saturating_add(extra_cap));
        let mut span_iter = self.spans.iter().copied();
        let mut opt_s = span_iter.next();
        let mut shift: isize = 0;

        let mut flush_group = |group_start: usize,
                               group_end: usize,
                               total_ins: usize,
                               left_touch: SeamKind,
                               right_touch: SeamKind| {
            // 1. Emit all spans ending before or right at `group_start`.
            while let Some(mut s) = opt_s {
                let s_end = s.current_end();
                if s_end < group_start {
                    s.current_start = s.current_start.wrapping_add_signed(shift);
                    out.push(s);
                    opt_s = span_iter.next();
                } else if s_end == group_start {
                    s.current_start = s.current_start.wrapping_add_signed(shift);
                    out.push(s.with_right_seam(s.right_seam().merge(left_touch)));
                    opt_s = span_iter.next();
                    break;
                } else {
                    break;
                }
            }

            // 2. Handle a span starting strictly before `group_start` (with `s_end > group_start`).
            let mut handled_right = false;
            if let Some(s) = opt_s
                && s.current_start < group_start
            {
                let s_end = s.current_end();
                let left_len = group_start - s.current_start;
                out.push(UnchangedSpan::new(
                    s.original_start,
                    s.original_start + left_len,
                    s.current_start.wrapping_add_signed(shift),
                    s.left_seam(),
                    left_touch,
                ));
                if group_end < s_end {
                    let right_offset = group_end - s.current_start;
                    opt_s = Some(UnchangedSpan::new(
                        s.original_start + right_offset,
                        s.original_end(),
                        group_end,
                        right_touch,
                        s.right_seam(),
                    ));
                    handled_right = true;
                } else {
                    opt_s = span_iter.next();
                }
            }

            if !handled_right {
                // 3. Drop spans completely covered by `[group_start, group_end]`.
                while let Some(s) = opt_s {
                    if s.current_end() <= group_end {
                        opt_s = span_iter.next();
                    } else {
                        break;
                    }
                }

                // 4. Trim or touch a span that starts at or before `group_end` and extends past it.
                if let Some(s) = opt_s {
                    if s.current_start < group_end {
                        let trim_len = group_end - s.current_start;
                        opt_s = Some(UnchangedSpan::new(
                            s.original_start + trim_len,
                            s.original_end(),
                            group_end,
                            right_touch,
                            s.right_seam(),
                        ));
                    } else if s.current_start == group_end {
                        opt_s = Some(s.with_left_seam(s.left_seam().merge(right_touch)));
                    }
                }
            }

            shift += total_ins as isize - (group_end - group_start) as isize;
        };

        debug_assert!(first_start <= first_end && first_end <= self.current_len);
        let mut group_start = first_start;
        let mut group_end = first_end;
        let mut total_ins = first_ins;
        let first_touch = SeamKind::from_inserted_len(first_ins);
        let mut left_touch = first_touch;
        let mut right_touch = first_touch;

        let mut step_group = |ns: usize, ne: usize, nins: usize| {
            debug_assert!(group_end <= ns && ns <= ne && ne <= self.current_len);
            let ntouch = SeamKind::from_inserted_len(nins);
            if ns == group_end {
                if ns == group_start {
                    left_touch = left_touch.merge(ntouch);
                }
                right_touch = ntouch;
                group_end = ne;
                total_ins += nins;
            } else {
                flush_group(group_start, group_end, total_ins, left_touch, right_touch);
                group_start = ns;
                group_end = ne;
                total_ins = nins;
                left_touch = ntouch;
                right_touch = ntouch;
            }
        };
        step_group(second_start, second_end, second_ins);
        iter.for_each(|(ns, ne, nins)| step_group(ns, ne, nins));
        flush_group(group_start, group_end, total_ins, left_touch, right_touch);

        if let Some(mut s) = opt_s {
            s.current_start = s.current_start.wrapping_add_signed(shift);
            out.push(s);
            for mut rem in span_iter {
                rem.current_start = rem.current_start.wrapping_add_signed(shift);
                out.push(rem);
            }
        }

        self.current_len = self.current_len.wrapping_add_signed(shift);
        self.spans = out;
    }

    /// Tight single-pass builder for the first multi-edit batch on an unedited non-empty file.
    fn record_batch_on_unedited<I>(
        &mut self,
        first: (usize, usize, usize),
        second: (usize, usize, usize),
        rest: I,
    ) where
        I: Iterator<Item = (usize, usize, usize)>,
    {
        let orig_len = self.original_len;
        let (first_start, first_end, first_ins) = first;
        debug_assert!(first_start <= first_end && first_end <= orig_len);

        let mut out = Vec::with_capacity(rest.size_hint().0.saturating_add(3));
        let mut prev_end = 0usize;
        let mut prev_seam = SeamKind::Unedited;
        let mut shift: isize = 0;

        let mut group_start = first_start;
        let mut group_end = first_end;
        let mut total_ins = first_ins;
        let first_touch = SeamKind::from_inserted_len(first_ins);
        let mut left_touch = first_touch;
        let mut right_touch = first_touch;

        let mut step_unedited = |ns: usize, ne: usize, nins: usize| {
            debug_assert!(group_end <= ns && ns <= ne && ne <= orig_len);
            let ntouch = SeamKind::from_inserted_len(nins);
            if ns == group_end {
                if ns == group_start {
                    left_touch = left_touch.merge(ntouch);
                }
                right_touch = ntouch;
                group_end = ne;
                total_ins += nins;
                return;
            }
            if prev_end < group_start {
                out.push(UnchangedSpan::new(
                    prev_end,
                    group_start,
                    prev_end.wrapping_add_signed(shift),
                    prev_seam,
                    left_touch,
                ));
            }
            shift += total_ins as isize - (group_end - group_start) as isize;
            prev_end = group_end;
            prev_seam = right_touch;
            group_start = ns;
            group_end = ne;
            total_ins = nins;
            left_touch = ntouch;
            right_touch = ntouch;
        };
        step_unedited(second.0, second.1, second.2);
        rest.for_each(|(ns, ne, nins)| step_unedited(ns, ne, nins));

        if prev_end < group_start {
            out.push(UnchangedSpan::new(
                prev_end,
                group_start,
                prev_end.wrapping_add_signed(shift),
                prev_seam,
                left_touch,
            ));
        }
        shift += total_ins as isize - (group_end - group_start) as isize;
        if group_end < orig_len {
            out.push(UnchangedSpan::new(
                group_end,
                orig_len,
                group_end.wrapping_add_signed(shift),
                right_touch,
                SeamKind::Unedited,
            ));
        }

        self.has_edits = true;
        self.min_edit_pos = Some(first_start);
        self.current_len = orig_len.wrapping_add_signed(shift);
        self.spans = out;
    }

    /// Maps a single original byte range `[orig_start, orig_end)` (`orig_start <= orig_end`) to
    /// current byte coordinates in `O(log K)` time, returning `None` if it overlaps or crosses any
    /// edited region or seam.
    #[allow(dead_code)]
    pub(crate) fn map_original_range(
        &self,
        orig_start: usize,
        orig_end: usize,
    ) -> Option<(usize, usize)> {
        if orig_start > orig_end || orig_end > self.original_len {
            return None;
        }
        if !self.has_edits {
            return Some((orig_start, orig_end));
        }
        let idx = self
            .spans
            .partition_point(|s| s.original_start <= orig_start);
        if idx == 0 {
            return None;
        }
        let s = &self.spans[idx - 1];
        if orig_end > s.original_end() {
            return None;
        }
        let cur_s = s.current_start + (orig_start - s.original_start);
        let cur_e = s.current_start + (orig_end - s.original_start);
        Some((cur_s, cur_e))
    }

    /// Maps a sorted, non-overlapping slice of items holding original byte ranges `(start, end)` in
    /// place to current byte coordinates in `O(min(K + N, N log K))` time via galloping search.
    ///
    /// On conflict with an earlier edit or seam, returns `Err(conflict_index)` identifying the
    /// first conflicting entry in `items`.
    pub(crate) fn map_original_ranges_in_place<T, F>(
        &self,
        items: &mut [T],
        mut range_mut: F,
    ) -> Result<(), usize>
    where
        F: FnMut(&mut T) -> (&mut usize, &mut usize),
    {
        if items.is_empty() {
            return Ok(());
        }
        if !self.has_edits {
            for (idx, item) in items.iter_mut().enumerate() {
                let (s, e) = range_mut(item);
                if *s > *e || *e > self.original_len {
                    return Err(idx);
                }
            }
            return Ok(());
        }
        if self.spans.is_empty() {
            return Err(0);
        }

        let spans = self.spans.as_slice();
        let len = spans.len();
        let mut cursor = 0usize;

        // Dense batch (`O(K + N)` direct two-pointer scan without galloping overhead).
        if items.len().saturating_mul(8) >= len {
            for (idx, item) in items.iter_mut().enumerate() {
                let (orig_s_ref, orig_e_ref) = range_mut(item);
                let (orig_s, orig_e) = (*orig_s_ref, *orig_e_ref);
                if orig_s > orig_e || orig_e > self.original_len {
                    return Err(idx);
                }
                if spans[cursor].original_start > orig_s {
                    if cursor == 0 {
                        return Err(idx);
                    }
                    let Some(prev) = spans[..cursor]
                        .partition_point(|s| s.original_start <= orig_s)
                        .checked_sub(1)
                    else {
                        return Err(idx);
                    };
                    cursor = prev;
                } else {
                    while cursor + 1 < len && spans[cursor + 1].original_start <= orig_s {
                        cursor += 1;
                    }
                }
                let s = &spans[cursor];
                if orig_e > s.original_end() {
                    return Err(idx);
                }
                *orig_s_ref = s.current_start + (orig_s - s.original_start);
                *orig_e_ref = s.current_start + (orig_e - s.original_start);
            }
            return Ok(());
        }

        // Sparse batch (`O(N log(K / N))` galloping search).
        for (idx, item) in items.iter_mut().enumerate() {
            let (orig_s_ref, orig_e_ref) = range_mut(item);
            let (orig_s, orig_e) = (*orig_s_ref, *orig_e_ref);
            if orig_s > orig_e || orig_e > self.original_len {
                return Err(idx);
            }
            let Some(found) = find_last_span_orig_le(spans, cursor, orig_s) else {
                return Err(idx);
            };
            cursor = found;
            let s = &spans[found];
            if orig_e > s.original_end() {
                return Err(idx);
            }
            *orig_s_ref = s.current_start + (orig_s - s.original_start);
            *orig_e_ref = s.current_start + (orig_e - s.original_start);
        }
        Ok(())
    }

    /// Maps a sorted, non-overlapping slice of original byte ranges `(orig_start, orig_end)` to
    /// current coordinates, returning `Err(conflict_index)` on overlap.
    #[allow(dead_code)]
    pub(crate) fn map_original_ranges_batch(
        &self,
        ranges: &[(usize, usize)],
    ) -> Result<Vec<(usize, usize)>, usize> {
        let mut out = ranges.to_vec();
        self.map_original_ranges_in_place(&mut out, |(s, e)| (s, e))?;
        Ok(out)
    }

    /// Maps a current syntax error / `MISSING` byte range `[cur_start, cur_end)` back to original
    /// byte coordinates in `O(log K)` time, matching `check_ast_regression`'s `edits_log` rules:
    /// - Any span entering inserted bytes or crossing an edit seam returns `None`.
    /// - Zero-width `MISSING` nodes (`cur_start == cur_end`) touching any edited boundary return
    ///   `None`.
    /// - Non-empty `ERROR` nodes (`cur_start < cur_end`) touching a pure-deletion (`Deleted`) seam
    ///   at either endpoint return `None`, while those merely abutting a non-empty insertion
    ///   (`Inserted`) map cleanly back to original coordinates.
    pub(crate) fn map_current_error_to_original(
        &self,
        cur_start: usize,
        cur_end: usize,
    ) -> Option<(usize, usize)> {
        if cur_start > cur_end || cur_end > self.current_len {
            return None;
        }
        if !self.has_edits {
            return Some((cur_start, cur_end));
        }
        let idx = self
            .spans
            .partition_point(|s| s.current_start <= cur_start);
        if idx == 0 {
            return None;
        }
        let s = &self.spans[idx - 1];
        let s_cur_end = s.current_end();
        if cur_end > s_cur_end {
            return None;
        }
        if cur_start == cur_end {
            if (cur_start == s.current_start && s.left_seam() != SeamKind::Unedited)
                || (cur_end == s_cur_end && s.right_seam() != SeamKind::Unedited)
            {
                return None;
            }
        } else if (cur_start == s.current_start && s.left_seam() == SeamKind::Deleted)
            || (cur_end == s_cur_end && s.right_seam() == SeamKind::Deleted)
        {
            return None;
        }
        let orig_start = s.original_start + (cur_start - s.current_start);
        let orig_end = s.original_start + (cur_end - s.current_start);
        Some((orig_start, orig_end))
    }
}

/// Finds the largest index `i` in `spans` with `spans[i].original_start <= orig_s`, using
/// exponential (galloping) search starting at `hint` so sequential scans are `O(1)` amortized per
/// query while sparse jumps are `O(log(K / N))`.
#[inline]
fn find_last_span_orig_le(
    spans: &[UnchangedSpan],
    hint: usize,
    orig_s: usize,
) -> Option<usize> {
    if spans[hint].original_start > orig_s {
        let idx = spans[..hint].partition_point(|s| s.original_start <= orig_s);
        return idx.checked_sub(1);
    }
    let mut lo = hint;
    let mut hi = lo + 1;
    let mut step = 1usize;
    let len = spans.len();
    while hi < len && spans[hi].original_start <= orig_s {
        lo = hi;
        hi = (hi + step).min(len);
        step <<= 1;
    }
    if hi - lo > 1 {
        lo += spans[lo + 1..hi].partition_point(|s| s.original_start <= orig_s);
    }
    Some(lo)
}
