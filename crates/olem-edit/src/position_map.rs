//! Only untouched original bytes can be mapped across edits. A deletion
//! remains visible at its boundary even after another insertion there.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SeamKind {
    Unedited,
    Inserted,
    Deleted,
}

impl SeamKind {
    fn for_edit(inserted: usize) -> Self {
        if inserted == 0 {
            Self::Deleted
        } else {
            Self::Inserted
        }
    }
}

/// Keep each span at three machine words on 64-bit targets. The two
/// boundaries occupy the low four bits of the length word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnchangedSpan {
    original_start: usize,
    current_start: usize,
    length_and_seams: u64,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<UnchangedSpan>() == 24);

impl UnchangedSpan {
    const SEAMS: [SeamKind; 3] = [SeamKind::Unedited, SeamKind::Inserted, SeamKind::Deleted];

    fn new(original: usize, current: usize, len: usize, left: SeamKind, right: SeamKind) -> Self {
        debug_assert!(len > 0 && (len as u64) <= u64::MAX >> 4);
        Self {
            original_start: original,
            current_start: current,
            length_and_seams: ((len as u64) << 4) | ((left as u64) << 2) | right as u64,
        }
    }

    pub(crate) fn len(self) -> usize {
        (self.length_and_seams >> 4) as usize
    }

    pub(crate) fn original_end(self) -> usize {
        self.original_start + self.len()
    }

    pub(crate) fn current_end(self) -> usize {
        self.current_start + self.len()
    }

    pub(crate) fn left_seam(self) -> SeamKind {
        Self::SEAMS[(self.length_and_seams >> 2 & 3) as usize]
    }

    pub(crate) fn right_seam(self) -> SeamKind {
        Self::SEAMS[(self.length_and_seams & 3) as usize]
    }

    fn shifted(mut self, delta: isize) -> Self {
        self.current_start = self.current_start.strict_add_signed(delta);
        self
    }

    // Keep the intersection with an unedited gap. A shared endpoint
    // inherits the stronger seam, so deletion wins over later insertion.
    fn clipped(self, lower: (usize, SeamKind), upper: (usize, SeamKind), shift: isize) -> Self {
        let (start, left) = (self.current_start, self.left_seam()).max(lower);
        let end = self.current_end();
        let right = match end.cmp(&upper.0) {
            std::cmp::Ordering::Less => self.right_seam(),
            std::cmp::Ordering::Equal => self.right_seam().max(upper.1),
            std::cmp::Ordering::Greater => upper.1,
        };
        Self::new(
            self.original_start + (start - self.current_start),
            start.strict_add_signed(shift),
            end.min(upper.0) - start,
            left,
            right,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PositionMap {
    spans: Vec<UnchangedSpan>,
    original_len: usize,
    current_len: usize,
    min_edit_pos: Option<usize>,
}

impl PositionMap {
    pub(crate) fn new(original_len: usize) -> Self {
        let mut map = Self {
            spans: Vec::with_capacity(usize::from(original_len > 0)),
            original_len,
            current_len: original_len,
            min_edit_pos: None,
        };
        map.reset();
        map
    }

    pub(crate) fn reset(&mut self) {
        self.spans.clear();
        if self.original_len > 0 {
            self.spans.push(UnchangedSpan::new(
                0,
                0,
                self.original_len,
                SeamKind::Unedited,
                SeamKind::Unedited,
            ));
        }
        self.current_len = self.original_len;
        self.min_edit_pos = None;
    }

    pub(crate) fn has_edits(&self) -> bool {
        self.min_edit_pos.is_some()
    }

    pub(crate) fn first_edit_current_offset(&self) -> usize {
        self.min_edit_pos.unwrap_or(0)
    }

    fn record_delta(&mut self, start: usize, delta: isize) {
        self.min_edit_pos = Some(self.min_edit_pos.map_or(start, |p| p.min(start)));
        self.current_len = self.current_len.strict_add_signed(delta);
    }

    /// Only the two outside fragments of the affected spans can survive.
    pub(crate) fn record_replace(&mut self, start: usize, end: usize, inserted: usize) {
        debug_assert!(start <= end && end <= self.current_len);
        let delta = inserted as isize - (end - start) as isize;
        let touch = SeamKind::for_edit(inserted);
        let lo = self.spans.partition_point(|s| s.current_end() < start);
        let hi = lo + self.spans[lo..].partition_point(|s| s.current_start <= end);
        let affected = &self.spans[lo..hi];
        let left = affected
            .first()
            .filter(|s| s.current_start < start)
            .map(|s| s.clipped((0, SeamKind::Unedited), (start, touch), 0));
        let right = affected
            .last()
            .filter(|s| s.current_end() > end)
            .map(|s| s.clipped((end, touch), (self.current_len, SeamKind::Unedited), 0));
        let shifted_start = lo + usize::from(left.is_some());
        self.spans.splice(lo..hi, left.into_iter().chain(right));
        if delta != 0 {
            for span in &mut self.spans[shifted_start..] {
                *span = span.shifted(delta);
            }
        }
        self.record_delta(start, delta);
    }

    /// Merge sorted edits and spans in one pass, both in pre-batch coordinates.
    /// Adjacent edits leave no original bytes between them. The leftmost edit
    /// touches the prefix and the rightmost edit touches the suffix.
    pub(crate) fn record_replacements_batch(
        &mut self,
        edits: impl IntoIterator<Item = (usize, usize, usize)>,
    ) {
        let mut edits = edits.into_iter().peekable();
        let Some((first, end, inserted)) = edits.next() else {
            return;
        };
        if edits.peek().is_none() {
            return self.record_replace(first, end, inserted);
        }
        let mut out = Vec::with_capacity(self.spans.len() + edits.size_hint().0 + 1);
        let mut spans = self.spans.iter().copied();
        let mut current = spans.next();
        let (mut cut, mut seam) = (0, SeamKind::Unedited);
        let mut shift = 0isize;
        let mut next = Some((first, end, inserted));
        while let Some((start, mut end, mut inserted)) = next {
            let mut left = SeamKind::for_edit(inserted);
            let mut right = left;
            while let Some((pos, stop, len)) = edits.next_if(|e| e.0 == end) {
                right = SeamKind::for_edit(len);
                if pos == start {
                    left = left.max(right);
                }
                end = stop;
                inserted += len;
            }
            debug_assert!(cut <= start && start <= end && end <= self.current_len);
            while let Some(span) = current {
                if span.current_start > end {
                    break;
                }
                if span.current_start < start {
                    out.push(span.clipped((cut, seam), (start, left), shift));
                }
                if span.current_end() > end {
                    break;
                }
                current = spans.next();
            }
            shift += inserted as isize - (end - start) as isize;
            cut = end;
            seam = right;
            next = edits.next();
        }
        if let Some(span) = current {
            out.push(span.clipped((cut, seam), (self.current_len, SeamKind::Unedited), shift));
        }
        out.extend(spans.map(|s| s.shifted(shift)));
        self.spans = out;
        self.record_delta(first, shift);
    }

    /// Translate sorted original ranges. Stop at the first one crossing an edit.
    pub(crate) fn map_original_ranges_in_place<T>(
        &self,
        items: &mut [T],
        mut bounds: impl FnMut(&mut T) -> (&mut usize, &mut usize),
    ) -> Result<(), usize> {
        let spans = self.spans.as_slice();
        // Dense requests walk the spans once. Sparse requests use binary search.
        let dense = items.len().saturating_mul(8) >= spans.len();
        let mut cursor = 0;
        if !self.has_edits() {
            if let Some(i) = items.iter_mut().position(|v| {
                let (s, e) = bounds(v);
                *s > *e || *e > self.original_len
            }) {
                return Err(i);
            }
            return Ok(());
        }
        if spans.is_empty() && !items.is_empty() {
            return Err(0);
        }
        for (i, item) in items.iter_mut().enumerate() {
            let (start, end) = bounds(item);
            let (lo, hi) = (*start, *end);
            if lo > hi || hi > self.original_len {
                return Err(i);
            }
            if dense && spans[cursor].original_start <= lo {
                while cursor + 1 < spans.len() && spans[cursor + 1].original_start <= lo {
                    cursor += 1;
                }
            } else {
                cursor = spans
                    .partition_point(|s| s.original_start <= lo)
                    .checked_sub(1)
                    .ok_or(i)?;
            }
            let span = spans[cursor];
            if hi > span.original_end() {
                return Err(i);
            }
            *start = span.current_start + (lo - span.original_start);
            *end = span.current_start + (hi - span.original_start);
        }
        Ok(())
    }

    /// An offset for rereading the unmodified file. Inside a replacement, use
    /// its left boundary. This approximation must never decide AST acceptance.
    pub(crate) fn original_anchor(&self, offset: usize) -> usize {
        let count = self
            .spans
            .partition_point(|span| span.current_start <= offset);
        let Some(span) = self.spans[..count].last() else {
            return 0;
        };
        span.original_start + (offset.min(span.current_end()) - span.current_start)
    }

    /// A zero-width MISSING node cannot touch any edit. A non-empty ERROR
    /// may abut an insertion but cannot touch a deletion or span an edit.
    pub(crate) fn map_current_error_to_original(
        &self,
        start: usize,
        end: usize,
    ) -> Option<(usize, usize)> {
        if start > end || end > self.current_len {
            return None;
        }
        if !self.has_edits() {
            return Some((start, end));
        }
        let index = self.spans.partition_point(|s| s.current_start <= start);
        let span = self.spans[index.checked_sub(1)?];
        let reject = if start == end {
            SeamKind::Inserted
        } else {
            SeamKind::Deleted
        };
        if end > span.current_end()
            || (start == span.current_start && span.left_seam() >= reject)
            || (end == span.current_end() && span.right_seam() >= reject)
        {
            return None;
        }
        let original = span.original_start + (start - span.current_start);
        Some((original, original + (end - start)))
    }
}

#[cfg(test)]
#[allow(dead_code)]
impl UnchangedSpan {
    pub(crate) fn original_start(self) -> usize {
        self.original_start
    }
    pub(crate) fn current_start(self) -> usize {
        self.current_start
    }
}

#[cfg(test)]
#[allow(dead_code)]
impl PositionMap {
    pub(crate) fn original_len(&self) -> usize {
        self.original_len
    }
    pub(crate) fn current_len(&self) -> usize {
        self.current_len
    }
    pub(crate) fn spans(&self) -> &[UnchangedSpan] {
        &self.spans
    }

    pub(crate) fn map_original_range(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        let mut range = (start, end);
        self.map_original_ranges_in_place(std::slice::from_mut(&mut range), |(s, e)| (s, e))
            .ok()?;
        Some(range)
    }

    pub(crate) fn map_original_ranges_batch(
        &self,
        ranges: &[(usize, usize)],
    ) -> Result<Vec<(usize, usize)>, usize> {
        let mut out = ranges.to_vec();
        self.map_original_ranges_in_place(&mut out, |(s, e)| (s, e))?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn position_map_batch_matches_sequential_on_delete_then_adjacent_insert() {
        // `record_replacements_batch` is defined to match sequential edits applied in reverse order.
        let mut seq = PositionMap::new(30);
        seq.record_replace(15, 15, 3);
        seq.record_replace(10, 15, 0);

        let mut batch = PositionMap::new(30);
        batch.record_replacements_batch([(10, 15, 0), (15, 15, 3)]);

        for offset in 0..=18 {
            assert_eq!(
                batch.map_current_error_to_original(offset, offset),
                seq.map_current_error_to_original(offset, offset),
                "point mismatch at offset {offset}"
            );
            assert_eq!(
                batch.map_current_error_to_original(offset, offset + 1),
                seq.map_current_error_to_original(offset, offset + 1),
                "range mismatch at offset {offset}"
            );
        }
    }
}
