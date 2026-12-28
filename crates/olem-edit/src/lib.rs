mod position_map;
pub mod sidecar;

use anyhow::{Context, Result};
use olem_graph::outline::{
    collect_symbol_spans_with_tree, find_import_block_span_with_tree, find_symbol_spans_with_tree,
    leading_attributed_start_byte_with_offsets, walk_preorder,
};
use olem_graph::{SymbolSpan, is_sensitive_path, ts_language};
use olem_proto::git::create_private_file;
use olem_proto::{
    ApplyRequest, ApplyResponse, AstDiagnostic, DecodedFile, EditStatus, EditedFileSummary,
    FailedFileEdit, FileEdit, GrammarId, LineEnding, TextBlock, VerifyStatus,
};
use position_map::PositionMap;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tree_sitter::{InputEdit, Point, Tree};

#[cfg(test)]
thread_local! {
    static PARSE_CALL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(not(test))]
use olem_graph::grammars::parse_tree_incremental;

#[cfg(test)]
fn parse_tree_incremental(grammar: GrammarId, text: &str, old_tree: Option<&Tree>) -> Option<Tree> {
    PARSE_CALL_COUNT.with(|c| c.set(c.get() + 1));
    olem_graph::grammars::parse_tree_incremental(grammar, text, old_tree)
}

struct Replacement<'a> {
    start: usize,
    end: usize,
    text: &'a str,
    append_lf: bool,
}

impl Replacement<'_> {
    fn inserted_len(&self) -> usize {
        self.text.len() + usize::from(self.append_lf)
    }

    fn edit_tree(&self, tree: &mut Tree, offsets: &[usize]) {
        let start = point_from_line_offsets(offsets, self.start);
        let mut end = advance_point(start, self.text);
        if self.append_lf {
            end = Point::new(end.row + 1, 0);
        }
        tree.edit(&InputEdit {
            start_byte: self.start,
            old_end_byte: self.end,
            new_end_byte: self.start + self.inserted_len(),
            start_position: start,
            old_end_position: point_from_line_offsets(offsets, self.end),
            new_end_position: end,
        });
    }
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

struct StagedSyntax {
    grammar: GrammarId,
    grammar_supported: bool,
    baseline_parsed: bool,
    baseline: Option<Tree>,
    current: Option<Tree>,
    dirty: bool,
}

impl StagedSyntax {
    fn new(grammar: GrammarId) -> Self {
        let grammar_supported = ts_language(grammar).is_some();
        Self {
            grammar,
            grammar_supported,
            baseline_parsed: false,
            baseline: None,
            current: None,
            dirty: true,
        }
    }

    fn refresh(&mut self, text: &str) {
        if self.dirty {
            self.current = parse_tree_incremental(self.grammar, text, self.current.as_ref());
            self.dirty = false;
        }
    }

    fn ensure_baseline(&mut self, original_text: &str) {
        if !self.baseline_parsed {
            self.baseline = parse_tree_incremental(self.grammar, original_text, None);
            self.baseline_parsed = true;
        }
    }

    fn reset_to_baseline(&mut self, original_text: &str) {
        self.ensure_baseline(original_text);
        self.current = self.baseline.clone();
        self.dirty = false;
    }
}

impl StagedFile {
    fn line_bounds_to_byte_range(&self, s: Option<usize>, e: Option<usize>) -> (usize, usize) {
        line_bounds_to_byte_range_indexed(&self.line_offsets, self.current_text.len(), s, e)
    }
    fn original_line_range(&self, first: usize, last: usize) -> (usize, usize) {
        let start = self.original_line_offsets[first - 1];
        let end = self
            .original_line_offsets
            .get(last)
            .copied()
            .unwrap_or(self.decoded.text.len());
        (start, end)
    }
    fn original_line_count(&self) -> usize {
        line_count_from_offsets(&self.original_line_offsets, self.decoded.text.len())
    }
    fn byte_offset_to_line(&self, offset: usize) -> usize {
        byte_offset_to_line_indexed(&self.line_offsets, self.current_text.len(), offset)
    }

    fn replace_range(&mut self, start: usize, end: usize, replacement: &str) {
        if let Some(tree) = self.syntax.current.as_mut() {
            Replacement {
                start,
                end,
                text: replacement,
                append_lf: false,
            }
            .edit_tree(tree, &self.line_offsets);
        }
        if self.track_position_map {
            self.position_map
                .record_replace(start, end, replacement.len());
        }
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
            let inserted_len = edit.inserted_len();
            size = size - deleted_len + inserted_len;
            changed_bytes = changed_bytes
                .saturating_add(deleted_len)
                .saturating_add(inserted_len);
        }
        if self.track_position_map {
            self.position_map.record_replacements_batch(
                edits
                    .clone()
                    .map(|edit| (edit.start, edit.end, edit.inserted_len())),
            );
        }
        if edits.len() > 256 || changed_bytes >= orig_len / 2 {
            self.syntax.current = None;
        } else if let Some(tree) = self.syntax.current.as_mut() {
            for edit in edits.clone().rev() {
                edit.edit_tree(tree, &self.line_offsets);
            }
        }

        let mut rebuilt = String::with_capacity(size);
        let mut cursor = 0;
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
        rebuild_line_offsets_in_place(&mut self.line_offsets, &rebuilt);
        self.current_text = rebuilt;
        self.syntax.dirty = true;
    }

    fn symbols(&mut self) -> Vec<SymbolSpan> {
        self.syntax.refresh(&self.current_text);
        match &self.syntax.current {
            Some(tree) => collect_symbol_spans_with_tree(self.grammar, &self.current_text, tree),
            None => olem_graph::collect_symbol_spans(self.grammar, &self.current_text),
        }
    }

    fn import_span(&mut self) -> Option<SymbolSpan> {
        self.syntax.refresh(&self.current_text);
        let tree = self.syntax.current.as_ref()?;
        find_import_block_span_with_tree(self.grammar, &self.current_text, tree)
    }
}

#[inline]
fn build_line_offsets(text: &str) -> Vec<usize> {
    let mut out = Vec::with_capacity((text.len() / 24).clamp(1, 65_536));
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

impl TxCommitMeta {
    /// Use the same receipt for the journal and the live operation registry.
    pub fn into_receipt(
        self,
        root: &Path,
        response: &ApplyResponse,
        hashes: &BTreeMap<String, String>,
        verify_requested: bool,
    ) -> TxCommittedReceipt {
        let in_progress = verify_requested && response.edit_status == EditStatus::Committed;
        TxCommittedReceipt {
            op_id: self.op_id,
            worktree_root: root.to_owned(),
            edits_fingerprint: self.edits_fingerprint,
            post_apply_hashes: hashes.clone(),
            in_progress,
            active_verify_instance: if in_progress {
                self.active_verify_instance
            } else {
                String::new()
            },
            active_verify_pid: if in_progress {
                self.active_verify_pid
            } else {
                0
            },
            response: response.clone(),
            updated_at_secs: self.updated_at_secs,
        }
    }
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

fn read_journal_len(reader: &mut impl Read, hash: &mut blake3::Hasher) -> Result<u64> {
    let mut bytes = [0; 4];
    reader
        .read_exact(&mut bytes)
        .context("truncated binary journal length")?;
    hash.update(&bytes);
    Ok(u32::from_le_bytes(bytes) as u64)
}

fn read_journal_block(
    reader: &mut impl Read,
    hash: &mut blake3::Hasher,
    destination: Option<&mut Vec<u8>>,
    label: &str,
) -> Result<()> {
    let len = read_journal_len(reader, hash)?;
    let mut block = reader.take(len);
    if let Some(bytes) = destination {
        // Grow with actual input, never reserve an unverified length from disk.
        bytes.clear();
        block.read_to_end(bytes)?;
        hash.update(bytes);
    } else {
        hash.update_reader(&mut block)?;
    }
    anyhow::ensure!(block.limit() == 0, "truncated binary journal {label}");
    Ok(())
}

/// Verify the exact bytes that will be restored. Receipt scans stream each
/// original file through the same checksum without retaining the payload.
fn decode_journal(mut reader: impl Read, load_originals: bool) -> Result<(TxJournal, bool)> {
    let mut prefix = Vec::with_capacity(40);
    reader.by_ref().take(40).read_to_end(&mut prefix)?;
    if !prefix.starts_with(JOURNAL_BIN_MAGIC) {
        reader.read_to_end(&mut prefix)?;
        return Ok((serde_json::from_slice(&prefix)?, false));
    }
    anyhow::ensure!(prefix.len() == 40, "truncated binary journal checksum");
    let mut hash = blake3::Hasher::new();
    let mut header = Vec::new();
    read_journal_block(&mut reader, &mut hash, Some(&mut header), "header")?;
    let mut journal: TxJournal =
        serde_json::from_slice(&header).context("invalid binary journal header")?;
    anyhow::ensure!(
        read_journal_len(&mut reader, &mut hash)? == journal.entries.len() as u64,
        "binary journal payload count mismatch"
    );
    for entry in &mut journal.entries {
        read_journal_block(
            &mut reader,
            &mut hash,
            load_originals.then_some(&mut entry.original_bytes),
            "payload",
        )?;
    }
    anyhow::ensure!(
        reader.read(&mut [0u8; 1])? == 0,
        "unexpected trailing bytes in binary journal"
    );
    anyhow::ensure!(
        hash.finalize().as_bytes() == &prefix[8..],
        "corrupt binary journal checksum mismatch"
    );
    Ok((journal, true))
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
    original: TxJournalEntry,
    new_bytes: Vec<u8>,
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
            failed_files: failed,
            ast_diagnostics: diags,
            ..ApplyResponse::aborted(op_id, verify, status, err)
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
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => anyhow::bail!(
            "failed to read transaction journal '{}': {err}",
            path.display()
        ),
    };
    let (journal, _) = decode_journal(BufReader::new(file), false).map_err(|err| {
        anyhow::anyhow!(
            "failed to decode transaction journal '{}': {err:#}",
            path.display()
        )
    })?;
    Ok(Some(journal))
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

type SidecarRequest = std::cell::OnceCell<Result<(sidecar::SidecarConfig, std::time::Instant)>>;

impl StagedFile {
    fn stage(
        root: &Path,
        rel_path: &str,
        abs_path: PathBuf,
        mut edits: &[&FileEdit],
        sidecar: &SidecarRequest,
    ) -> Result<Self> {
        let create = match edits[0] {
            FileEdit::CreateFile { overwrite, .. } => Some(*overwrite),
            _ => None,
        };
        let existed_before = abs_path
            .try_exists()
            .with_context(|| format!("cannot inspect '{rel_path}'"))?;
        anyhow::ensure!(
            existed_before || create.is_some(),
            "target file '{rel_path}' does not exist"
        );
        let (original_bytes, original_mode, decoded, original_hash) = if existed_before {
            anyhow::ensure!(
                create != Some(false),
                "target file '{rel_path}' already exists (set overwrite=true to replace)"
            );
            let (bytes, meta) = olem_proto::read_regular_file_with_metadata(&abs_path)
                .with_context(|| format!("failed to read '{rel_path}'"))?;
            let decoded = DecodedFile::from_bytes(&bytes);
            anyhow::ensure!(
                !decoded.had_decode_errors,
                "refusing lossy edit on binary or non-roundtrip-decodable file '{rel_path}'"
            );
            let hash = blake3::hash(&bytes).to_hex().to_string();
            (bytes, get_unix_mode(&meta.permissions()), decoded, hash)
        } else {
            (Vec::new(), 0o644, DecodedFile::empty_utf8(), String::new())
        };
        validate_file_edit_revisions(
            rel_path,
            existed_before,
            &original_hash,
            &decoded.text,
            edits,
        )?;

        let current_text = decoded.text.clone();
        let original_line_offsets = build_line_offsets(&current_text);
        let grammar = GrammarId::from_path(&abs_path);
        let syntax = StagedSyntax::new(grammar);
        let needs_ast_gate =
            syntax.grammar_supported || matches!(grammar, GrammarId::Vue | GrammarId::Svelte);
        let mut file = Self {
            rel_path: rel_path.into(),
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
            position_map: PositionMap::new(current_text.len()),
            current_text,
            track_position_map: true,
        };
        while let Some(&edit) = edits.first() {
            let count = if matches!(edit, FileEdit::ReplaceLines { .. }) {
                edits
                    .iter()
                    .take_while(|e| matches!(e, FileEdit::ReplaceLines { .. }))
                    .count()
            } else {
                1
            };
            let (batch, rest) = edits.split_at(count);
            file.track_position_map = needs_ast_gate || !rest.is_empty();
            match edit {
                FileEdit::ReplaceLines { .. } => {
                    apply_line_replacements_batch(&mut file, batch, false)?;
                }
                FileEdit::ReplaceSymbolBody {
                    symbol,
                    replacement,
                    ..
                } => {
                    apply_symbol_replacement(&mut file, symbol, replacement)?;
                }
                FileEdit::InsertBeforeSymbol { symbol, insert, .. }
                | FileEdit::InsertAfterSymbol { symbol, insert, .. } => {
                    let before = matches!(edit, FileEdit::InsertBeforeSymbol { .. });
                    apply_symbol_insert(&mut file, symbol, insert, before)?;
                }
                FileEdit::ReplaceBlocks { blocks, .. } => {
                    apply_block_replacements(&mut file, blocks)?
                }
                FileEdit::CreateFile {
                    create, overwrite, ..
                } => {
                    anyhow::ensure!(
                        *overwrite || !(existed_before || file.position_map.has_edits()),
                        "target file '{rel_path}' already exists (set overwrite=true to replace)"
                    );
                    if !existed_before
                        && (create.contains("\r\n")
                            || Path::new(rel_path)
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|ext| {
                                    ext.eq_ignore_ascii_case("bat")
                                        || ext.eq_ignore_ascii_case("cmd")
                                }))
                    {
                        file.decoded.line_ending = LineEnding::CrLf;
                    }
                    file.replace_range(0, file.current_text.len(), &normalize_lf(create));
                }
                FileEdit::FastApplyDraft { draft, .. } => {
                    // Start the shared deadline only when the first draft actually runs.
                    let (cfg, deadline) = sidecar
                        .get_or_init(|| {
                            let cfg = sidecar::SidecarConfig::from_env_or_repo(root).context(
                                "fast_apply_draft unavailable: no inference sidecar configured",
                            )?;
                            let deadline = sidecar::compute_request_deadline(&cfg)
                                .context("fast_apply_draft sidecar merge failed")?;
                            Ok((cfg, deadline))
                        })
                        .as_ref()
                        .map_err(|error| anyhow::anyhow!("{error:#}"))?;
                    let merged = sidecar::merge_fast_apply_draft_with_deadline(
                        cfg,
                        rel_path,
                        &file.current_text,
                        draft,
                        *deadline,
                    )
                    .context("fast_apply_draft sidecar merge failed")?;
                    file.replace_range(0, file.current_text.len(), &normalize_lf(&merged));
                }
            }
            edits = rest;
        }
        Ok(file)
    }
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
    let mut failed_files = Vec::new();
    let ignore = olem_proto::load_workspace_ignore_config(&canon_root);
    let mut groups = Vec::<(&String, PathBuf, Vec<&FileEdit>)>::new();
    let mut group_by_path = std::collections::HashMap::new();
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
        // Resolve each spelling before grouping. For a symlink, link/..
        // refers to the parent of the link's destination.
        let abs_path = match resolve_edit_target(&canon_root, rel_path, &ignore) {
            Ok(path) => path,
            Err(error) => {
                failed_files.push(FailedFileEdit {
                    path: rel_path.clone(),
                    error: format!("{error:#}"),
                    ast_diagnostic: None,
                });
                continue;
            }
        };
        #[cfg(not(windows))]
        let key = abs_path.clone();
        #[cfg(windows)]
        let key = PathBuf::from(abs_path.as_os_str().to_ascii_lowercase());
        let index = group_by_path.entry(key).or_insert_with(|| {
            groups.push((rel_path, abs_path, Vec::new()));
            groups.len() - 1
        });
        groups[*index].2.push(edit);
    }

    let mut prepared_owned = Vec::with_capacity(groups.len());
    let sidecar = SidecarRequest::new();
    for (rel_path, abs_path, file_edits) in groups {
        let failure = |error| FailedFileEdit {
            path: rel_path.clone(),
            error,
            ast_diagnostic: None,
        };
        let mut staged_file =
            match StagedFile::stage(&canon_root, rel_path, abs_path, &file_edits, &sidecar) {
                Ok(file) => file,
                Err(error) => {
                    failed_files.push(failure(format!("{error:#}")));
                    continue;
                }
            };
        let mut snap_notes = Vec::new();
        let mut ast_diag = check_ast_regression(&mut staged_file);
        if ast_diag.is_some()
            && file_edits
                .iter()
                .all(|edit| matches!(edit, FileEdit::ReplaceLines { .. }))
            && let Ok(notes) = apply_line_replacements_batch(&mut staged_file, &file_edits, true)
            && !notes.is_empty()
            && check_ast_regression(&mut staged_file).is_none()
        {
            snap_notes = notes;
            ast_diag = None;
        }
        if let Some(diag) = ast_diag {
            failed_files.push(FailedFileEdit {
                path: rel_path.clone(),
                error: ast_failure_message(&diag, &file_edits),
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
                failed_files.push(failure(format!(
                    "encoding check failed for '{rel_path}': {err}"
                )));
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
        prepared_owned.push(PreparedFile {
            original: TxJournalEntry {
                rel_path: staged_file.rel_path,
                abs_path: staged_file.abs_path,
                existed_before: staged_file.existed_before,
                original_mode: staged_file.original_mode,
                original_hash: staged_file.original_hash,
                original_bytes: staged_file.original_bytes,
                target_new_hash: new_hash,
                created_dirs: Vec::new(),
            },
            new_bytes,
            summary,
        });
    }

    let all_ast_diagnostics = failed_files
        .iter()
        .filter_map(|file| file.ast_diagnostic.clone())
        .collect();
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
            "AST syntax gate rejected edit; 0 files modified on disk.".into(),
            all_ast_diagnostics,
            failed_files,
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
        files,
        mut failed_files,
        ast_diagnostics: all_ast_diagnostics,
    } = match prepared.staged {
        Ok(s) => s,
        Err(outcome) => return Ok(outcome),
    };
    let mut journal_entries = Vec::with_capacity(files.len());
    let mut contents = Vec::with_capacity(files.len());
    let mut summaries = Vec::with_capacity(files.len());
    let mut post_apply_hashes = BTreeMap::new();
    for PreparedFile {
        original: mut file,
        new_bytes,
        summary,
    } in files
    {
        if let Err(err) = validate_prepared_file(&canon_root, &file) {
            let error = format!("{err:#}");
            failed_files.push(FailedFileEdit {
                path: file.rel_path,
                error: error.clone(),
                ast_diagnostic: None,
            });
            return Ok(aborted_outcome(
                request_id,
                verify_requested,
                EditStatus::AbortedConflict,
                error,
                all_ast_diagnostics,
                failed_files,
            ));
        }
        if !file.existed_before {
            for dir in file.abs_path.ancestors().skip(1) {
                if dir == canon_root
                    || dir
                        .try_exists()
                        .with_context(|| format!("checking parent of '{}'", file.rel_path))?
                {
                    break;
                }
                file.created_dirs.push(dir.to_owned());
            }
        }
        post_apply_hashes.insert(file.rel_path.clone(), file.target_new_hash.clone());
        journal_entries.push(file);
        contents.push(new_bytes);
        summaries.push(summary);
    }

    let partial = !failed_files.is_empty();
    let committed_n = summaries.len();
    let total = committed_n + failed_files.len();
    let final_response = ApplyResponse {
        op_id: commit_meta.map(|m| m.op_id.clone()).or_else(|| request_id.clone()),
        edit_status: if partial { EditStatus::PartiallyCommitted } else { EditStatus::Committed },
        verify_status: if partial && verify_requested { VerifyStatus::SkippedPartialCommit } else { VerifyStatus::NotRequested },
        files: summaries,
        failed_files,
        ast_diagnostics: all_ast_diagnostics,
        error: partial.then(|| format!("partially committed {committed_n}/{total} file(s); fix failed_files only (do NOT re-apply committed files)")),
        verify_report: None,
    };

    let tx_id = olem_proto::next_unique_id("tx");
    let journal_path = if let Some(dir) = tx_dir {
        fs::create_dir_all(dir)?;
        let jpath = commit_meta.map_or_else(
            || dir.join(format!("{tx_id}.journal")),
            |meta| prepared_journal_path_for_op(dir, &meta.op_id),
        );
        let committed_target =
            commit_meta.map(|meta| committed_journal_path_for_op(dir, &meta.op_id));
        let receipt = commit_meta.cloned().map(|meta| {
            meta.into_receipt(
                &canon_root,
                &final_response,
                &post_apply_hashes,
                verify_requested,
            )
        });
        let journal = TxJournal {
            tx_id: tx_id.clone(),
            op_id: final_response.op_id.clone(),
            state: commit_meta.is_none().then(|| "prepared".into()),
            worktree_root: canon_root.clone(),
            entries: journal_entries,
            receipt,
        };
        let prep_tmp = dir.join(format!(".preparing-{tx_id}.tmp"));
        let mut jf = create_private_file(&prep_tmp)
            .with_context(|| format!("tx_id={tx_id} stage=prepare journal={}", jpath.display()))?;
        let stage_res = (|| -> Result<()> {
            write_journal_binary(&mut jf, &journal)?;
            sync_temp_file_ordered(&jf)?;
            drop(jf);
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

    let rollback = |entries: &[TxJournalEntry]| {
        let mut outcome = rollback_journal_entries(&canon_root, entries);
        if outcome.errors.is_empty()
            && let Some((dir, path, _)) = &journal_path
        {
            if let Err(err) = olem_proto::remove_file_with_windows_retry(path) {
                outcome.errors.push(format!(
                    "failed to remove prepared journal '{}': {err}",
                    path.display()
                ));
            } else if let Err(err) = sync_dir_checked(dir) {
                outcome.errors.push(format!(
                    "failed to sync journal directory '{}': {err:#}",
                    dir.display()
                ));
            }
        }
        outcome
    };

    let mut parent_dirs = BTreeSet::<PathBuf>::new();
    for (idx, (file, bytes)) in journal_entries.iter().zip(contents).enumerate() {
        let write = publish_file(file, &bytes, || validate_prepared_file(&canon_root, file));
        if let Err(err) = write {
            if !file.existed_before {
                for dir in &file.created_dirs {
                    match fs::remove_dir(dir) {
                        Ok(()) => {}
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                            ) => {}
                        Err(e) => {
                            olem_proto::log_daemon_event(
                                "warn",
                                "apply_dir_cleanup",
                                &format!("path={} error={e}", dir.display()),
                            );
                        }
                    }
                }
            }
            let rb = rollback(&journal_entries[..idx]);
            let mut msg = format!(
                "atomic commit aborted on '{}' tx_id={tx_id} stage=publish completed={idx}: {err:#}",
                file.rel_path
            );
            if !rb.warnings.is_empty() {
                msg.push_str(&format!(" | rollback warnings: {}", rb.warnings.join("; ")));
            }
            if !rb.errors.is_empty() {
                anyhow::bail!(
                    "{msg} | CRITICAL rollback/journal persistence failure: {}",
                    rb.errors.join("; ")
                );
            }
            return Ok(aborted_outcome(
                request_id,
                verify_requested,
                EditStatus::AbortedConflict,
                msg,
                vec![],
                final_response.failed_files,
            ));
        }
        // Persist both the file and any newly created directory entries, children first.
        parent_dirs.extend(file.abs_path.parent().map(Path::to_path_buf));
        parent_dirs.extend(
            file.created_dirs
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
            let rb = rollback(&journal_entries);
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
        let (mut journal, is_binary) = match fs::File::open(&path)
            .map_err(anyhow::Error::from)
            .and_then(|file| decode_journal(BufReader::new(file), true))
        {
            Ok(pair) => pair,
            Err(e) => {
                let msg = if e.downcast_ref::<std::io::Error>().is_some() {
                    format!("failed to read journal '{}': {e:#}", path.display())
                } else {
                    format!("corrupt journal '{}': {e:#}", path.display())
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
            let canon = match fs::canonicalize(root) {
                Ok(canon) => canon,
                Err(err) => {
                    errors.push(format!(
                        "stage=recover cannot resolve workspace for '{}': {err}",
                        path.display()
                    ));
                    continue;
                }
            };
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

fn resolve_edit_target(
    root: &Path,
    rel_path: &str,
    ignore: &olem_proto::WorkspaceIgnoreConfig,
) -> Result<PathBuf> {
    anyhow::ensure!(
        !matches!(
            rel_path.rsplit(std::path::is_separator).next(),
            Some("" | "." | "..")
        ),
        "edit path '{rel_path}' must name a file"
    );
    // Follow-up edits can target a file being created by the same request.
    // Staging checks that the first edit for a missing file is a create.
    let abs_path = resolve_target_path(root, rel_path, true)?;
    anyhow::ensure!(
        !is_sensitive_path(&abs_path),
        "refusing to edit sensitive credential file '{rel_path}'"
    );
    if let Some(dir) = olem_proto::protected_edit_ancestor_dir(root, &abs_path, Some(ignore)) {
        anyhow::bail!(
            "refusing to edit file '{rel_path}' inside ignored/non-source directory '{dir}'"
        );
    }
    Ok(abs_path)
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
    let symbols = file.symbols();
    let overlapping = symbols
        .iter()
        .filter(|s| s.kind != "impl" && s.start_line <= end_line && s.end_line >= start_line);
    // A declaration absent from the original text is necessarily new. Avoid
    // parsing the old file when that accounts for the complete preview.
    let body = |s: &SymbolSpan| &file.current_text[s.start_byte..s.end_byte];
    let hits = overlapping.clone().take(8);
    if hits.clone().all(|s| !file.decoded.text.contains(body(s))) {
        return (vec![range], hits.map(symbol_location).collect());
    }
    let old_symbols = match &file.syntax.baseline {
        Some(tree) => collect_symbol_spans_with_tree(file.grammar, &file.decoded.text, tree),
        None => olem_graph::collect_symbol_spans(file.grammar, &file.decoded.text),
    };
    let previous: std::collections::HashSet<_> = old_symbols
        .iter()
        .filter(|s| s.kind != "impl")
        .map(|s| {
            (
                s.qualified_name.as_str(),
                &file.decoded.text[s.start_byte..s.end_byte],
            )
        })
        .collect();
    let mut syms: Vec<_> = overlapping
        .filter(|s| !previous.contains(&(s.qualified_name.as_str(), body(s))))
        .take(8)
        .map(symbol_location)
        .collect();
    if syms.is_empty() {
        syms = hits.map(symbol_location).collect();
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

fn symbol_location(span: &SymbolSpan) -> String {
    format!(
        "{} (L{}-L{})",
        span.qualified_name, span.start_line, span.end_line
    )
}

fn format_symbol_not_found_err(file: &mut StagedFile, symbol: &str) -> String {
    let available: Vec<String> = file
        .symbols()
        .iter()
        .take(12)
        .map(symbol_location)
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
    file.syntax.refresh(&file.current_text);
    let spans = match &file.syntax.current {
        Some(tree) => find_symbol_spans_with_tree(file.grammar, &file.current_text, tree, symbol),
        None => olem_graph::find_symbol_spans(file.grammar, &file.current_text, symbol),
    };
    if spans.is_empty() {
        anyhow::bail!("{}", format_symbol_not_found_err(file, symbol));
    }
    if spans.len() > 1 {
        let desc: Vec<String> = spans.iter().map(symbol_location).collect();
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

fn collect_block_hits(
    file: &StagedFile,
    idx: usize,
    block: &TextBlock,
    target: &str,
    mut hits: impl Iterator<Item = (usize, usize)>,
    tolerant: bool,
) -> Result<Option<BlockMatches>> {
    // Ambiguity diagnostics need an exact count but only the first 12 locations.
    let ranges: Vec<_> = if block.replace_all {
        hits.by_ref().collect()
    } else {
        hits.by_ref().take(12).collect()
    };
    if ranges.is_empty() {
        return Ok(None);
    }
    if !block.replace_all && ranges.len() > 1 {
        let total = ranges.len() + hits.count();
        let kind = if tolerant {
            "whitespace-tolerant match"
        } else {
            "target"
        };
        let mut locations = ranges
            .iter()
            .map(|&(s, _)| format!("L{}", file.byte_offset_to_line(s)))
            .collect::<Vec<_>>()
            .join(", ");
        if total > ranges.len() {
            locations.push_str(", ...");
        }
        anyhow::bail!(
            "ambiguous {kind} in '{}' (block #{idx}): matched {total} occurrences at [{locations}]. Provide more context, line bounds, or replace_all=true{}",
            file.rel_path,
            format_block_failure_context(
                &file.current_text,
                &file.line_offsets,
                target,
                block.start_line
            )
        );
    }
    Ok(Some(BlockMatches { ranges, tolerant }))
}

fn resolve_block_spans(
    file: &StagedFile,
    idx: usize,
    block: &TextBlock,
    target: &str,
) -> Result<BlockMatches> {
    const MAX_DRIFT_LINES: usize = 50;
    let (start, end) = file.line_bounds_to_byte_range(block.start_line, block.end_line);
    let exact = |start: usize, end: usize| {
        file.current_text[start..end]
            .match_indices(target)
            .map(move |(offset, _)| (start + offset, start + offset + target.len()))
    };
    let tolerant = |lo, hi| {
        find_whitespace_tolerant_matches(&file.current_text, &file.line_offsets, target, lo, hi)
    };
    if let Some(matches) = collect_block_hits(file, idx, block, target, exact(start, end), false)? {
        return Ok(matches);
    }
    if let Some(matches) = collect_block_hits(
        file,
        idx,
        block,
        target,
        tolerant(block.start_line, block.end_line),
        true,
    )? {
        return Ok(matches);
    }
    if block.start_line.is_some() || block.end_line.is_some() {
        let hint_line = block.start_line.or(block.end_line).unwrap_or(1);
        let unique_nearby = |hits: &mut dyn Iterator<Item = (usize, usize)>, tolerant| {
            let first = hits.next()?;
            (hits.next().is_none()
                && file.byte_offset_to_line(first.0).abs_diff(hint_line) <= MAX_DRIFT_LINES)
                .then(|| BlockMatches {
                    ranges: vec![first],
                    tolerant,
                })
        };
        if let Some(matches) = unique_nearby(&mut exact(0, file.current_text.len()), false)
            .or_else(|| unique_nearby(&mut tolerant(None, None), true))
        {
            return Ok(matches);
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

fn try_batch_exact_blocks(file: &mut StagedFile, blocks: &[TextBlock]) -> bool {
    // A single edit per line keeps the other exact matches and their line
    // bounds intact. Let the sequential path handle all other cases, including
    // errors, so it can report the first failing block in request order.
    if blocks.len() < 2
        || blocks.iter().any(|b| {
            b.validate().is_err() || b.target.contains('\n') || b.replacement.contains('\n')
        })
    {
        return false;
    }
    let matcher = olem_proto::aho_corasick::MultiPatternMatcher::new(
        blocks.iter().map(|b| b.target.as_bytes()),
    );
    let mut seen = vec![false; blocks.len()];
    let mut edits = Vec::with_capacity(blocks.len());
    let mut last_line = 0;
    let mut independent = true;
    let mut updated = String::new();
    matcher.find_all(file.current_text.as_bytes(), |idx, start, end| {
        if !independent {
            return;
        }
        let block = &blocks[idx];
        let line = file.byte_offset_to_line(start);
        if block.start_line.is_some_and(|lo| line < lo)
            || block.end_line.is_some_and(|hi| line > hi)
        {
            return;
        }
        // Matches arrive in end-offset order. Keep at most one hit per
        // block, even for replace_all, until we know the batch is safe.
        if line == last_line || seen[idx] {
            independent = false;
            return;
        }
        seen[idx] = true;
        last_line = line;
        // A later target can appear inside the replacement or across either
        // boundary, including the join left by a deletion.
        let (lo, hi) = file.line_bounds_to_byte_range(Some(line), Some(line));
        updated.clear();
        updated.push_str(&file.current_text[lo..start]);
        updated.push_str(&block.replacement);
        updated.push_str(&file.current_text[end..hi]);
        matcher.find_all(updated.as_bytes(), |other, _, _| {
            if other > idx {
                independent = false;
            }
        });
        edits.push((start, end, idx));
    });
    if !independent || edits.len() != blocks.len() {
        return false;
    }
    file.replace_ranges_batch(edits.iter().map(|&(start, end, idx)| Replacement {
        start,
        end,
        text: &blocks[idx].replacement,
        append_lf: false,
    }));
    true
}

fn apply_block_replacements(file: &mut StagedFile, blocks: &[TextBlock]) -> Result<()> {
    anyhow::ensure!(
        !blocks.is_empty(),
        "empty blocks list for '{}'",
        file.rel_path
    );
    if try_batch_exact_blocks(file, blocks) {
        return Ok(());
    }
    for (idx, block) in blocks.iter().enumerate() {
        block
            .validate()
            .map_err(|reason| anyhow::anyhow!("{} blocks[{idx}] {reason}", file.rel_path))?;
        let target = normalize_lf(&block.target);
        let replacement = normalize_lf(&block.replacement);
        let hits = resolve_block_spans(file, idx, block, &target)?;
        // Tolerant matches span entire lines. Preserve the terminator unless replacement supplies one.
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
                    let missing = file_edits
                        .iter()
                        .filter_map(|edit| match edit {
                            FileEdit::ReplaceLines {
                                start_line,
                                end_line,
                                rev,
                                ..
                            } if rev.as_deref().is_none_or(|rev| rev.trim().is_empty()) => {
                                Some(format!("L{start_line}-{end_line}"))
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    anyhow::bail!(
                        "line-range edit needs \"rev\" on every range. Missing on {}. Use the revision from the === Slice … rev=xxxxxx === header for each edit or re-read \"{rel_path}:{start_line}-{end_line}\". Alternatively use {{path,target,replacement}}",
                        missing.join(", ")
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

fn apply_line_replacements_batch(
    file: &mut StagedFile,
    edits: &[&FileEdit],
    extend_closers: bool,
) -> Result<Vec<String>> {
    let (path, line_count) = (&file.rel_path, file.original_line_count());
    let mut batch = Vec::with_capacity(edits.len());
    let mut notes = Vec::new();
    for edit in edits {
        let FileEdit::ReplaceLines {
            start_line,
            end_line,
            replacement,
            ..
        } = edit
        else {
            unreachable!("only consecutive line edits are batched")
        };
        let mut end = *end_line;
        anyhow::ensure!(
            *start_line >= 1 && *start_line <= end && end <= line_count,
            "line range L{start_line}-L{end} is out of range for '{path}' ({line_count} lines)"
        );
        let text = normalize_lf(replacement);
        if extend_closers && end < line_count {
            let last = text
                .trim_end_matches('\n')
                .rsplit('\n')
                .next()
                .unwrap()
                .trim_end();
            let (s, e) = file.original_line_range(end + 1, end + 1);
            let next = file.decoded.text[s..e].trim_end();
            if last == next && SNAP_CLOSERS.contains(&last.trim()) {
                notes.push(format!("end_line auto-extended L{start_line}-L{end} -> L{start_line}-L{}: replacement already ends with the closing `{}` found at L{}", end + 1, last.trim(), end + 1));
                end += 1;
            }
        }
        let (old_s, old_e) = file.original_line_range(*start_line, end);
        let append_lf = !text.is_empty()
            && !text.ends_with('\n')
            && file.decoded.text[old_s..old_e].ends_with('\n');
        batch.push((old_s, old_e, text, append_lf));
    }
    if extend_closers {
        if notes.is_empty() {
            return Ok(notes);
        }
        file.current_text.clone_from(&file.decoded.text);
        file.line_offsets.clone_from(&file.original_line_offsets);
        file.position_map.reset();
        file.syntax.reset_to_baseline(&file.decoded.text);
    }
    batch.sort_unstable_by_key(|(s, e, ..)| (*s, *e));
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
        let (start, end, ..) = batch[conflict_idx];
        let first = file
            .original_line_offsets
            .partition_point(|&offset| offset <= start);
        let last = file
            .original_line_offsets
            .partition_point(|&offset| offset < end);
        anyhow::bail!(
            "{path} L{first}-L{last} overlaps an earlier edit in this request; combine the overlapping edits or re-read the file"
        );
    }
    file.replace_ranges_batch(
        batch
            .iter()
            .map(|&(start, end, ref text, append_lf)| Replacement {
                start,
                end,
                text,
                append_lf,
            }),
    );
    Ok(notes)
}

fn find_whitespace_tolerant_matches<'a>(
    text: &'a str,
    line_offsets: &'a [usize],
    target: &'a str,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> impl Iterator<Item = (usize, usize)> + 'a {
    let first = start_line.unwrap_or(1).saturating_sub(1);
    let total = line_count_from_offsets(line_offsets, text.len());
    let limit = end_line.unwrap_or(total).min(total);
    let available = limit.saturating_sub(first);
    // One extra line suffices to tell that a target cannot fit this window.
    let pattern: Vec<_> = target.lines().take(available + 1).map(str::trim).collect();
    let limit = if pattern.len() > available {
        first
    } else {
        limit
    };
    let mut prefix = vec![0; pattern.len()];
    let advance = |pattern: &[&str], mut matched: usize, line: &str, prefix: &[usize]| {
        while matched > 0 && pattern[matched] != line {
            matched = prefix[matched - 1];
        }
        matched + usize::from(pattern[matched] == line)
    };
    for index in 1..pattern.len() {
        prefix[index] = advance(&pattern, prefix[index - 1], pattern[index], &prefix);
    }
    let mut matched = 0;
    (first..limit).filter_map(move |index| {
        let end = line_offsets.get(index + 1).copied().unwrap_or(text.len());
        matched = advance(
            &pattern,
            matched,
            text[line_offsets[index]..end].trim(),
            &prefix,
        );
        if matched == pattern.len() {
            let start = line_offsets[index + 1 - matched];
            matched = 0;
            Some((start, end))
        } else {
            None
        }
    })
}

fn ast_failure_message(diag: &AstDiagnostic, edits: &[&FileEdit]) -> String {
    let location = format!(
        "AST syntax gate rejected '{}' at staged L{}:{} ({})",
        diag.path, diag.line, diag.column, diag.kind
    );
    match diag.kind.as_str() {
        "PARSER_ERROR" => {
            return format!("{location}: the parser could not complete the syntax check.");
        }
        "DELIMITER_IMBALANCE" => {
            return format!("{location}: check paired delimiters across the edited region.");
        }
        _ => {}
    }
    let hint = if let Some(token) = diag
        .kind
        .strip_prefix("MISSING(")
        .and_then(|s| s.strip_suffix(')'))
    {
        format!("The parser expected `{token}` here. Check the preceding code and the replacement.")
    } else {
        match edits {
            [FileEdit::ReplaceSymbolBody {
                symbol, replacement, ..
            }] if symbol != "imports"
                && symbol != "__imports__"
                && !looks_like_declaration_start(replacement) =>
            {
                "A symbol edit replaces the entire declaration including its signature. Use target/replacement for a partial edit.".into()
            }
            [FileEdit::ReplaceLines {
                start_line, end_line, ..
            }] => format!(
                "Compare the replacement with on-disk L{start_line}-L{end_line} (inclusive) and adjacent lines. Use target/replacement for a smaller edit."
            ),
            _ => "Check the staged code at and before the marked position against the intended edit.".into(),
        }
    };
    format!("{location}: newly introduced syntax error\nHint: {hint}")
}

fn syntax_errors(tree: &Tree, text: &str) -> Vec<SyntaxErrorSite> {
    let mut out = Vec::new();
    walk_preorder(tree.root_node(), |node, _| {
        if !node.is_missing() && !node.is_error() {
            return node.has_error();
        }
        let pos = node.start_position();
        let start = node.start_byte();
        // Tree-sitter reports a byte column. Diagnostics use one-based character columns.
        let prefix = &text[start - pos.column..text.floor_char_boundary(start)];
        out.push(SyntaxErrorSite {
            start_byte: start,
            end_byte: node.end_byte(),
            line: pos.row + 1,
            column: prefix.chars().count() + 1,
            kind: if node.is_missing() {
                format!("MISSING({})", node.kind())
            } else {
                "ERROR".into()
            },
        });
        false
    });
    out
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
        let Some(tree) = parse_tree_incremental(block.grammar, body, None) else {
            return Err(block.start_line_offset + 1);
        };
        if !tree.root_node().has_error() {
            continue;
        }
        for mut site in syntax_errors(&tree, body) {
            site.line += block.start_line_offset;
            site.start_byte += block.body_start_byte;
            site.end_byte += block.body_start_byte;
            sites.push(site);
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
        original_line: None,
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
            let parse_failure = |file: &StagedFile| {
                let first = file.position_map.first_edit_current_offset();
                parser_error_diagnostic(file, file.byte_offset_to_line(first).max(1))
            };
            let Some(new_tree) = file.syntax.current.as_ref() else {
                return Some(parse_failure(file));
            };
            if file.syntax.baseline_parsed && file.syntax.baseline.is_none() {
                return Some(parse_failure(file));
            }
            if !new_tree.root_node().has_error() {
                return None;
            }
            file.syntax.ensure_baseline(&file.decoded.text);
            let (Some(old_tree), Some(new_tree)) =
                (file.syntax.baseline.as_ref(), file.syntax.current.as_ref())
            else {
                return Some(parse_failure(file));
            };
            let current = syntax_errors(new_tree, &file.current_text);
            let new_imbalance = delimiter_imbalance(file.grammar, new_tree, &file.current_text);
            if current.is_empty() && new_imbalance == [0, 0, 0] {
                return None;
            }
            let baseline = syntax_errors(old_tree, &file.decoded.text);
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
        original_line: offending
            .map(|site| {
                let anchor = file.position_map.original_anchor(site.start_byte);
                byte_offset_to_line_indexed(
                    &file.original_line_offsets,
                    file.decoded.text.len(),
                    anchor,
                )
                .min(file.original_line_count())
            })
            .filter(|&original| original > 0 && original != line),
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

fn open_and_hash_regular_nofollow(
    path: &Path,
) -> std::io::Result<Option<(blake3::Hash, u64, u32)>> {
    use olem_proto::file_meta::file_stamp_from_meta;
    let mut opts = fs::File::options();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = match opts.open(path) {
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
    let before = file_stamp_from_meta(path, &meta);
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(&mut file)?;
    let after = fs::symlink_metadata(path)?;
    if !after.is_file() || file_stamp_from_meta(path, &after) != before {
        return Err(std::io::Error::other(
            "target changed while validating file contents",
        ));
    }
    Ok(Some((hasher.finalize(), meta.len(), mode)))
}

fn validate_prepared_file(canon_root: &Path, file: &TxJournalEntry) -> Result<()> {
    let resolved = resolve_target_path(canon_root, &file.rel_path, !file.existed_before)?;
    anyhow::ensure!(
        olem_proto::paths_eq_platform(&resolved, &file.abs_path)
            && !is_sensitive_path(&resolved)
            && olem_proto::protected_edit_ancestor_dir(canon_root, &resolved, None).is_none(),
        "concurrent target path change detected on '{}'",
        file.rel_path
    );
    if file.existed_before {
        let (cur_hash, _, cur_m) = open_and_hash_regular_nofollow(&resolved)
            .with_context(|| format!("failed to read '{}' for validation", file.rel_path))?
            .with_context(|| format!("'{}' is not a regular file", resolved.display()))?;
        let exp_m = file.original_mode & 0o7777;
        anyhow::ensure!(
            cur_m == exp_m,
            "concurrent external permission change detected on '{}' ({exp_m:o} -> {cur_m:o}) before rename",
            file.rel_path
        );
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

// Commit and rollback stage a private sibling, then recheck the destination
// after syncing, immediately before publication.
fn publish_file(
    file: &TxJournalEntry,
    bytes: &[u8],
    validate: impl Fn() -> Result<()>,
) -> Result<()> {
    // Recheck destination containment/state BEFORE creating directories or staging bytes.
    validate()?;
    let parent = file
        .abs_path
        .parent()
        .context("target file has no parent directory")?;
    if !file.existed_before {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = parent.join(format!(
        "{}.tmp",
        olem_proto::next_unique_id(".olem-atomic-stage")
    ));
    let mut staged = create_private_file(&tmp_path)?;
    let res = (|| -> Result<()> {
        staged.write_all(bytes)?;
        apply_unix_mode(&staged, file.original_mode)?;
        sync_temp_file_ordered(&staged)?;
        drop(staged);
        validate()?;
        if file.existed_before {
            olem_proto::rename_with_windows_retry(&tmp_path, &file.abs_path)?;
        } else {
            olem_proto::git::publish_new_file(&tmp_path, &file.abs_path)
                .context("exclusive file creation failed")?;
        }
        Ok(())
    })();
    if res.is_err()
        && let Err(err) = olem_proto::remove_file_with_windows_retry(&tmp_path)
    {
        olem_proto::log_daemon_event(
            "warn",
            "apply_temp_cleanup",
            &format!("path={tmp_path:?} error={err}"),
        );
    }
    res
}

fn rollback_entry(
    root: &Path,
    entry: &TxJournalEntry,
    dirty_parents: &mut BTreeSet<PathBuf>,
) -> Result<Option<String>> {
    let path = &entry.abs_path;
    let rel = &entry.rel_path;
    let parent = path.parent().context("missing parent directory")?;
    let read = || -> Result<_> {
        if !fs::symlink_metadata(path)?.is_file() {
            return Ok(None);
        }
        // A matching hash does not give us ownership of a redirected path.
        anyhow::ensure!(
            parent.starts_with(root)
                && fs::canonicalize(parent)? == parent
                && entry
                    .created_dirs
                    .iter()
                    .all(|dir| { dir != root && dir.starts_with(root) && parent.starts_with(dir) }),
            "unsafe rollback path: check workspace and parent directories before retrying recovery"
        );
        Ok(open_and_hash_regular_nofollow(path)?)
    };
    let current = match read() {
        Ok(Some(state)) => state,
        Ok(None) => {
            return Ok(Some(format!(
                "preserved non-regular file '{rel}' during rollback"
            )));
        }
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(entry
                .existed_before
                .then(|| format!("target '{rel}' was externally removed before rollback")));
        }
        Err(error) => return Err(error).context("could not inspect the current file"),
    };
    let (digest, _, mode) = current;
    let digest = digest.to_hex();
    let expected_mode = entry.original_mode & 0o7777;
    if entry.existed_before && digest.as_str() == entry.original_hash && mode == expected_mode {
        return Ok(None);
    }
    if digest.as_str() != entry.target_new_hash {
        return Ok(Some(format!(
            "preserved concurrent user version of '{rel}' during three-state rollback"
        )));
    }
    if mode != expected_mode {
        return Ok(Some(format!(
            "preserved concurrent user permission change on '{rel}' ({expected_mode:o} -> {mode:o}) during three-state rollback"
        )));
    }

    if entry.existed_before {
        publish_file(entry, &entry.original_bytes, || {
            anyhow::ensure!(
                read()? == Some(current),
                "target changed while staging rollback, preserved concurrent version"
            );
            Ok(())
        })
        .context("failed to restore original bytes")?;
    } else {
        olem_proto::remove_file_with_windows_retry(path)
            .context("failed to unlink newly created file")?;
    }
    dirty_parents.insert(parent.to_owned());
    if !entry.existed_before {
        for dir in &entry.created_dirs {
            match fs::remove_dir(dir) {
                Ok(()) => {
                    dirty_parents.remove(dir);
                    dirty_parents.extend(dir.parent().map(Path::to_owned));
                }
                Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => break,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed to remove directory '{}'", dir.display())
                    });
                }
            }
        }
    }
    Ok(None)
}

fn rollback_journal_entries(root: &Path, entries: &[TxJournalEntry]) -> RollbackOutcome {
    let mut outcome = RollbackOutcome::default();
    let mut dirty_parents = BTreeSet::new();
    for entry in entries.iter().rev() {
        match rollback_entry(root, entry, &mut dirty_parents) {
            Ok(Some(note)) => outcome.warnings.push(note),
            Ok(None) => {}
            Err(error) => outcome.errors.push(format!(
                "failed to roll back '{}': {error:#}",
                entry.rel_path
            )),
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

    fn blocks(path: &str, blocks: Vec<TextBlock>, rev: Option<&str>) -> FileEdit {
        FileEdit::ReplaceBlocks {
            path: path.into(),
            blocks,
            rev: rev.map(str::to_owned),
        }
    }

    fn replace(path: &str, target: &str, replacement: &str, rev: Option<&str>) -> FileEdit {
        blocks(path, vec![blk(target, replacement, None, None)], rev)
    }

    fn lines(
        path: &str,
        start_line: usize,
        end_line: usize,
        replacement: &str,
        rev: &str,
    ) -> FileEdit {
        FileEdit::ReplaceLines {
            path: path.into(),
            start_line,
            end_line,
            replacement: replacement.into(),
            rev: Some(rev.into()),
        }
    }

    fn symbol_body(path: &str, symbol: &str, replacement: &str, rev: Option<&str>) -> FileEdit {
        FileEdit::ReplaceSymbolBody {
            path: path.into(),
            symbol: symbol.into(),
            replacement: replacement.into(),
            rev: rev.map(str::to_owned),
        }
    }

    #[cfg(unix)]
    #[test]
    fn relative_repeated_separator_cannot_absorb_an_absolute_edit() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        let root = dir.path().join("workspace");
        let relative = format!("./{}", outside.display());
        let local = root.join(&relative);
        fs::create_dir_all(local.parent().unwrap()).unwrap();
        for path in [&local, &outside] {
            fs::write(path, "old A, old B\n").unwrap();
        }
        let result = run_edits(
            &root,
            vec![
                replace(&relative, "old A", "local", None),
                replace(outside.to_str().unwrap(), "old B", "external", None),
            ],
        );
        assert_eq!(
            result.edit_status,
            EditStatus::AbortedConflict,
            "{result:?}"
        );
        assert_eq!(fs::read_to_string(local).unwrap(), "old A, old B\n");
        assert_eq!(fs::read_to_string(outside).unwrap(), "old A, old B\n");
    }

    #[test]
    fn alternate_relative_spellings_share_one_staged_file_in_request_order() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("src")).unwrap();
        let path = root.join("src/file.txt");
        fs::write(&path, "first\n").unwrap();
        let result = run_edits(
            root,
            vec![
                replace("src/file.txt", "first", "second", None),
                replace("./src//./file.txt", "second", "third", None),
            ],
        );
        assert_eq!(result.edit_status, EditStatus::Committed, "{result:?}");
        assert_eq!(result.files.len(), 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), "third\n");
        for invalid in ["src/file.txt/", "src/file.txt/."] {
            let result = run_edits(
                root,
                vec![
                    replace("src/file.txt", "third", "fourth", None),
                    replace(invalid, "fourth", "fifth", None),
                ],
            );
            assert_eq!(
                result.edit_status,
                EditStatus::AbortedConflict,
                "{result:?}"
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), "third\n");
        }
    }

    #[cfg(unix)]
    #[test]
    fn edit_groups_resolve_symlinks_before_parent_components() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src/nested")).unwrap();
        std::os::unix::fs::symlink("src/nested", root.join("link")).unwrap();
        for path in ["a.txt", "src/a.txt"] {
            fs::write(root.join(path), "first second\n").unwrap();
        }
        let result = run_edits(
            root,
            vec![
                replace("a.txt", "first", "root", None),
                replace("link/../a.txt", "second", "nested", None),
                replace("src/a.txt", "nested", "src", None),
            ],
        );
        assert_eq!(result.edit_status, EditStatus::Committed, "{result:?}");
        assert_eq!(result.files.len(), 2);
        assert_eq!(
            fs::read_to_string(root.join("a.txt")).unwrap(),
            "root second\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("src/a.txt")).unwrap(),
            "first src\n"
        );
    }

    #[test]
    fn edit_groups_reject_invalid_aliases_and_stage_creates_before_followups() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("project/workspace");
        fs::create_dir_all(root.join("src")).unwrap();
        let result = apply_edits(
            &root,
            &ApplyRequest {
                edits: vec![
                    FileEdit::CreateFile {
                        path: "src/new/a.txt".into(),
                        create: "first\n".into(),
                        overwrite: false,
                    },
                    replace("src/../src/new/./a.txt", "first", "second", None),
                    replace("../../src/new/a.txt", "second", "third", None),
                    replace("src/new/b.txt", "first", "second", None),
                    FileEdit::CreateFile {
                        path: "./src/new/b.txt".into(),
                        create: "too late\n".into(),
                        overwrite: false,
                    },
                ],
                best_effort: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            result.edit_status,
            EditStatus::PartiallyCommitted,
            "{result:?}"
        );
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.failed_files.len(), 2);
        assert_eq!(result.failed_files[0].path, "../../src/new/a.txt");
        assert!(result.failed_files[0].error.contains("escapes workspace"));
        assert!(result.failed_files[1].error.contains("does not exist"));
        assert_eq!(
            fs::read_to_string(root.join("src/new/a.txt")).unwrap(),
            "second\n"
        );
        assert!(!root.join("src/new/b.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn backslash_in_a_unix_filename_does_not_redirect_a_sibling_edit() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("src")).unwrap();
        for path in ["src/data.txt", r"src\data.txt"] {
            fs::write(root.join(path), "first second\n").unwrap();
        }
        let result = run_edits(
            root,
            vec![
                replace("src/data.txt", "first", "one", None),
                replace(r"src\data.txt", "second", "two", None),
            ],
        );
        assert_eq!(result.edit_status, EditStatus::Committed);
        assert_eq!(result.files.len(), 2);
        assert_eq!(
            fs::read_to_string(root.join("src/data.txt")).unwrap(),
            "one second\n"
        );
        assert_eq!(
            fs::read_to_string(root.join(r"src\data.txt")).unwrap(),
            "first two\n"
        );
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
            let resp = run_edits(&root, vec![replace("pipe.fifo", "a", "b", None)]);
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
    fn rejected_range_edits_list_missing_revisions() {
        let range = |line, rev| FileEdit::ReplaceLines {
            path: "test.rs".into(),
            start_line: line,
            end_line: line,
            replacement: "".into(),
            rev,
        };
        let edits = [
            &range(1, None),
            &range(2, Some("abcdef".into())),
            &range(3, None),
        ];
        let err = validate_file_edit_revisions("test.rs", true, "abcdef", "a\nb\nc\n", &edits)
            .unwrap_err();
        assert!(err.to_string().contains("Missing on L1-1, L3-3"), "{err}");
    }

    #[test]
    fn line_edit_must_not_erase_a_prior_edit_inside_its_bounds() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("data.txt");
        let source = "first\n  a\n  a\n  a\n  b\nlast\n";
        assert!(
            find_whitespace_tolerant_matches("a\nb\n", &[0, 2, 4], "a\nb", Some(usize::MAX), None)
                .next()
                .is_none()
        );
        fs::write(&path, source).unwrap();
        let block = replace("data.txt", "a\na\nb", "变更", None);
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
                replace("src/a.rs", "{ 1 }", "{ 10 }", None),
                FileEdit::CreateFile {
                    path: "src/newdir/c.rs".into(),
                    create: "pub fn c() -> i32 { 3 }\n".into(),
                    overwrite: false,
                },
                replace("src/b.rs", "{ 2 }", "{ 20 }", None),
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
            vec![blocks(
                "win.rs",
                vec![blk(
                    "let x = 1;\nx",
                    "    let x = 42;\n    x",
                    Some(1),
                    Some(4),
                )],
                None,
            )],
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
            vec![symbol_body(
                "srv.go",
                "Server.Close",
                "func (s *Server) Close() error {\n\tprintln(\"ok\")\n\treturn nil\n}",
                None,
            )],
        );
        assert!(
            resp.edit_status == EditStatus::Committed
                && fs::read_to_string(&go_file)
                    .unwrap()
                    .contains("println(\"ok\")")
        );
        let stale = run_edits(
            dir.path(),
            vec![lines("srv.go", 1, 1, "package other", "000000")],
        );
        assert_eq!(stale.edit_status, EditStatus::AbortedConflict);
    }

    const SNAP_BASE: &str =
        "pub fn f(x: i32) -> i32 {\n    if x > 0 {\n        return x + 1;\n    }\n    0\n}\n";

    fn snap_edit(end_line: usize, replacement: &str) -> FileEdit {
        let rev = short_rev(&blake3::hash(SNAP_BASE.as_bytes()).to_hex());
        lines("s.rs", 3, end_line, replacement, &rev)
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
    fn ast_hints_distinguish_staged_python_errors_from_missing_tokens() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("query.py");
        let original = "name = 'test'\nresult = 1\n";
        fs::write(&file, original).unwrap();
        let rev = short_rev(&blake3::hash(original.as_bytes()).to_hex());
        let resp = run_edits(
            dir.path(),
            vec![lines("query.py", 2, 2, "count = 1\nresult = @ 3", &rev)],
        );
        assert_eq!(resp.edit_status, EditStatus::AbortedAst, "{resp:?}");
        let diag = &resp.ast_diagnostics[0];
        assert_eq!(diag.kind, "ERROR");
        assert_eq!((diag.line, diag.original_line), (3, Some(2)));
        let error = &resp.failed_files[0].error;
        assert!(
            error.contains("staged L3:") && error.contains("on-disk L2-L2"),
            "{error}"
        );
        assert!(!error.contains("closing braces"));
        assert_eq!(fs::read_to_string(file).unwrap(), original);

        let mut diag = diag.clone();
        diag.kind = "MISSING())".into();
        assert!(ast_failure_message(&diag, &[]).contains("expected `)`"));
        diag.kind = "DELIMITER_IMBALANCE".into();
        assert!(ast_failure_message(&diag, &[]).contains("paired delimiters"));
    }

    #[test]
    fn test_ast_gate_rejects_error_coalescing_and_delimiter_imbalance() {
        let dir = tempdir().unwrap();
        let rs_file = dir.path().join("broken_base.rs");
        let baseline = "fn broken_existing() {\n    let = ;\n}\n\npub fn healthy(x: i32) -> i32 {\n    if x > 0 {\n        return x + 1;\n    }\n    0\n}\n";
        fs::write(&rs_file, baseline).unwrap();
        let bad_brace = run_edits(
            dir.path(),
            vec![replace(
                "broken_base.rs",
                "    if x > 0 {\n        return x + 1;\n    }",
                "    if x > 0 {\n        return x + 1;",
                None,
            )],
        );
        assert!(
            bad_brace.edit_status == EditStatus::AbortedAst
                && fs::read_to_string(&rs_file).unwrap() == baseline
        );
        let coalesced = run_edits(
            dir.path(),
            vec![replace(
                "broken_base.rs",
                "    let = ;",
                "    let = ; let ??? = ((",
                None,
            )],
        );
        assert_eq!(coalesced.edit_status, EditStatus::AbortedAst);
        let valid = run_edits(
            dir.path(),
            vec![replace(
                "broken_base.rs",
                "return x + 1;",
                "return x + 2;",
                None,
            )],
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
        let edited = run_edits(dir.path(), vec![replace("broken_base.rs", "1", "2", None)]);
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
            vec![replace("Card.vue", "return x + 1;", "return x + ((;", None)],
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
            vec![symbol_body(
                "Card.vue",
                "compute",
                "function compute(x: number): number {\n  return x + 2;\n}",
                None,
            )],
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
                vec![blocks(
                    name,
                    vec![
                        blk("first = ;", "first = 1;", None, None),
                        blk("second = 2;", "second = ;", None, None),
                    ],
                    None,
                )],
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
            vec![replace("handlers.rs", "    1", "    10", Some("000000"))],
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
                replace("handlers.rs", "    1", "    10", Some(&cur_rev)),
                replace("handlers.rs", "    2", "    20", Some("deadbe")),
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
            vec![replace("handlers.rs", "{ 1 }", "{ 2 }", Some(&ambig_rev))],
        );
        assert_eq!(ambig.edit_status, EditStatus::AbortedConflict);

        // 4. Valid rev + AST syntax error is still rejected
        fs::write(&file, src).unwrap();
        let bad_ast = run_edits(
            dir.path(),
            vec![replace(
                "handlers.rs",
                "    1",
                "    let = ;",
                Some(&cur_rev),
            )],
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
            vec![blocks(
                "handlers.rs",
                vec![
                    blk(
                        "pub fn a() -> i32 {\n    100\n}",
                        "pub fn a() -> i32 {\n    101\n}",
                        None,
                        None,
                    ),
                    blk("    100\n}", "    102\n}", None, None),
                ],
                Some(&rev3),
            )],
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
                replace("handlers.rs", "    100", "    999", Some(&rev3)),
                replace("peer.rs", "    7", "    77", Some("badrev")),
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
                vec![replace("peer.rs", "    7", "    77", Some(blank))],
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
            vec![replace("peer.rs", "    7", "    88", None)],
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

        let (decoded, is_binary) = decode_journal(streamed_bytes.as_slice(), true).unwrap();
        assert!(is_binary);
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
    fn consecutive_php_symbol_edits_keep_the_opening_tag_and_class_scope() {
        let dir = tempdir().unwrap();
        let body = "<?php\nfunction base() { return 1; }\nclass Bill {\n    function total() { return 2; }\n}\nclass Other {\n    function total() { return 3; }\n}\nfunction end_of_file() { return 4; }\n";
        let path = dir.path().join("billing.php");
        fs::write(&path, body).unwrap();
        let response = run_edits(
            dir.path(),
            vec![
                symbol_body(
                    "billing.php",
                    "Bill::total",
                    "function total() { return 8; }",
                    None,
                ),
                symbol_body(
                    "billing.php",
                    "Bill.total",
                    "function total() { return 9; }",
                    None,
                ),
            ],
        );
        assert_eq!(response.edit_status, EditStatus::Committed, "{response:?}");
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            body.replace("return 2;", "return 9;")
        );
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
                blocks(
                    "lib.rs",
                    vec![TextBlock {
                        target: "let tagged_batch = x + 1;\ntagged_batch".into(),
                        replacement: "    let v = x + 100;\n    v".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: true,
                    }],
                    None,
                ),
                symbol_body(
                    "lib.rs",
                    "imports",
                    "use std::collections::{BTreeMap, HashMap};\nuse std::fmt;",
                    None,
                ),
                FileEdit::InsertBeforeSymbol {
                    path: "lib.rs".into(),
                    symbol: "func_5".into(),
                    insert: "pub const EXTRA_5: i32 = 5;".into(),
                },
                symbol_body(
                    "lib.rs",
                    "func_7",
                    "/// Updated doc for func_7\n#[inline]\npub fn func_7(x: i32) -> i32 {\n    x * 7\n}",
                    None,
                ),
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
            vec![blocks(
                "lib.rs",
                vec![TextBlock {
                    target: "let v = x +".into(),
                    replacement: "let v = x -".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: true,
                }],
                None,
            )],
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
            vec![blocks(
                "lib.rs",
                vec![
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
                None,
            )],
        );
        assert_eq!(bad_batch.edit_status, EditStatus::AbortedAst);
        assert_eq!(fs::read_to_string(&rs_path).unwrap(), after_mass);
    }

    #[test]
    fn ast_gate_fails_closed_on_parser_none_and_skips_data_grammars() {
        let dir = tempdir().unwrap();
        let src = "pub fn ok() -> i32 {\n    42\n}\n";
        let offsets = build_line_offsets(src);

        let staged = || StagedFile {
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
            position_map: PositionMap::new(src.len()),
            track_position_map: true,
            syntax: {
                let mut syntax = StagedSyntax::new(GrammarId::Rust);
                syntax.reset_to_baseline(src);
                syntax
            },
        };

        // 1. Supported grammar with current == None (dirty == false) must fail closed with PARSER_ERROR
        let mut missing_current = staged();
        missing_current.position_map.record_replace(0, 3, 3);
        assert!(missing_current.syntax.grammar_supported);
        missing_current.syntax.current = None;
        missing_current.syntax.dirty = false;
        let diag = check_ast_regression(&mut missing_current)
            .expect("must fail closed when current tree is None");
        assert_eq!(diag.kind, "PARSER_ERROR");
        let message = ast_failure_message(&diag, &[]);
        assert!(message.contains("could not complete"));
        assert!(!message.contains("newly introduced"));

        // 2. Supported grammar with baseline == None must also fail closed with PARSER_ERROR
        let mut missing_baseline = staged();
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
                vec![replace(name, "initial", content.trim_end(), None)],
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
                replace(
                    "seam.txt",
                    "line2\nline3",
                    "line2\nTEMP_INSERT\nline3",
                    None,
                ),
                replace("seam.txt", "TEMP_INSERT\n", "", None),
                lines("seam.txt", 1, 4, "wiped", &rev),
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
                replace(
                    "seam.txt",
                    "line2\nline3",
                    "line2\nTEMP_INSERT\nline3",
                    None,
                ),
                replace("seam.txt", "TEMP_INSERT\n", "", None),
                lines("seam.txt", 1, 1, "FIRST", &rev),
                lines("seam.txt", 4, 4, "FOURTH", &rev),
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
                replace("pure_seam.rs", "pub fn temp_mid() {}\n", "", None),
                lines("pure_seam.rs", 2, 3, "pub fn merged() {}", &rs_rev),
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
                replace("pure_seam.rs", "pub fn temp_mid() {}\n", "", None),
                lines("pure_seam.rs", 2, 2, "pub fn two() { let _ = 2; }", &rs_rev),
                lines(
                    "pure_seam.rs",
                    3,
                    3,
                    "pub fn three() { let _ = 3; }",
                    &rs_rev,
                ),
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
            vec![replace(
                "deploy.sh",
                "echo start",
                "CUR=$(pwd)\nTARGET=${DEPLOY_ENV}\ncase \"$TARGET\" in\n  prod|staging)\n    echo \"$CUR -> $TARGET\"\n    ;;\n  *)\n    echo default\n    ;;\nesac",
                None,
            )],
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
            vec![replace(
                "partial.sh",
                "  echo hi",
                "  local d=$(pwd)\n  local v=${HOME}\n  case \"$v\" in\n    /*) echo \"$d\" ;;\n  esac",
                None,
            )],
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
            vec![replace("fast_fail.rs", "x + 1", "x + 2", Some("000000"))],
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
            vec![replace(
                "fast_fail.rs",
                "nonexistent_snippet()",
                "x + 2",
                None,
            )],
        );
        assert_eq!(missing_block.edit_status, EditStatus::AbortedConflict);
        assert_eq!(
            PARSE_CALL_COUNT.with(|c| c.get()),
            0,
            "failed block lookup must not eagerly parse baseline AST"
        );

        let clean = run_edits(
            dir.path(),
            vec![replace("fast_fail.rs", "x + 1", "x + 2", None)],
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
            edits: vec![blocks(
                "large.txt",
                vec![blk(
                    "UNIQUE_HEADER_MARKER",
                    "UPDATED_HEADER_MARKER",
                    Some(1),
                    Some(1),
                )],
                None,
            )],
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
            edits: vec![blocks(
                "sample.rs",
                vec![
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
                None,
            )],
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
            !syms
                .iter()
                .any(|s| s.contains("UNTOUCHED_CONST") || s.contains("untouched_helper")),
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
            vec![symbol_body(
                "calc.rs",
                "compute",
                "pub fn compute(x: i32) -> i32 {\n    x + 2\n}",
                Some("000000"),
            )],
        );
        assert_eq!(stale.edit_status, EditStatus::AbortedConflict);
        assert!(
            stale.failed_files[0].error.contains("stale rev"),
            "{:?}",
            stale.failed_files
        );

        let ok = run_edits(
            root,
            vec![symbol_body(
                "calc.rs",
                "compute",
                "pub fn compute(x: i32) -> i32 {\n    x + 2\n}",
                Some(&good_rev),
            )],
        );
        assert_eq!(ok.edit_status, EditStatus::Committed, "{ok:?}");
        assert!(
            fs::read_to_string(root.join("calc.rs"))
                .unwrap()
                .contains("x + 2")
        );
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
            (
                ".olem/config.toml",
                "[ignore]\nextra_dirs = [\"generated_out\"]\n",
            ),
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

            let res = run_edits(root, vec![replace(rel, body, "new", None)]);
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
                vec![replace(
                    rel,
                    body,
                    &body.replace("1", "2").replace("old", "new"),
                    None,
                )],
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
            let res = run_edits(root, vec![replace(rel, body, "new\n", None)]);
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

    #[test]
    fn prepare_edits_merges_dot_segment_aliased_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("src/a.rs");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "fn a() {}\nfn b() {}\n").unwrap();
        let req = ApplyRequest {
            edits: vec![
                FileEdit::ReplaceBlocks {
                    path: "src/a.rs".into(),
                    blocks: vec![TextBlock {
                        target: "fn a() {}".into(),
                        replacement: "fn a1() {}".into(),
                        replace_all: false,
                        start_line: None,
                        end_line: None,
                    }],
                    rev: None,
                },
                FileEdit::ReplaceBlocks {
                    path: "src/../src/a.rs".into(),
                    blocks: vec![TextBlock {
                        target: "fn b() {}".into(),
                        replacement: "fn b1() {}".into(),
                        replace_all: false,
                        start_line: None,
                        end_line: None,
                    }],
                    rev: None,
                },
            ],
            best_effort: false,
            verify: None,
            op_id: None,
            worktree_root: None,
        };
        let res = apply_edits(tmp.path(), &req).unwrap();
        assert!(res.failed_files.is_empty(), "{:?}", res.failed_files);
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "fn a1() {}\nfn b1() {}\n"
        );
    }

    #[test]
    fn exact_blocks_detect_new_ambiguity_and_leave_the_file_unchanged() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.txt");
        for src in ["old mid", "old\nmid"] {
            fs::write(&path, src).unwrap();
            let result = run_edits(
                dir.path(),
                vec![blocks(
                    "a.txt",
                    vec![blk("old", "mid", None, None), blk("mid", "new", None, None)],
                    None,
                )],
            );
            assert_eq!(
                result.edit_status,
                EditStatus::AbortedConflict,
                "{result:?}"
            );
            assert!(
                result.failed_files[0]
                    .error
                    .contains("matched 2 occurrences")
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), src);
        }
    }

    #[test]
    fn exact_blocks_replace_matches_created_by_earlier_edits() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.txt");
        for (src, edits, expected) in [
            ("old mid", vec![("old", "mid")], "new new"),
            ("old\nmid", vec![("  old ", "mid")], "new\nnew"),
            ("mXd\nmid", vec![("X", "i")], "new\nnew"),
            ("miXd\nmid", vec![("X", "")], "new\nnew"),
            ("XYY\nmid", vec![("X", "m"), ("YY", "id")], "new\nnew"),
        ] {
            fs::write(&path, src).unwrap();
            let mut batch: Vec<_> = edits
                .into_iter()
                .map(|(from, to)| blk(from, to, None, None))
                .collect();
            batch.push(TextBlock {
                replace_all: true,
                ..blk("mid", "new", None, None)
            });
            let result = run_edits(dir.path(), vec![blocks("a.txt", batch, None)]);
            assert_eq!(result.edit_status, EditStatus::Committed, "{result:?}");
            assert_eq!(fs::read_to_string(&path).unwrap(), expected, "{src:?}");
        }
    }

    #[test]
    fn exact_blocks_resolve_line_bounds_after_prior_line_changes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.txt");
        fs::write(&path, "prefix\nmid A\nmid B\n").unwrap();
        let result = run_edits(
            dir.path(),
            vec![blocks(
                "a.txt",
                vec![
                    blk("prefix", "one\ntwo", None, None),
                    blk("mid", "new", Some(3), Some(3)),
                ],
                None,
            )],
        );
        assert_eq!(result.edit_status, EditStatus::Committed, "{result:?}");
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            "one\ntwo\nnew A\nmid B\n"
        );
    }

    #[test]
    fn batched_500_block_replacements_match_sequential_and_scale() {
        let n_lines = 5_000usize;
        let mut src = String::new();
        let mut expected = String::new();
        for i in 0..n_lines {
            src.push_str(&format!("const V{i}: i32 = {i};\n"));
            let value = if i % 9 == 0 && i / 9 < 500 {
                i + 10_000
            } else {
                i
            };
            expected.push_str(&format!("const V{i}: i32 = {value};\n"));
        }
        let blocks: Vec<TextBlock> = (0..500)
            .map(|k| {
                let i = k * 9;
                TextBlock {
                    target: format!("const V{i}: i32 = {i};"),
                    replacement: format!("const V{i}: i32 = {};", i + 10_000),
                    replace_all: false,
                    start_line: None,
                    end_line: None,
                }
            })
            .collect();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("big.rs");
        fs::write(&path, &src).unwrap();
        let req = ApplyRequest {
            edits: vec![FileEdit::ReplaceBlocks {
                path: "big.rs".into(),
                blocks,
                rev: None,
            }],
            best_effort: false,
            verify: None,
            op_id: None,
            worktree_root: None,
        };
        let started = std::time::Instant::now();
        let res = apply_edits(tmp.path(), &req).unwrap();
        let elapsed = started.elapsed();
        assert!(res.failed_files.is_empty(), "{:?}", res.failed_files);
        let out = fs::read_to_string(&path).unwrap();
        assert_eq!(out, expected);
        assert!(elapsed.as_secs() < 5, "500-block batch took {elapsed:?}");
    }
}
