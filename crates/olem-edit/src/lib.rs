pub mod sidecar;

use anyhow::{Context, Result};
use olem_graph::{
    SymbolSpan, find_import_block_span, find_symbol_spans_in, is_sensitive_path,
    leading_attributed_start_byte, ts_language,
};
use olem_proto::{
    ApplyRequest, ApplyResponse, AstDiagnostic, DecodedFile, EditStatus, EditedFileSummary,
    FailedFileEdit, FileEdit, GrammarId, LineEnding, TextBlock, VerifyStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tree_sitter::{InputEdit, Node, Parser, Point, Tree};

#[derive(Debug, Clone, Copy)]
struct ByteEdit {
    pos: usize,
    deleted_len: usize,
    inserted_len: usize,
}

struct StagedFile {
    rel_path: String,
    abs_path: PathBuf,
    canon_root: PathBuf,
    existed_before: bool,
    grammar: GrammarId,
    decoded: DecodedFile,
    original_bytes: Vec<u8>,
    original_hash: String,
    original_mode: u32,
    original_line_offsets: Vec<usize>,
    current_text: String,
    line_offsets: Vec<usize>,
    edits_log: Vec<ByteEdit>,
    syntax: StagedSyntax,
}

struct StagedSyntax {
    parser: Option<Parser>,
    baseline: Option<Tree>,
    current: Option<Tree>,
    dirty: bool,
    symbols: Option<Vec<SymbolSpan>>,
}

impl StagedSyntax {
    fn new(grammar: GrammarId, text: &str) -> Self {
        let mut parser = ts_language(grammar).and_then(|lang| {
            let mut p = Parser::new();
            p.set_language(&lang).ok()?;
            Some(p)
        });
        let baseline = parser.as_mut().and_then(|p| p.parse(text, None));
        Self { parser, current: baseline.clone(), baseline, dirty: false, symbols: None }
    }

    fn refresh(&mut self, text: &str) {
        if self.dirty {
            self.current = self.parser.as_mut().and_then(|p| p.parse(text, self.current.as_ref()));
            self.dirty = false;
        }
    }
}

impl StagedFile {
    fn point_at_offset(&self, offset: usize) -> Point {
        point_from_line_offsets(&self.line_offsets, offset.min(self.current_text.len()))
    }
    fn line_bounds_to_byte_range(&self, s: Option<usize>, e: Option<usize>) -> (usize, usize) {
        line_bounds_to_byte_range_indexed(&self.line_offsets, self.current_text.len(), s, e)
    }
    fn original_line_bounds_to_byte_range(&self, s: Option<usize>, e: Option<usize>) -> (usize, usize) {
        line_bounds_to_byte_range_indexed(&self.original_line_offsets, self.decoded.text.len(), s, e)
    }
    fn original_line_count(&self) -> usize {
        line_count_from_offsets(&self.original_line_offsets, self.decoded.text.len())
    }
    fn byte_offset_to_line(&self, offset: usize) -> usize {
        byte_offset_to_line_indexed(&self.line_offsets, self.current_text.len(), offset)
    }

    fn record_tree_edit(&mut self, start: usize, end: usize, replacement: &str) {
        let (sp, oep) = (self.point_at_offset(start), self.point_at_offset(end));
        if let Some(tree) = self.syntax.current.as_mut() {
            tree.edit(&InputEdit {
                start_byte: start, old_end_byte: end, new_end_byte: start + replacement.len(),
                start_position: sp, old_end_position: oep, new_end_position: advance_point(sp, replacement),
            });
        }
        self.edits_log.push(ByteEdit { pos: start, deleted_len: end - start, inserted_len: replacement.len() });
    }

    fn replace_range(&mut self, start: usize, end: usize, replacement: &str) {
        self.record_tree_edit(start, end, replacement);
        self.current_text.replace_range(start..end, replacement);
        update_line_offsets_for_replace(&mut self.line_offsets, start, end, replacement);
        self.syntax.dirty = true;
        self.syntax.symbols = None;
    }

    fn replace_ranges_batch(&mut self, edits: Vec<(usize, usize, String)>) {
        if edits.is_empty() { return; }
        if edits.len() == 1 {
            let (s, e, r) = edits.into_iter().next().unwrap();
            self.replace_range(s, e, &r);
            return;
        }
        debug_assert!(edits.windows(2).all(|w| w[0].1 <= w[1].0));
        for (s, e, rep) in edits.iter().rev() { self.record_tree_edit(*s, *e, rep); }
        let del: usize = edits.iter().map(|(s, e, _)| e - s).sum();
        let ins: usize = edits.iter().map(|(_, _, r)| r.len()).sum();
        let mut rebuilt = String::with_capacity(self.current_text.len() - del + ins);
        let mut cursor = 0usize;
        for (s, e, rep) in &edits {
            rebuilt.push_str(&self.current_text[cursor..*s]);
            rebuilt.push_str(rep);
            cursor = *e;
        }
        rebuilt.push_str(&self.current_text[cursor..]);
        self.current_text = rebuilt;
        self.line_offsets = build_line_offsets(&self.current_text);
        self.syntax.dirty = true;
        self.syntax.symbols = None;
    }

    fn symbols(&mut self) -> &[SymbolSpan] {
        self.syntax.refresh(&self.current_text);
        self.syntax.symbols.get_or_insert_with(|| {
            if let Some(t) = self.syntax.current.as_ref() {
                olem_graph::outline::collect_symbol_spans_with_tree(self.grammar, &self.current_text, t)
            } else {
                olem_graph::collect_symbol_spans(self.grammar, &self.current_text)
            }
        })
    }
    fn find_symbols(&mut self, symbol: &str) -> Vec<SymbolSpan> { find_symbol_spans_in(self.symbols(), symbol) }
    fn import_span(&mut self) -> Option<SymbolSpan> { find_import_block_span(self.grammar, &self.current_text) }
}

fn build_line_offsets(text: &str) -> Vec<usize> {
    std::iter::once(0).chain(text.bytes().enumerate().filter_map(|(i, b)| (b == b'\n').then_some(i + 1))).collect()
}

fn update_line_offsets_for_replace(line_offsets: &mut Vec<usize>, start: usize, end: usize, replacement: &str) {
    let rm_start = line_offsets.partition_point(|&o| o <= start);
    let rm_end = line_offsets.partition_point(|&o| o <= end);
    let inserted = replacement.bytes().enumerate().filter_map(|(i, b)| (b == b'\n').then_some(start + i + 1));
    let delta = replacement.len() as isize - (end - start) as isize;
    if delta != 0 {
        for o in &mut line_offsets[rm_end..] { *o = (*o as isize + delta) as usize; }
    }
    line_offsets.splice(rm_start..rm_end, inserted);
}

fn line_count_from_offsets(line_offsets: &[usize], text_len: usize) -> usize {
    if text_len == 0 { 0 } else if line_offsets.last().copied() == Some(text_len) { line_offsets.len() - 1 } else { line_offsets.len() }
}

fn point_from_line_offsets(line_offsets: &[usize], offset: usize) -> Point {
    let row = line_offsets.partition_point(|&s| s <= offset).saturating_sub(1);
    Point::new(row, offset.saturating_sub(line_offsets[row]))
}

fn line_bounds_to_byte_range_indexed(line_offsets: &[usize], text_len: usize, start_line: Option<usize>, end_line: Option<usize>) -> (usize, usize) {
    if start_line.is_none() && end_line.is_none() { return (0, text_len); }
    let (start_l, end_l) = (start_line.unwrap_or(1).max(1), end_line.unwrap_or(usize::MAX));
    if end_l >= 1 && end_l < start_l { return (text_len, text_len); }
    let n_lines = line_count_from_offsets(line_offsets, text_len);
    let start_byte = if start_l <= n_lines { line_offsets[start_l - 1] } else { text_len };
    let end_byte = if end_l == 0 || end_l >= n_lines { text_len } else { line_offsets[end_l] };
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
    #[serde(default)]
    original_bytes: Vec<u8>,
}

fn encode_journal_binary(journal: &TxJournal) -> Result<Vec<u8>> {
    let mut meta = journal.clone();
    let payloads: Vec<Vec<u8>> = meta.entries.iter_mut().map(|e| std::mem::take(&mut e.original_bytes)).collect();
    let hdr = serde_json::to_vec(&meta)?;
    let mut body = Vec::with_capacity(8 + hdr.len() + payloads.len() * 4 + payloads.iter().map(Vec::len).sum::<usize>());
    body.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
    body.extend_from_slice(&hdr);
    body.extend_from_slice(&(payloads.len() as u32).to_le_bytes());
    for p in &payloads { body.extend_from_slice(&(p.len() as u32).to_le_bytes()); body.extend_from_slice(p); }
    let mut out = Vec::with_capacity(40 + body.len());
    out.extend_from_slice(JOURNAL_BIN_MAGIC);
    out.extend_from_slice(blake3::hash(&body).as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_journal_bytes(raw: &[u8]) -> Result<TxJournal> {
    if raw.len() >= 40 && &raw[..8] == JOURNAL_BIN_MAGIC {
        let body = &raw[40..];
        if blake3::hash(body).as_bytes().as_slice() != &raw[8..40] { anyhow::bail!("corrupt binary journal checksum mismatch"); }
        let mut pos = 0usize;
        let read_u32 = |p: &mut usize| -> Result<usize> {
            anyhow::ensure!(*p + 4 <= body.len(), "truncated binary journal");
            let v = u32::from_le_bytes(body[*p..*p + 4].try_into().unwrap()) as usize;
            *p += 4;
            Ok(v)
        };
        let hdr_len = read_u32(&mut pos)?;
        anyhow::ensure!(pos + hdr_len <= body.len(), "truncated binary journal header");
        let mut journal: TxJournal = serde_json::from_slice(&body[pos..pos + hdr_len])?;
        pos += hdr_len;
        anyhow::ensure!(read_u32(&mut pos)? == journal.entries.len(), "binary journal payload count mismatch");
        for entry in &mut journal.entries {
            let blen = read_u32(&mut pos)?;
            anyhow::ensure!(pos + blen <= body.len(), "truncated binary journal payload");
            entry.original_bytes = body[pos..pos + blen].to_vec();
            pos += blen;
        }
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

type PreparedEditEntry = (StagedFile, Vec<u8>, String, Vec<String>, Vec<String>, Vec<String>);

pub struct PreparedApply {
    request: ApplyRequest,
    staged: std::result::Result<PreparedFiles, ApplyOutcome>,
}

struct PreparedFiles {
    canon_root: PathBuf,
    files: Vec<PreparedEditEntry>,
    failed_files: Vec<FailedFileEdit>,
    ast_diagnostics: Vec<AstDiagnostic>,
}

fn aborted_outcome(req: &ApplyRequest, status: EditStatus, err: String, diags: Vec<AstDiagnostic>, failed: Vec<FailedFileEdit>) -> ApplyOutcome {
    ApplyOutcome {
        response: ApplyResponse {
            op_id: req.op_id.clone(), edit_status: status,
            verify_status: if req.verify.is_some() { VerifyStatus::SkippedEditAborted } else { VerifyStatus::NotRequested },
            files: vec![], failed_files: failed, ast_diagnostics: diags, error: Some(err), verify_report: None,
        },
        post_apply_hashes: BTreeMap::new(), committed_journal_path: None,
    }
}

pub type PostRenameHook<'a> = Option<&'a dyn Fn(usize, &str) -> Result<()>>;
pub type PostCommitJournalHook<'a> = Option<&'a dyn Fn(&Path) -> Result<()>>;

fn op_journal_key(op_id: &str) -> String { blake3::hash(op_id.as_bytes()).to_hex()[..32].to_string() }
fn prepared_journal_path_for_op(tx_dir: &Path, op_id: &str) -> PathBuf { tx_dir.join(format!("prepared-{}.journal", op_journal_key(op_id))) }
pub fn committed_journal_path_for_op(tx_dir: &Path, op_id: &str) -> PathBuf { tx_dir.join(format!("committed-{}.journal", op_journal_key(op_id))) }

fn read_journal_file(path: &Path) -> Result<Option<TxJournal>> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => anyhow::bail!("failed to read transaction journal '{}': {err}", path.display()),
    };
    let journal = decode_journal_bytes(&raw).map_err(|err| {
        anyhow::anyhow!("failed to decode transaction journal '{}': {err}", path.display())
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
    let Some(journal) = read_journal_file(&path)? else {
        return Ok(None);
    };
    let receipt = journal.receipt.with_context(|| {
        format!("failed to validate committed journal '{}': missing receipt", path.display())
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
        Err(err) => anyhow::bail!("failed to list transaction journals in '{}': {err}", tx_dir.display()),
    };
    let mut records = Vec::new();
    for entry in entries {
        let path = entry.with_context(|| {
            format!("failed to read transaction directory entry in '{}'", tx_dir.display())
        })?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("journal") {
            continue;
        }
        let committed_name = path.file_name().and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("committed-"));
        let Some(journal) = read_journal_file(&path)? else {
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
pub fn apply_edits_with_tx(root: &Path, tx_dir: Option<&Path>, request: &ApplyRequest) -> Result<ApplyResponse> {
    Ok(apply_edits_with_tx_and_hook(root, tx_dir, request, None)?.response)
}
pub fn apply_edits_with_tx_and_hook(root: &Path, tx_dir: Option<&Path>, request: &ApplyRequest, post_rename_hook: PostRenameHook<'_>) -> Result<ApplyOutcome> {
    apply_edits_with_tx_receipt_and_hooks(root, tx_dir, request, None, post_rename_hook, None)
}
pub fn apply_edits_with_tx_receipt_and_hooks(
    root: &Path, tx_dir: Option<&Path>, request: &ApplyRequest, commit_meta: Option<&TxCommitMeta>,
    post_rename_hook: PostRenameHook<'_>, post_commit_hook: PostCommitJournalHook<'_>,
) -> Result<ApplyOutcome> {
    commit_prepared_edits_with_hooks(prepare_edits(root, request)?, tx_dir, commit_meta, post_rename_hook, post_commit_hook)
}

pub fn prepare_edits(root: &Path, request: &ApplyRequest) -> Result<PreparedApply> {
    let make_aborted = |status, err, diags, failed| PreparedApply {
        request: request.clone(), staged: Err(aborted_outcome(request, status, err, diags, failed)),
    };
    if request.edits.is_empty() {
        return Ok(make_aborted(EditStatus::AbortedConflict, "edits list cannot be empty".into(), vec![], vec![]));
    }
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (mut file_order, mut edits_by_file): (Vec<String>, BTreeMap<String, Vec<&FileEdit>>) = (Vec::new(), BTreeMap::new());
    for edit in &request.edits {
        let rel_path = match edit {
            FileEdit::ReplaceSymbolBody { path, .. } | FileEdit::InsertBeforeSymbol { path, .. }
            | FileEdit::InsertAfterSymbol { path, .. } | FileEdit::ReplaceBlocks { path, .. }
            | FileEdit::ReplaceLines { path, .. } | FileEdit::CreateFile { path, .. }
            | FileEdit::FastApplyDraft { path, .. } => path.clone(),
        };
        if !edits_by_file.contains_key(&rel_path) { file_order.push(rel_path.clone()); }
        edits_by_file.entry(rel_path).or_default().push(edit);
    }

    let mut prepared_owned: Vec<PreparedEditEntry> = Vec::with_capacity(file_order.len());
    let (mut failed_files, mut all_ast_diagnostics) = (Vec::new(), Vec::new());
    let mut shared_sidecar: Option<(Option<sidecar::SidecarConfig>, Option<std::time::Instant>)> = None;

    for rel_path in file_order {
        let file_edits = &edits_by_file[&rel_path];
        let (first_is_create, first_overwrite) = match file_edits[0] {
            FileEdit::CreateFile { overwrite, .. } => (true, *overwrite),
            _ => (false, false),
        };
        let fail_err = |failed: &mut Vec<FailedFileEdit>, error: String| {
            failed.push(FailedFileEdit { path: rel_path.clone(), error, ast_diagnostic: None });
        };
        let abs_path = match resolve_target_path(&canon_root, &rel_path, first_is_create) {
            Ok(p) => p,
            Err(e) => { fail_err(&mut failed_files, e.to_string()); continue; }
        };
        if is_sensitive_path(&abs_path) {
            fail_err(&mut failed_files, format!("refusing to edit sensitive credential file '{rel_path}'"));
            continue;
        }
        let existed_before = abs_path.exists();
        if first_is_create && existed_before && !first_overwrite {
            fail_err(&mut failed_files, format!("target file '{rel_path}' already exists (set overwrite=true to replace)"));
            continue;
        }
        let (original_bytes, original_mode, decoded, original_hash) = if existed_before {
            let bytes = match fs::read(&abs_path) {
                Ok(b) => b,
                Err(e) => { fail_err(&mut failed_files, format!("failed to read '{rel_path}': {e}")); continue; }
            };
            let meta = match fs::metadata(&abs_path) {
                Ok(m) => m,
                Err(e) => { fail_err(&mut failed_files, format!("failed to stat '{}': {e}", abs_path.display())); continue; }
            };
            let dec = DecodedFile::from_bytes(&bytes);
            if dec.had_decode_errors {
                fail_err(&mut failed_files, format!("refusing lossy edit on binary or non-roundtrip-decodable file '{rel_path}'"));
                continue;
            }
            let hash = blake3::hash(&bytes).to_hex().to_string();
            (bytes, get_unix_mode(&meta.permissions()), dec, hash)
        } else {
            (Vec::new(), 0o644, DecodedFile::empty_utf8(), String::new())
        };

        let current_text = decoded.text.clone();
        let original_line_offsets = build_line_offsets(&current_text);
        let grammar = GrammarId::from_path(&abs_path);
        let mut staged_file = StagedFile {
            rel_path: rel_path.clone(), abs_path, canon_root: canon_root.clone(), existed_before, grammar,
            syntax: StagedSyntax::new(grammar, &current_text), decoded, original_bytes, original_hash,
            original_mode, line_offsets: original_line_offsets.clone(), original_line_offsets, current_text, edits_log: Vec::new(),
        };

        let (mut edit_err, mut edit_idx) = (None, 0usize);
        while edit_idx < file_edits.len() {
            if matches!(file_edits[edit_idx], FileEdit::ReplaceLines { .. }) {
                let run_start = edit_idx;
                while edit_idx < file_edits.len() && matches!(file_edits[edit_idx], FileEdit::ReplaceLines { .. }) { edit_idx += 1; }
                if let Err(e) = apply_line_replacements_batch(&mut staged_file, &file_edits[run_start..edit_idx]) {
                    edit_err = Some(e.to_string());
                    break;
                }
                continue;
            }
            let edit = file_edits[edit_idx];
            edit_idx += 1;
            let res = match edit {
                FileEdit::ReplaceSymbolBody { symbol, replacement, .. } => apply_symbol_replacement(&mut staged_file, symbol, replacement),
                FileEdit::InsertBeforeSymbol { symbol, insert, .. } => apply_symbol_insert(&mut staged_file, symbol, insert, true),
                FileEdit::InsertAfterSymbol { symbol, insert, .. } => apply_symbol_insert(&mut staged_file, symbol, insert, false),
                FileEdit::ReplaceBlocks { blocks, .. } => apply_block_replacements(&mut staged_file, blocks),
                FileEdit::ReplaceLines { .. } => unreachable!(),
                FileEdit::CreateFile { create, overwrite, .. } => {
                    if staged_file.existed_before && !*overwrite && staged_file.edits_log.is_empty() {
                        Err(anyhow::anyhow!("target file '{}' already exists (set overwrite=true to replace)", staged_file.rel_path))
                    } else {
                        let norm = create.replace("\r\n", "\n");
                        staged_file.replace_range(0, staged_file.current_text.len(), &norm);
                        Ok(())
                    }
                }
                FileEdit::FastApplyDraft { draft, .. } => {
                    let (cfg_opt, deadline_opt) = shared_sidecar.get_or_insert_with(|| {
                        let cfg = sidecar::SidecarConfig::from_env_or_repo(&canon_root);
                        let dl = cfg.as_ref().and_then(|c| sidecar::compute_request_deadline(c).ok());
                        (cfg, dl)
                    });
                    match (cfg_opt.as_ref(), *deadline_opt) {
                        (None, _) => Err(anyhow::anyhow!("fast_apply_draft unavailable: no inference sidecar configured")),
                        (_, None) => Err(anyhow::anyhow!("fast_apply_draft sidecar merge failed: invalid sidecar timeout")),
                        (Some(cfg), Some(dl)) => sidecar::merge_fast_apply_draft_with_deadline(cfg, &staged_file.rel_path, &staged_file.current_text, draft, dl)
                            .map(|m| staged_file.replace_range(0, staged_file.current_text.len(), &m.replace("\r\n", "\n")))
                            .map_err(|e| anyhow::anyhow!("fast_apply_draft sidecar merge failed: {e}")),
                    }
                }
            };
            if let Err(e) = res { edit_err = Some(e.to_string()); break; }
        }
        if let Some(err) = edit_err { fail_err(&mut failed_files, err); continue; }

        let mut snap_notes = Vec::new();
        let mut ast_diag = check_ast_regression(&mut staged_file);
        if ast_diag.is_some() && let Some(notes) = try_snap_trailing_closers(&mut staged_file, file_edits) {
            snap_notes = notes;
            ast_diag = None;
        }
        if let Some(diag) = ast_diag {
            let hint = if file_edits.iter().any(|ed| matches!(ed, FileEdit::ReplaceSymbolBody { symbol, replacement, .. } if symbol != "imports" && symbol != "__imports__" && !looks_like_declaration_start(replacement))) {
                "\nHint: 'symbol' replacement replaces the entire declaration including its signature (e.g. 'pub fn ... { ... }'). For a partial snippet edit inside a function, use {\"path\": \"...\", \"target\": \"<old lines>\", \"replacement\": \"<new lines>\"} instead."
            } else if file_edits.iter().any(|ed| matches!(ed, FileEdit::ReplaceLines { .. })) {
                "\nHint: verify inclusive start_line..=end_line bounds against surrounding closing braces in the snippet above, or use {\"path\": \"...\", \"target\": \"<old lines>\", \"replacement\": \"<new lines>\"}."
            } else { "" };
            let msg = format!("AST syntax gate rejected '{}' at L{}:{} ({}): newly introduced syntax error{hint}", diag.path, diag.line, diag.column, diag.kind);
            all_ast_diagnostics.push(diag.clone());
            failed_files.push(FailedFileEdit { path: rel_path, error: msg, ast_diagnostic: Some(diag) });
            continue;
        }
        let new_bytes = match staged_file.decoded.try_encode_text(&staged_file.current_text) {
            Ok(b) => b,
            Err(err) => { fail_err(&mut failed_files, format!("encoding check failed for '{rel_path}': {err}")); continue; }
        };
        let new_hash = blake3::hash(&new_bytes).to_hex().to_string();
        let (changed_ranges, modified_symbols) = compute_post_edit_locations(&mut staged_file);
        prepared_owned.push((staged_file, new_bytes, new_hash, changed_ranges, modified_symbols, snap_notes));
    }

    if !failed_files.is_empty() && (!request.best_effort || prepared_owned.is_empty()) {
        if let Some(c) = failed_files.iter().find(|f| f.ast_diagnostic.is_none()) {
            let msg = c.error.clone();
            return Ok(make_aborted(EditStatus::AbortedConflict, msg, vec![], failed_files));
        }
        return Ok(make_aborted(
            EditStatus::AbortedAst,
            "AST syntax gate rejected edit: newly introduced ERROR or MISSING syntax node(s); 0 files modified on disk.".into(),
            all_ast_diagnostics, failed_files,
        ));
    }
    Ok(PreparedApply {
        request: request.clone(),
        staged: Ok(PreparedFiles { canon_root, files: prepared_owned, failed_files, ast_diagnostics: all_ast_diagnostics }),
    })
}

pub fn commit_prepared_edits_with_hooks(
    prepared: PreparedApply, tx_dir: Option<&Path>, commit_meta: Option<&TxCommitMeta>,
    post_rename_hook: PostRenameHook<'_>, post_commit_hook: PostCommitJournalHook<'_>,
) -> Result<ApplyOutcome> {
    let request = prepared.request;
    let PreparedFiles { canon_root, files: prepared_owned, mut failed_files, ast_diagnostics: all_ast_diagnostics } = match prepared.staged {
        Ok(s) => s,
        Err(outcome) => return Ok(outcome),
    };
    let verify_requested = request.verify.is_some();
    for (file, _, _, _, _, _) in &prepared_owned {
        if let Err(err) = validate_prepared_file(&canon_root, file) {
            failed_files.push(FailedFileEdit { path: file.rel_path.clone(), error: err.to_string(), ast_diagnostic: None });
            return Ok(aborted_outcome(&request, EditStatus::AbortedConflict, err.to_string(), all_ast_diagnostics, failed_files));
        }
    }

    let (mut journal_entries, mut summaries, mut post_apply_hashes) = (Vec::with_capacity(prepared_owned.len()), Vec::with_capacity(prepared_owned.len()), BTreeMap::new());
    for (file, new_bytes, new_hash, changed_ranges, modified_symbols, notes) in &prepared_owned {
        let mut created_dirs = Vec::new();
        if !file.existed_before && let Some(mut cur) = file.abs_path.parent().map(Path::to_path_buf) {
            while !cur.exists() && cur.starts_with(&canon_root) && cur != canon_root {
                created_dirs.push(cur.clone());
                let Some(p) = cur.parent() else { break };
                cur = p.to_path_buf();
            }
        }
        journal_entries.push(TxJournalEntry {
            rel_path: file.rel_path.clone(), abs_path: file.abs_path.clone(), existed_before: file.existed_before,
            original_hash: file.original_hash.clone(), target_new_hash: new_hash.clone(), original_mode: file.original_mode,
            created_dirs, original_bytes: file.original_bytes.clone(),
        });
        post_apply_hashes.insert(file.rel_path.clone(), new_hash.clone());
        summaries.push(EditedFileSummary {
            path: file.rel_path.clone(), encoding: file.decoded.encoding_name.clone(),
            line_ending: match file.decoded.line_ending { LineEnding::Lf => "lf".into(), LineEnding::CrLf => "crlf".into() },
            old_hash: short_hash(&file.original_hash), new_hash: short_hash(new_hash),
            bytes_before: file.original_bytes.len(), bytes_after: new_bytes.len(),
            changed_ranges: changed_ranges.clone(), modified_symbols: modified_symbols.clone(), notes: notes.clone(),
        });
    }

    let op_id = commit_meta.map(|m| m.op_id.clone()).or_else(|| request.op_id.clone());
    let final_response = if failed_files.is_empty() {
        ApplyResponse { op_id, edit_status: EditStatus::Committed, verify_status: VerifyStatus::NotRequested, files: summaries, failed_files: vec![], ast_diagnostics: vec![], error: None, verify_report: None }
    } else {
        let (committed_n, total) = (summaries.len(), summaries.len() + failed_files.len());
        ApplyResponse {
            op_id, edit_status: EditStatus::PartiallyCommitted,
            verify_status: if verify_requested { VerifyStatus::SkippedPartialCommit } else { VerifyStatus::NotRequested },
            files: summaries, failed_files: failed_files.clone(), ast_diagnostics: all_ast_diagnostics,
            error: Some(format!("partially committed {committed_n}/{total} file(s); fix failed_files only (do NOT re-apply committed files)")),
            verify_report: None,
        }
    };

    let tx_id = olem_proto::next_unique_id("tx");
    let journal_path = if let Some(dir) = tx_dir {
        fs::create_dir_all(dir)?;
        let (jpath, committed_target, state, op_id_field, receipt) = if let Some(meta) = commit_meta {
            let in_progress = final_response.edit_status == EditStatus::Committed && verify_requested;
            let rec = TxCommittedReceipt {
                op_id: meta.op_id.clone(), worktree_root: canon_root.clone(), edits_fingerprint: meta.edits_fingerprint.clone(),
                post_apply_hashes: post_apply_hashes.clone(), in_progress,
                active_verify_instance: if in_progress { meta.active_verify_instance.clone() } else { String::new() },
                active_verify_pid: if in_progress { meta.active_verify_pid } else { 0 },
                response: final_response.clone(), updated_at_secs: meta.updated_at_secs,
            };
            (prepared_journal_path_for_op(dir, &meta.op_id), Some(committed_journal_path_for_op(dir, &meta.op_id)), None, Some(meta.op_id.clone()), Some(rec))
        } else {
            (dir.join(format!("{tx_id}.journal")), None, Some("prepared".into()), request.op_id.clone(), None)
        };
        let jbytes = encode_journal_binary(&TxJournal { tx_id: tx_id.clone(), op_id: op_id_field, state, worktree_root: canon_root.clone(), entries: journal_entries.clone(), receipt })?;
        let prep_tmp = dir.join(format!(".preparing-{tx_id}.tmp"));
        let stage_res = (|| -> Result<()> {
            {
                let mut jf = fs::OpenOptions::new().write(true).create_new(true).open(&prep_tmp)?;
                jf.write_all(&jbytes)?;
                sync_temp_file_ordered(&jf)?;
            }
            fs::rename(&prep_tmp, &jpath)?;
            sync_dir_ordered(dir)
        })();
        if let Err(err) = stage_res { let _ = fs::remove_file(&prep_tmp); return Err(err); }
        Some((dir.to_path_buf(), jpath, committed_target))
    } else { None };

    let (mut committed_entries, mut parent_dirs) = (Vec::new(), BTreeSet::<PathBuf>::new());
    for (idx, (file, new_bytes, _, _, _, _)) in prepared_owned.iter().enumerate() {
        if let Some(p) = file.abs_path.parent() { parent_dirs.insert(fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())); }
        if let Err(err) = write_file_atomically(file, new_bytes) {
            let rb = rollback_journal_entries(&committed_entries);
            let mut errs = rb.errors;
            for pdir in &parent_dirs {
                if let Err(e) = sync_dir_checked(pdir) { errs.push(format!("parent sync '{}': {e}", pdir.display())); }
            }
            if errs.is_empty() && let Some((ref dir, ref jpath, _)) = journal_path {
                if let Err(e) = fs::remove_file(jpath) { errs.push(format!("journal unlink '{}': {e}", jpath.display())); }
                else if let Err(e) = sync_dir_checked(dir) { errs.push(format!("tx_dir sync '{}': {e}", dir.display())); }
            }
            let mut msg = format!("atomic commit aborted on '{}': {err}", file.rel_path);
            if !rb.warnings.is_empty() { msg.push_str(&format!(" | rollback warnings: {}", rb.warnings.join("; "))); }
            if !errs.is_empty() {
                anyhow::bail!("{msg} | CRITICAL rollback/journal persistence failure (journal retained): {}", errs.join("; "));
            }
            return Ok(aborted_outcome(&request, EditStatus::AbortedConflict, msg, vec![], failed_files));
        }
        committed_entries.push(journal_entries[idx].clone());
        if let Some(hook) = post_rename_hook { hook(idx, &file.rel_path)?; }
    }

    let finalize_res: Result<Option<PathBuf>> = (|| {
        let last_idx = parent_dirs.len().saturating_sub(1);
        for (i, pdir) in parent_dirs.iter().enumerate() {
            let res = if journal_path.is_none() && i == last_idx { sync_dir_checked(pdir) } else { sync_dir_ordered(pdir) };
            res.with_context(|| format!("failed to fsync parent dir '{}'", pdir.display()))?;
        }
        if let Some((ref dir, ref jpath, ref committed_target)) = journal_path {
            let ret = if let Some(cpath) = committed_target {
                fs::rename(jpath, cpath).with_context(|| format!("failed to mark journal committed '{}' -> '{}'", jpath.display(), cpath.display()))?;
                Some(cpath.clone())
            } else {
                fs::remove_file(jpath).with_context(|| format!("failed to unlink committed journal '{}'", jpath.display()))?;
                None
            };
            sync_dir_checked(dir).with_context(|| format!("failed to fsync tx_dir '{}'", dir.display()))?;
            return Ok(ret);
        }
        Ok(None)
    })();

    let committed_journal_path = match finalize_res {
        Ok(cpath) => cpath,
        Err(fin_err) => {
            let rb = rollback_journal_entries(&committed_entries);
            for pdir in &parent_dirs { let _ = sync_dir_checked(pdir); }
            if rb.errors.is_empty() && let Some((ref dir, ref jpath, ref committed_target)) = journal_path {
                let r1 = jpath.exists() && fs::remove_file(jpath).is_ok();
                let r2 = committed_target.as_ref().is_some_and(|c| c.exists() && fs::remove_file(c).is_ok());
                if r1 || r2 { let _ = sync_dir_checked(dir); }
            }
            anyhow::bail!("transaction durability finalization failed ({fin_err}); rollback_errors={:?}, rollback_warnings={:?}", rb.errors, rb.warnings);
        }
    };
    if let (Some(hook), Some(cpath)) = (post_commit_hook, committed_journal_path.as_ref()) { hook(cpath)?; }
    Ok(ApplyOutcome { response: final_response, post_apply_hashes, committed_journal_path })
}

pub fn recover_pending_journals(tx_dir: &Path) -> Result<Vec<String>> {
    if !tx_dir.exists() { return Ok(vec![]); }
    let (mut notes, mut errors, mut unlinked_any) = (Vec::new(), Vec::new(), false);
    for entry in fs::read_dir(tx_dir)? {
        let path = entry?.path();
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|e| e.to_str());
        if ext == Some("tmp") && (fname.starts_with(".preparing-") || fname.starts_with(".committed-")) {
            if fs::remove_file(&path).is_ok() { unlinked_any = true; }
            continue;
        }
        if ext != Some("journal") || fname.starts_with("committed-") { continue; }
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => { errors.push(format!("failed to read journal '{}': {e}", path.display())); continue; }
        };
        let journal = match decode_journal_bytes(&raw) {
            Ok(j) => j,
            Err(e) => { errors.push(format!("corrupt journal '{}': {e}", path.display())); continue; }
        };
        if journal.state.as_deref() == Some("committed") { continue; }
        let rb = rollback_journal_entries(&journal.entries);
        notes.push(format!("recovered journal {}", journal.tx_id));
        notes.extend(rb.warnings);
        if !rb.errors.is_empty() {
            errors.extend(rb.errors.into_iter().map(|e| format!("journal {}: {e}", journal.tx_id)));
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => unlinked_any = true,
            Err(e) => errors.push(format!("failed to remove recovered journal '{}': {e}", path.display())),
        }
    }
    if unlinked_any && let Err(e) = sync_dir_checked(tx_dir) {
        errors.push(format!("failed to sync tx_dir '{}': {e}", tx_dir.display()));
    }
    anyhow::ensure!(errors.is_empty(), "journal recovery incomplete: {}", errors.join("; "));
    Ok(notes)
}

fn short_hash(h: &str) -> String { h.get(..16).unwrap_or(h).to_string() }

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
        let d = fs::File::open(dir).with_context(|| format!("failed to open directory '{}' for fsync", dir.display()))?;
        d.sync_all().with_context(|| format!("failed to fsync directory '{}'", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn get_unix_mode(perms: &fs::Permissions) -> u32 {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; perms.mode() }
    #[cfg(not(unix))]
    { let _ = perms; 0o644 }
}

fn apply_unix_mode(file: &fs::File, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; file.set_permissions(fs::Permissions::from_mode(mode)) }
    #[cfg(not(unix))]
    { let _ = (file, mode); Ok(()) }
}

fn resolve_target_path(canon_root: &Path, rel: &str, allow_missing: bool) -> Result<PathBuf> {
    let candidate = if Path::new(rel).is_absolute() { PathBuf::from(rel) } else { canon_root.join(rel) };
    if candidate.exists() {
        let canon = fs::canonicalize(&candidate).with_context(|| format!("failed to canonicalize '{rel}'"))?;
        anyhow::ensure!(canon.starts_with(canon_root), "path '{rel}' escapes workspace root");
        return Ok(canon);
    }
    anyhow::ensure!(allow_missing, "target file '{rel}' does not exist");
    let mut ancestor = candidate.parent();
    while let Some(anc) = ancestor {
        if anc.exists() {
            let canon_anc = fs::canonicalize(anc)?;
            anyhow::ensure!(canon_anc.starts_with(canon_root), "path '{rel}' escapes workspace root");
            let suffix = candidate.strip_prefix(anc)?;
            anyhow::ensure!(!suffix.components().any(|c| matches!(c, std::path::Component::ParentDir)), "path '{rel}' contains '..' components");
            return Ok(canon_anc.join(suffix));
        }
        ancestor = anc.parent();
    }
    anyhow::bail!("cannot resolve parent directory for '{rel}'")
}

fn compute_post_edit_locations(file: &mut StagedFile) -> (Vec<String>, Vec<String>) {
    let (old_l, new_l): (Vec<&str>, Vec<&str>) = (file.decoded.text.lines().collect(), file.current_text.lines().collect());
    if new_l.is_empty() { return (vec![], vec![]); }
    let mut prefix = 0usize;
    while prefix < old_l.len() && prefix < new_l.len() && old_l[prefix] == new_l[prefix] { prefix += 1; }
    let (mut oe, mut ne) = (old_l.len(), new_l.len());
    while oe > prefix && ne > prefix && old_l[oe - 1] == new_l[ne - 1] { oe -= 1; ne -= 1; }
    let start_line = (prefix + 1).min(new_l.len());
    let end_line = ne.max(start_line).min(new_l.len());
    let range = if start_line == end_line { format!("L{start_line}") } else { format!("L{start_line}-L{end_line}") };
    let syms = file.symbols().iter()
        .filter(|s| s.kind != "impl" && s.start_line <= end_line && s.end_line >= start_line)
        .take(8).map(|s| format!("{} (L{}-L{})", s.qualified_name, s.start_line, s.end_line)).collect();
    (vec![range], syms)
}

fn find_import_insert_offset(grammar: GrammarId, text: &str) -> usize {
    let mut pos = 0usize;
    for seg in text.split_inclusive('\n') {
        let t = seg.trim();
        let keep = t.is_empty() || t.starts_with("#!") || t.starts_with("//!")
            || (grammar == GrammarId::Rust && t.starts_with("#!["))
            || (matches!(grammar, GrammarId::Go | GrammarId::Java) && t.starts_with("package "));
        if keep { pos += seg.len(); } else { break; }
    }
    pos
}

fn format_symbol_not_found_err(file: &mut StagedFile, symbol: &str) -> String {
    let available: Vec<String> = file.symbols().iter().take(12).map(|s| format!("{} (L{}-L{})", s.qualified_name, s.start_line, s.end_line)).collect();
    let lower = symbol.to_ascii_lowercase();
    let extra = if lower.contains("import") || lower.contains("use") {
        format!("\nHint: use symbol=\"imports\" to edit the top-of-file import block.\nFile header:\n{}", numbered_context_snippet(&file.current_text, 4, 4))
    } else { String::new() };
    format!("symbol '{symbol}' not found in '{}'. Available symbols: [{}]{extra}", file.rel_path, available.join(", "))
}

fn insert_imports_at_top(file: &mut StagedFile, text: &str) {
    let pos = find_import_insert_offset(file.grammar, &file.current_text);
    let mut payload = String::new();
    if pos > 0 && !file.current_text[..pos].ends_with('\n') { payload.push('\n'); }
    payload.push_str(text.trim_end_matches('\n'));
    payload.push('\n');
    if pos < file.current_text.len() && !file.current_text[pos..].starts_with('\n') { payload.push('\n'); }
    file.replace_range(pos, pos, &payload);
}

fn find_unique_symbol(file: &mut StagedFile, symbol: &str) -> Result<olem_graph::SymbolSpan> {
    let spans = file.find_symbols(symbol);
    if spans.is_empty() {
        anyhow::bail!("{}", format_symbol_not_found_err(file, symbol));
    }
    if spans.len() > 1 {
        let desc: Vec<String> = spans.iter().map(|s| format!("{} (L{}-L{})", s.qualified_name, s.start_line, s.end_line)).collect();
        anyhow::bail!("ambiguous symbol '{}' in '{}': matched {} spans [{}]; specify a qualified name", symbol, file.rel_path, spans.len(), desc.join(", "));
    }
    Ok(spans.into_iter().next().unwrap())
}

fn apply_symbol_replacement(file: &mut StagedFile, symbol: &str, replacement: &str) -> Result<()> {
    let normalized_rep = replacement.replace("\r\n", "\n");
    if symbol == "imports" || symbol == "__imports__" {
        if let Some(span) = file.import_span() {
            file.replace_range(span.start_byte, span.end_byte, normalized_rep.trim_end_matches('\n'));
        } else {
            insert_imports_at_top(file, &normalized_rep);
        }
        return Ok(());
    }
    let span = find_unique_symbol(file, symbol)?;
    let (attr_start_byte, _) = leading_attributed_start_byte(&file.current_text, span.start_byte);
    let sym_line_start_byte = file.current_text[..span.start_byte].rfind('\n').map_or(0, |i| i + 1);
    let line_indent = &file.current_text[sym_line_start_byte..span.start_byte];
    let is_pure_indent = !line_indent.is_empty() && line_indent.chars().all(|c| c == ' ' || c == '\t');
    let mut final_rep = normalized_rep;
    if final_rep.ends_with('\n') && file.current_text.as_bytes().get(span.end_byte) == Some(&b'\n') {
        final_rep.pop();
    }
    let rep_trimmed = final_rep.trim_start_matches([' ', '\t']);
    let rep_has_doc_or_attr = ["///", "/**", "#[", "@"].iter().any(|p| rep_trimmed.starts_with(p));
    let effective_start = if attr_start_byte < sym_line_start_byte && rep_has_doc_or_attr {
        if !final_rep.starts_with([' ', '\t']) && is_pure_indent && file.current_text[attr_start_byte..].starts_with(line_indent) {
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
    let first_code = rep.lines().map(str::trim)
        .find(|l| !l.is_empty() && !["//", "#", "/*", "*", "@"].iter().any(|p| l.starts_with(p)))
        .unwrap_or("");
    const DECL_PREFIXES: &[&str] = &[
        "pub ", "pub(", "async ", "unsafe ", "const ", "extern ", "fn ", "struct ", "enum ",
        "trait ", "impl", "type ", "static ", "mod ", "def ", "class ", "function ", "export ",
        "interface ", "func ", "public ", "private ", "protected ", "default ",
    ];
    DECL_PREFIXES.iter().any(|p| first_code.starts_with(p))
}

fn apply_symbol_insert(file: &mut StagedFile, symbol: &str, insert: &str, before: bool) -> Result<()> {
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
        (leading_attributed_start_byte(&file.current_text, span.start_byte).0, normalized_ins)
    } else {
        let line_end = file.current_text[span.end_byte..]
            .find('\n')
            .map_or(file.current_text.len(), |nl| span.end_byte + nl + 1);
        let mut p = String::new();
        if line_end > 0 && !file.current_text[..line_end].ends_with('\n') { p.push('\n'); }
        p.push_str(&normalized_ins);
        (line_end, p)
    };
    if !payload.ends_with('\n') { payload.push('\n'); }
    file.replace_range(pos, pos, &payload);
    Ok(())
}

fn format_block_failure_context(text: &str, target: &str, hint_line: Option<usize>) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() { return "\nActual file is empty.".into(); }
    let center = hint_line.map(|h| h.clamp(1, lines.len())).unwrap_or_else(|| {
        let toks: Vec<&str> = target.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("")
            .split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|t| t.len() >= 2).collect();
        if toks.is_empty() { return 1; }
        lines.iter().enumerate().max_by_key(|(_, l)| toks.iter().filter(|t| l.contains(**t)).count()).map_or(1, |(i, _)| i + 1)
    });
    format!("\nActual file lines near L{}-L{}:\n{}", center.saturating_sub(2).max(1), (center + 2).min(lines.len()), numbered_context_snippet(text, center, 2))
}

fn resolve_block_spans(file: &StagedFile, idx: usize, block: &TextBlock, target: &str, replacement: &str) -> Result<Vec<(usize, usize, String)>> {
    const MAX_DRIFT_LINES: usize = 50;
    let rep_for_tolerant = |s: usize, e: usize| {
        let r = if file.current_text[s..e].ends_with('\n') && !replacement.ends_with('\n') { format!("{replacement}\n") } else { replacement.into() };
        (s, e, r)
    };
    let (scope_start, scope_end) = file.line_bounds_to_byte_range(block.start_line, block.end_line);
    let exact_hits: Vec<usize> = file.current_text[scope_start..scope_end].match_indices(target).map(|(o, _)| scope_start + o).collect();
    if !exact_hits.is_empty() {
        if exact_hits.len() > 1 && !block.replace_all {
            let ls: Vec<String> = exact_hits.iter().map(|o| format!("L{}", file.byte_offset_to_line(*o))).collect();
            anyhow::bail!("ambiguous target in '{}' (block #{idx}): matched {} occurrences at [{}]; provide more context, line bounds, or replace_all=true{}", file.rel_path, exact_hits.len(), ls.join(", "), format_block_failure_context(&file.current_text, target, block.start_line));
        }
        return Ok(if block.replace_all { exact_hits.into_iter().map(|p| (p, p + target.len(), replacement.into())).collect() } else { vec![(exact_hits[0], exact_hits[0] + target.len(), replacement.into())] });
    }
    let tolerant_hits = find_whitespace_tolerant_matches(&file.current_text, &file.line_offsets, target, block.start_line, block.end_line);
    if !tolerant_hits.is_empty() {
        if tolerant_hits.len() > 1 && !block.replace_all {
            let ls: Vec<String> = tolerant_hits.iter().map(|(s, _)| format!("L{}", file.byte_offset_to_line(*s))).collect();
            anyhow::bail!("ambiguous whitespace-tolerant match in '{}' (block #{idx}): matched {} occurrences at [{}]{}", file.rel_path, tolerant_hits.len(), ls.join(", "), format_block_failure_context(&file.current_text, target, block.start_line));
        }
        return Ok(tolerant_hits.into_iter().map(|(s, e)| rep_for_tolerant(s, e)).collect());
    }
    if block.start_line.is_some() || block.end_line.is_some() {
        let hint_line = block.start_line.or(block.end_line).unwrap_or(1);
        let full_exact: Vec<usize> = file.current_text.match_indices(target).map(|(o, _)| o).collect();
        if full_exact.len() == 1 && file.byte_offset_to_line(full_exact[0]).abs_diff(hint_line) <= MAX_DRIFT_LINES {
            return Ok(vec![(full_exact[0], full_exact[0] + target.len(), replacement.into())]);
        }
        let full_tol = find_whitespace_tolerant_matches(&file.current_text, &file.line_offsets, target, None, None);
        if full_tol.len() == 1 && file.byte_offset_to_line(full_tol[0].0).abs_diff(hint_line) <= MAX_DRIFT_LINES {
            return Ok(vec![rep_for_tolerant(full_tol[0].0, full_tol[0].1)]);
        }
    }
    let sym_hint = if !target.contains('\n') && (target.contains("::") || ["impl ", "fn ", "pub fn "].iter().any(|p| target.starts_with(p))) {
        "\nHint: 'target' matches literal source lines; to replace a function/type by name, use {\"path\": \"...\", \"symbol\": \"...\", \"replacement\": \"...\"} instead."
    } else { "" };
    anyhow::bail!("target block #{idx} not found in '{}' (tried exact, whitespace-tolerant, and <=50-line drift recovery){sym_hint}{}", file.rel_path, format_block_failure_context(&file.current_text, target, block.start_line));
}

fn spans_overlap_occupied(occupied: &BTreeMap<usize, usize>, start: usize, end: usize) -> bool {
    occupied.range(..=start).next_back().is_some_and(|(_, &pe)| pe > start)
        || occupied.range(start..).next().is_some_and(|(&ns, _)| ns < end)
}

fn apply_block_replacements(file: &mut StagedFile, blocks: &[TextBlock]) -> Result<()> {
    anyhow::ensure!(!blocks.is_empty(), "empty blocks list for '{}'", file.rel_path);
    for (idx, block) in blocks.iter().enumerate() {
        let (target, replacement) = (block.target.replace("\r\n", "\n"), block.replacement.replace("\r\n", "\n"));
        anyhow::ensure!(!target.is_empty(), "block #{idx} in '{}' has empty target", file.rel_path);
        let resolved = resolve_block_spans(file, idx, block, &target, &replacement)?;
        file.replace_ranges_batch(resolved);
    }
    Ok(())
}

fn short_rev(hash: &str) -> String { hash.chars().take(6).collect() }

fn map_old_end_to_new(edits: &[ByteEdit], old_end: usize) -> Option<usize> {
    let mut cur = old_end;
    for e in edits {
        if cur <= e.pos { continue; }
        if cur >= e.pos + e.deleted_len { cur = cur - e.deleted_len + e.inserted_len; } else { return None; }
    }
    Some(cur)
}

const SNAP_CLOSERS: &[&str] = &["}", "};", "},", "})", "});", "}),", ")", ");", "),", "]", "];", "],"];

fn try_snap_trailing_closers(file: &mut StagedFile, file_edits: &[&FileEdit]) -> Option<Vec<String>> {
    if !file_edits.iter().all(|e| matches!(e, FileEdit::ReplaceLines { .. })) { return None; }
    let line_count = file.original_line_count();
    let (mut notes, mut owned) = (Vec::new(), Vec::with_capacity(file_edits.len()));
    for edit in file_edits {
        let FileEdit::ReplaceLines { path, start_line, end_line, replacement, rev } = edit else { return None };
        let mut end = *end_line;
        if end < line_count {
            let norm = replacement.replace("\r\n", "\n");
            let last = norm.trim_end_matches('\n').rsplit('\n').next().unwrap_or("").trim_end();
            let (s, e) = file.original_line_bounds_to_byte_range(Some(end + 1), Some(end + 1));
            let next = file.decoded.text[s..e].trim_end();
            if last == next && SNAP_CLOSERS.contains(&last.trim()) {
                notes.push(format!("end_line auto-extended L{start_line}-L{end} -> L{start_line}-L{}: replacement already ends with the closing `{}` found at L{}", end + 1, last.trim(), end + 1));
                end += 1;
            }
        }
        owned.push(FileEdit::ReplaceLines { path: path.clone(), start_line: *start_line, end_line: end, replacement: replacement.clone(), rev: rev.clone() });
    }
    if notes.is_empty() { return None; }
    file.current_text = file.decoded.text.clone();
    file.line_offsets = file.original_line_offsets.clone();
    file.edits_log.clear();
    file.syntax = StagedSyntax::new(file.grammar, &file.current_text);
    let refs: Vec<&FileEdit> = owned.iter().collect();
    (apply_line_replacements_batch(file, &refs).is_ok() && check_ast_regression(file).is_none()).then_some(notes)
}

fn apply_line_replacements_batch(file: &mut StagedFile, edits: &[&FileEdit]) -> Result<()> {
    let (path, current, line_count) = (file.rel_path.clone(), short_rev(&file.original_hash), file.original_line_count());
    let (mut occupied, mut batch) = (BTreeMap::new(), Vec::with_capacity(edits.len()));
    for edit in edits {
        let FileEdit::ReplaceLines { start_line, end_line, replacement, rev, .. } = edit else { continue };
        let Some(rev) = rev.as_deref().map(str::trim).filter(|r| !r.is_empty()) else {
            anyhow::bail!("line-range edit needs \"rev\" from the \"=== Slice … rev=xxxxxx ===\" header of the read that showed these lines; re-read \"{path}:{start_line}-{end_line}\" or use {{path,target,replacement}}");
        };
        anyhow::ensure!(rev.eq_ignore_ascii_case(&current), "stale rev {rev} (file is now {current}): \"{path}\" changed since it was read; re-read \"{path}:{start_line}-{end_line}\"");
        anyhow::ensure!(*start_line >= 1 && *start_line <= *end_line && *end_line <= line_count, "line range L{start_line}-L{end_line} is out of range for '{path}' ({line_count} lines)");
        let (old_s, old_e) = file.original_line_bounds_to_byte_range(Some(*start_line), Some(*end_line));
        let ended_nl = file.decoded.text[old_s..old_e].ends_with('\n');
        let (ns, ne) = if file.edits_log.is_empty() { (old_s, old_e) } else {
            let (Some(ns), Some(ne)) = (map_old_offset_to_new(&file.edits_log, old_s), map_old_end_to_new(&file.edits_log, old_e)) else {
                anyhow::bail!("line range L{start_line}-L{end_line} overlaps an earlier edit in this request");
            };
            (ns, ne)
        };
        anyhow::ensure!(ns <= ne && ne <= file.current_text.len() && !spans_overlap_occupied(&occupied, ns, ne), "line range L{start_line}-L{end_line} overlaps an earlier edit in this request");
        occupied.insert(ns, ne);
        let mut rep = replacement.replace("\r\n", "\n");
        if ended_nl && !rep.is_empty() && !rep.ends_with('\n') { rep.push('\n'); }
        batch.push((ns, ne, rep));
    }
    batch.sort_by_key(|(s, e, _)| (*s, *e));
    file.replace_ranges_batch(batch);
    Ok(())
}

#[inline]
fn fnv1a_trimmed(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3))
}

fn find_whitespace_tolerant_matches(text: &str, line_offsets: &[usize], target: &str, start_line: Option<usize>, end_line: Option<usize>) -> Vec<(usize, usize)> {
    let target_lines: Vec<&str> = target.lines().map(str::trim).collect();
    let k = target_lines.len();
    let total_lines = line_count_from_offsets(line_offsets, text.len());
    let (min_idx, max_ex) = (start_line.unwrap_or(1).saturating_sub(1), end_line.unwrap_or(total_lines).min(total_lines));
    if k == 0 || k > max_ex || min_idx + k > max_ex { return vec![]; }
    let span_of = |i: usize| {
        let s = line_offsets[i];
        let e = line_offsets.get(i + 1).copied().unwrap_or(text.len());
        (s, e, text[s..e].trim_end_matches(['\r', '\n']).trim())
    };
    let (first_h, last_h) = (fnv1a_trimmed(target_lines[0]), fnv1a_trimmed(target_lines[k - 1]));
    let (mut matches, mut i) = (Vec::new(), min_idx);
    while i + k <= max_ex {
        let (sb, _, fs) = span_of(i);
        if fnv1a_trimmed(fs) != first_h || fs != target_lines[0] { i += 1; continue; }
        let (_, eb, ls) = span_of(i + k - 1);
        if k > 1 && (fnv1a_trimmed(ls) != last_h || ls != target_lines[k - 1]) { i += 1; continue; }
        if (1..k.saturating_sub(1)).all(|j| span_of(i + j).2 == target_lines[j]) {
            matches.push((sb, eb));
            i += k;
        } else { i += 1; }
    }
    matches
}

fn char_col_at_byte(text: &str, line_offsets: &[usize], row: usize, byte_offset: usize) -> usize {
    let ls = line_offsets.get(row).copied().unwrap_or(0);
    let mut end = byte_offset.min(text.len());
    while end > ls && !text.is_char_boundary(end) { end -= 1; }
    text[ls..end].chars().count() + 1
}

fn collect_syntax_errors(node: Node<'_>, text: &str, line_offsets: &[usize], out: &mut Vec<SyntaxErrorSite>) {
    if !node.has_error() && !node.is_missing() && !node.is_error() { return; }
    if node.is_missing() || node.is_error() {
        let pos = node.start_position();
        out.push(SyntaxErrorSite {
            start_byte: node.start_byte(), end_byte: node.end_byte(), line: pos.row + 1,
            column: char_col_at_byte(text, line_offsets, pos.row, node.start_byte()),
            kind: if node.is_missing() { format!("MISSING({})", node.kind()) } else { "ERROR".into() },
        });
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) { collect_syntax_errors(child, text, line_offsets, out); }
}

fn delimiter_imbalance(tree: &Tree, text: &str) -> [usize; 3] {
    fn walk(node: Node<'_>, text: &str, bal: &mut [i64; 3]) {
        let k = node.kind();
        if k.contains("comment") || k.contains("string") || matches!(k, "char_literal" | "raw_string_literal" | "template_string") { return; }
        if node.child_count() == 0 {
            match &text[node.start_byte()..node.end_byte()] {
                "{" => bal[0] += 1, "}" => bal[0] -= 1, "(" => bal[1] += 1, ")" => bal[1] -= 1, "[" => bal[2] += 1, "]" => bal[2] -= 1, _ => {}
            }
            return;
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) { walk(ch, text, bal); }
    }
    let mut bal = [0i64; 3];
    walk(tree.root_node(), text, &mut bal);
    [bal[0].unsigned_abs() as usize, bal[1].unsigned_abs() as usize, bal[2].unsigned_abs() as usize]
}

fn map_old_offset_to_new(edits: &[ByteEdit], old_off: usize) -> Option<usize> {
    let mut cur = old_off;
    for e in edits {
        if cur < e.pos { continue; }
        if e.deleted_len == 0 { cur += e.inserted_len; }
        else if cur >= e.pos + e.deleted_len { cur = cur - e.deleted_len + e.inserted_len; }
        else { return None; }
    }
    Some(cur)
}

fn compute_edited_new_ranges(edits: &[ByteEdit]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for e in edits {
        let (del_end, ins_end) = (e.pos + e.deleted_len, e.pos + e.inserted_len);
        let mut next: Vec<(usize, usize)> = ranges.into_iter().map(|(rs, re)| {
            if re <= e.pos { (rs, re) }
            else if rs >= del_end { (rs - e.deleted_len + e.inserted_len, re - e.deleted_len + e.inserted_len) }
            else { (rs.min(e.pos), if re > del_end { re - e.deleted_len + e.inserted_len } else { ins_end }) }
        }).collect();
        next.push((e.pos, ins_end));
        next.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(next.len());
        for (s, end) in next {
            if let Some(last) = merged.last_mut() && s <= last.1 { last.1 = last.1.max(end); } else { merged.push((s, end)); }
        }
        ranges = merged;
    }
    ranges
}

fn error_touches_edited_range(err: &SyntaxErrorSite, edited_ranges: &[(usize, usize)]) -> bool {
    edited_ranges.iter().any(|&(es, ee)| {
        if err.start_byte == err.end_byte { err.start_byte >= es && err.start_byte <= ee }
        else if es == ee { err.start_byte <= es && err.end_byte >= ee }
        else { err.start_byte < ee && err.end_byte > es }
    })
}

fn check_sfc_script_ast_regression(file: &StagedFile) -> Option<AstDiagnostic> {
    let old_blocks = olem_graph::extract_sfc_script_blocks(&file.decoded.text);
    let new_blocks = olem_graph::extract_sfc_script_blocks(&file.current_text);
    let mut old_err_count = 0usize;
    for blk in &old_blocks {
        let body = &file.decoded.text[blk.body_start_byte..blk.body_end_byte];
        if let Some(tree) = olem_graph::parse_tree(blk.grammar, body) {
            let offs = build_line_offsets(body);
            let mut sites = Vec::new();
            collect_syntax_errors(tree.root_node(), body, &offs, &mut sites);
            old_err_count += sites.len();
        }
    }
    let mut new_sites_mapped: Vec<SyntaxErrorSite> = Vec::new();
    for blk in &new_blocks {
        let body = &file.current_text[blk.body_start_byte..blk.body_end_byte];
        if let Some(tree) = olem_graph::parse_tree(blk.grammar, body) {
            let offs = build_line_offsets(body);
            let mut sites = Vec::new();
            collect_syntax_errors(tree.root_node(), body, &offs, &mut sites);
            for mut s in sites {
                s.line += blk.start_line_offset;
                s.start_byte += blk.body_start_byte;
                s.end_byte += blk.body_start_byte;
                new_sites_mapped.push(s);
            }
        }
    }
    if new_sites_mapped.len() > old_err_count
        && let Some(first_new) = new_sites_mapped.first()
    {
        return Some(AstDiagnostic {
            path: file.rel_path.clone(),
            grammar: file.grammar,
            baseline_errors: old_err_count,
            new_errors: new_sites_mapped.len(),
            line: first_new.line,
            column: first_new.column,
            kind: first_new.kind.clone(),
            context_snippet: numbered_context_snippet(&file.current_text, first_new.line, 5),
        });
    }
    None
}

fn check_ast_regression(file: &mut StagedFile) -> Option<AstDiagnostic> {
    if matches!(file.grammar, GrammarId::Vue | GrammarId::Svelte) {
        return check_sfc_script_ast_regression(file);
    }
    file.syntax.refresh(&file.current_text);
    let (baseline_tree, new_tree) = (file.syntax.baseline.as_ref()?, file.syntax.current.as_ref()?);
    let (mut baseline_sites, mut new_sites) = (Vec::new(), Vec::new());
    collect_syntax_errors(baseline_tree.root_node(), &file.decoded.text, &file.original_line_offsets, &mut baseline_sites);
    collect_syntax_errors(new_tree.root_node(), &file.current_text, &file.line_offsets, &mut new_sites);
    let edited_ranges = compute_edited_new_ranges(&file.edits_log);
    let delim_regressed = delimiter_imbalance(new_tree, &file.current_text).iter()
        .zip(delimiter_imbalance(baseline_tree, &file.decoded.text).iter()).any(|(n, b)| n > b);
    if new_sites.is_empty() && !delim_regressed { return None; }

    let mut used_baseline = vec![false; baseline_sites.len()];
    let mut offending = None;
    for s in &new_sites {
        if error_touches_edited_range(s, &edited_ranges) { offending = Some(s); break; }
        let cur_slice = file.current_text.get(s.start_byte..s.end_byte).unwrap_or("");
        if let Some(idx) = baseline_sites.iter().enumerate().position(|(i, b)| {
            !used_baseline[i] && b.kind == s.kind
                && cur_slice == file.decoded.text.get(b.start_byte..b.end_byte).unwrap_or("")
                && map_old_offset_to_new(&file.edits_log, b.start_byte) == Some(s.start_byte)
                && map_old_end_to_new(&file.edits_log, b.end_byte) == Some(s.end_byte)
        }) {
            used_baseline[idx] = true;
        } else { offending = Some(s); break; }
    }
    if let Some(first_new) = offending {
        return Some(AstDiagnostic {
            path: file.rel_path.clone(), grammar: file.grammar, baseline_errors: baseline_sites.len(),
            new_errors: new_sites.len(), line: first_new.line, column: first_new.column,
            kind: first_new.kind.clone(), context_snippet: numbered_context_snippet(&file.current_text, first_new.line, 5),
        });
    }
    if delim_regressed {
        let line = edited_ranges.first().map_or(1, |(s, _)| file.byte_offset_to_line(*s));
        return Some(AstDiagnostic {
            path: file.rel_path.clone(), grammar: file.grammar, baseline_errors: baseline_sites.len(),
            new_errors: new_sites.len().max(baseline_sites.len() + 1), line, column: 1,
            kind: "DELIMITER_IMBALANCE".into(), context_snippet: numbered_context_snippet(&file.current_text, line, 5),
        });
    }
    None
}

fn numbered_context_snippet(text: &str, center_line: usize, radius: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() { return String::new(); }
    let (start, end) = (center_line.saturating_sub(radius + 1), (center_line + radius).min(lines.len()));
    let (safe, _) = olem_firewall::redact_secrets_keep_lines(&lines[start..end].join("\n"));
    let mut out = String::new();
    for (idx, line) in safe.lines().enumerate() {
        let ln = start + idx + 1;
        out.push_str(&format!("{}{ln}|{line}\n", if ln == center_line { ">" } else { " " }));
    }
    out.trim_end().to_string()
}

fn sync_temp_file_ordered(f: &fs::File) -> std::io::Result<()> {
    if std::env::var("OLEM_STRICT_FSYNC").ok().as_deref() == Some("1") { return f.sync_all(); }
    #[cfg(target_os = "macos")]
    if unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(f), libc::F_BARRIERFSYNC) } == 0 { return Ok(()); }
    f.sync_all()
}

fn validate_prepared_file(canon_root: &Path, file: &StagedFile) -> Result<()> {
    let resolved = resolve_target_path(canon_root, &file.rel_path, !file.existed_before)?;
    anyhow::ensure!(resolved == file.abs_path && !is_sensitive_path(&resolved), "concurrent target path change detected on '{}'", file.rel_path);
    if file.existed_before {
        let (exp_m, cur_m) = (file.original_mode & 0o7777, get_unix_mode(&fs::metadata(&resolved)?.permissions()) & 0o7777);
        anyhow::ensure!(cur_m == exp_m, "concurrent external permission change detected on '{}' ({exp_m:o} -> {cur_m:o}) before rename", file.rel_path);
        anyhow::ensure!(blake3::hash(&fs::read(&resolved)?).to_hex().as_str() == file.original_hash, "concurrent external modification detected on '{}' before rename", file.rel_path);
    } else {
        anyhow::ensure!(fs::symlink_metadata(&resolved).is_err(), "concurrent external file creation detected on '{}' before rename", file.rel_path);
    }
    Ok(())
}

fn write_file_atomically(file: &StagedFile, new_bytes: &[u8]) -> Result<()> {
    let parent = file.abs_path.parent().ok_or_else(|| anyhow::anyhow!("target file has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let tmp_path = parent.join(format!(".olem-atomic-stage-{}-{}.tmp", std::process::id(), olem_proto::next_unique_id("")));
    let res = (|| -> Result<()> {
        {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
            f.write_all(new_bytes)?;
            apply_unix_mode(&f, file.original_mode)?;
            sync_temp_file_ordered(&f)?;
        }
        validate_prepared_file(&file.canon_root, file)?;
        fs::rename(&tmp_path, &file.abs_path)?;
        Ok(())
    })();
    if res.is_err() { let _ = fs::remove_file(&tmp_path); }
    res
}

fn rollback_journal_entries(entries: &[TxJournalEntry]) -> RollbackOutcome {
    let (mut outcome, mut dirty_parents) = (RollbackOutcome::default(), BTreeSet::<PathBuf>::new());
    for entry in entries.iter().rev() {
        if !entry.abs_path.exists() {
            if entry.existed_before { outcome.warnings.push(format!("target '{}' was externally removed before rollback", entry.rel_path)); }
            continue;
        }
        let meta = match fs::metadata(&entry.abs_path) {
            Ok(m) => m,
            Err(e) => { outcome.errors.push(format!("failed to stat '{}' during rollback: {e}", entry.rel_path)); continue; }
        };
        let disk_bytes = match fs::read(&entry.abs_path) {
            Ok(b) => b,
            Err(e) => { outcome.errors.push(format!("failed to read '{}' during rollback: {e}", entry.rel_path)); continue; }
        };
        let (disk_hash, cur_m, exp_m) = (blake3::hash(&disk_bytes).to_hex().to_string(), get_unix_mode(&meta.permissions()) & 0o7777, entry.original_mode & 0o7777);
        if entry.existed_before && disk_hash == entry.original_hash && cur_m == exp_m { continue; }
        if disk_hash != entry.target_new_hash {
            outcome.warnings.push(format!("preserved concurrent user version of '{}' during three-state rollback", entry.rel_path));
            continue;
        }
        let mode_ok = if entry.existed_before { cur_m == exp_m } else { (cur_m & 0o777) == (exp_m & 0o777) };
        if !mode_ok {
            outcome.warnings.push(format!("preserved concurrent user permission change on '{}' ({exp_m:o} -> {cur_m:o}) during three-state rollback", entry.rel_path));
            continue;
        }
        let Some(parent) = entry.abs_path.parent() else {
            outcome.errors.push(format!("missing parent directory for '{}' during rollback", entry.rel_path));
            continue;
        };
        let norm_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        if !entry.existed_before {
            if let Err(e) = fs::remove_file(&entry.abs_path) {
                outcome.errors.push(format!("failed to unlink newly created '{}' during rollback: {e}", entry.rel_path));
                continue;
            }
            let mut sync_t = norm_parent;
            for dir in &entry.created_dirs {
                if fs::remove_dir(dir).is_ok() && let Some(p) = dir.parent() { sync_t = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()); }
            }
            dirty_parents.insert(sync_t);
            continue;
        }
        let tmp = parent.join(format!(".olem-atomic-stage-rb-{}-{}.tmp", std::process::id(), olem_proto::next_unique_id("")));
        let restore_res = (|| -> Result<()> {
            {
                let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                f.write_all(&entry.original_bytes)?;
                apply_unix_mode(&f, entry.original_mode)?;
                sync_temp_file_ordered(&f)?;
            }
            fs::rename(&tmp, &entry.abs_path)?;
            Ok(())
        })();
        match restore_res {
            Ok(()) => { dirty_parents.insert(norm_parent); }
            Err(e) => { let _ = fs::remove_file(&tmp); outcome.errors.push(format!("failed to restore '{}' during rollback: {e}", entry.rel_path)); }
        }
    }
    for parent in dirty_parents {
        if let Err(e) = sync_dir_checked(&parent) { outcome.errors.push(format!("failed to sync parent dir '{}' during rollback: {e}", parent.display())); }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn run_edits(root: &Path, edits: Vec<FileEdit>) -> ApplyResponse {
        apply_edits(root, &ApplyRequest { op_id: None, worktree_root: None, edits, verify: None, best_effort: false }).unwrap()
    }
    fn blk(target: &str, replacement: &str, start_line: Option<usize>, end_line: Option<usize>) -> TextBlock {
        TextBlock { target: target.into(), replacement: replacement.into(), start_line, end_line, replace_all: false }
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
            op_id: Some("op-crash-1".into()), worktree_root: None, verify: None, best_effort: false,
            edits: vec![
                FileEdit::ReplaceBlocks { path: "src/a.rs".into(), blocks: vec![blk("{ 1 }", "{ 10 }", None, None)] },
                FileEdit::CreateFile { path: "src/newdir/c.rs".into(), create: "pub fn c() -> i32 { 3 }\n".into(), overwrite: false },
                FileEdit::ReplaceBlocks { path: "src/b.rs".into(), blocks: vec![blk("{ 2 }", "{ 20 }", None, None)] },
            ],
        };
        let hook = |idx: usize, _: &str| if idx == 1 { anyhow::bail!("simulated power loss") } else { Ok(()) };
        assert!(apply_edits_with_tx_and_hook(root, Some(&tx_dir), &req, Some(&hook)).is_err());
        assert_eq!(fs::read_to_string(&a_path).unwrap(), "pub fn a() -> i32 { 10 }\n");
        assert!(root.join("src/newdir/c.rs").exists());
        let jfiles: Vec<_> = fs::read_dir(&tx_dir).unwrap().flatten().filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("journal")).collect();
        assert!(jfiles.len() == 1 && fs::read(jfiles[0].path()).unwrap().starts_with(JOURNAL_BIN_MAGIC));
        assert!(!recover_pending_journals(&tx_dir).unwrap().is_empty());
        assert_eq!(fs::read_to_string(&a_path).unwrap(), "pub fn a() -> i32 { 1 }\n");
        assert!(!root.join("src/newdir/c.rs").exists() && !root.join("src/newdir").exists());
    }

    #[test]
    fn preserves_crlf_bom_and_gb18030_encoding_and_whitespace_tolerant_blocks() {
        let dir = tempdir().unwrap();
        let crlf_path = dir.path().join("win.rs");
        fs::write(&crlf_path, "\u{feff}pub fn f() -> i32 {\r\n    let x = 1;\r\n    x\r\n}\r\n").unwrap();
        let resp = run_edits(dir.path(), vec![FileEdit::ReplaceBlocks {
            path: "win.rs".into(), blocks: vec![blk("let x = 1;\nx", "    let x = 42;\n    x", Some(1), Some(4))],
        }]);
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
        let resp = run_edits(dir.path(), vec![FileEdit::ReplaceSymbolBody {
            path: "srv.go".into(), symbol: "Server.Close".into(),
            replacement: "func (s *Server) Close() error {\n\tprintln(\"ok\")\n\treturn nil\n}".into(),
        }]);
        assert!(resp.edit_status == EditStatus::Committed && fs::read_to_string(&go_file).unwrap().contains("println(\"ok\")"));
        let stale = run_edits(dir.path(), vec![FileEdit::ReplaceLines {
            path: "srv.go".into(), start_line: 1, end_line: 1, replacement: "package other".into(), rev: Some("000000".into()),
        }]);
        assert_eq!(stale.edit_status, EditStatus::AbortedConflict);
    }

    const SNAP_BASE: &str = "pub fn f(x: i32) -> i32 {\n    if x > 0 {\n        return x + 1;\n    }\n    0\n}\n";

    fn snap_edit(end_line: usize, replacement: &str) -> FileEdit {
        let rev = short_rev(&blake3::hash(SNAP_BASE.as_bytes()).to_hex());
        FileEdit::ReplaceLines { path: "s.rs".into(), start_line: 3, end_line, replacement: replacement.into(), rev: Some(rev) }
    }

    #[test]
    fn trailing_closer_under_inclusion_is_auto_snapped_with_note() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("s.rs");
        fs::write(&file, SNAP_BASE).unwrap();
        let resp = run_edits(dir.path(), vec![snap_edit(3, "        return x + 2;\n    }")]);
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), "pub fn f(x: i32) -> i32 {\n    if x > 0 {\n        return x + 2;\n    }\n    0\n}\n");
        assert_eq!(resp.files[0].notes.len(), 1, "{resp:?}");
    }

    #[test]
    fn correct_end_line_needs_no_snap_note() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("s.rs");
        fs::write(&file, SNAP_BASE).unwrap();
        let resp = run_edits(dir.path(), vec![snap_edit(4, "        return x + 2;\n    }")]);
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        assert!(resp.files[0].notes.is_empty());
    }

    #[test]
    fn snap_is_rejected_when_replacement_has_other_syntax_errors_or_indent_differs() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("s.rs");
        fs::write(&file, SNAP_BASE).unwrap();
        let broken = run_edits(dir.path(), vec![snap_edit(3, "        let = ;\n        return x + 2;\n    }")]);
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
        let bad_brace = run_edits(dir.path(), vec![FileEdit::ReplaceBlocks {
            path: "broken_base.rs".into(), blocks: vec![blk("    if x > 0 {\n        return x + 1;\n    }", "    if x > 0 {\n        return x + 1;", None, None)],
        }]);
        assert!(bad_brace.edit_status == EditStatus::AbortedAst && fs::read_to_string(&rs_file).unwrap() == baseline);
        let coalesced = run_edits(dir.path(), vec![FileEdit::ReplaceBlocks {
            path: "broken_base.rs".into(), blocks: vec![blk("    let = ;", "    let = ; let ??? = ((", None, None)],
        }]);
        assert_eq!(coalesced.edit_status, EditStatus::AbortedAst);
        let valid = run_edits(dir.path(), vec![FileEdit::ReplaceBlocks {
            path: "broken_base.rs".into(), blocks: vec![blk("return x + 1;", "return x + 2;", None, None)],
        }]);
        assert!(valid.edit_status == EditStatus::Committed && fs::read_to_string(&rs_file).unwrap().contains("return x + 2;"));
    }

    #[test]
    fn vue_script_ast_gate_rejects_broken_ts_with_mapped_line() {
        let dir = tempdir().unwrap();
        let vue_file = dir.path().join("Card.vue");
        let baseline = "<template>\n  <div>hi</div>\n</template>\n<script lang=\"ts\">\nexport function compute(x: number): number {\n  return x + 1;\n}\n</script>\n";
        fs::write(&vue_file, baseline).unwrap();
        let broken = run_edits(dir.path(), vec![FileEdit::ReplaceBlocks {
            path: "Card.vue".into(),
            blocks: vec![blk("return x + 1;", "return x + ((;", None, None)],
        }]);
        assert_eq!(broken.edit_status, EditStatus::AbortedAst);
        assert_eq!(fs::read_to_string(&vue_file).unwrap(), baseline);
        assert!(broken.ast_diagnostics.iter().any(|d| d.line >= 5 && d.line <= 7), "{:?}", broken.ast_diagnostics);

        let fixed = run_edits(dir.path(), vec![FileEdit::ReplaceSymbolBody {
            path: "Card.vue".into(),
            symbol: "compute".into(),
            replacement: "function compute(x: number): number {\n  return x + 2;\n}".into(),
        }]);
        assert_eq!(fixed.edit_status, EditStatus::Committed);
        assert!(fs::read_to_string(&vue_file).unwrap().contains("return x + 2;"));
    }
}
