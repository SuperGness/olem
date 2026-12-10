pub mod sidecar;

use anyhow::{Context, Result};
use olem_graph::{
    SymbolSpan, extract_go_receiver_type, find_symbol_spans_in, is_sensitive_path,
    leading_attributed_start_byte, ts_language,
};
#[cfg(test)]
use olem_graph::{extract_outline, find_symbol_spans, parse_tree};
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
use uuid::Uuid;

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
            let mut parser = Parser::new();
            parser.set_language(&lang).ok()?;
            Some(parser)
        });
        let baseline = parser.as_mut().and_then(|p| p.parse(text, None));
        Self {
            parser,
            current: baseline.clone(),
            baseline,
            dirty: false,
            symbols: None,
        }
    }

    fn refresh(&mut self, text: &str) {
        if self.dirty {
            self.current = self
                .parser
                .as_mut()
                .and_then(|p| p.parse(text, self.current.as_ref()));
            self.dirty = false;
        }
    }
}

impl StagedFile {
    fn point_at_offset(&self, offset: usize) -> Point {
        point_from_line_offsets(&self.line_offsets, offset.min(self.current_text.len()))
    }

    fn line_bounds_to_byte_range(
        &self,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> (usize, usize) {
        line_bounds_to_byte_range_indexed(
            &self.line_offsets,
            self.current_text.len(),
            start_line,
            end_line,
        )
    }

    fn original_line_bounds_to_byte_range(
        &self,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> (usize, usize) {
        line_bounds_to_byte_range_indexed(
            &self.original_line_offsets,
            self.decoded.text.len(),
            start_line,
            end_line,
        )
    }

    fn original_line_count(&self) -> usize {
        line_count_from_offsets(&self.original_line_offsets, self.decoded.text.len())
    }

    fn byte_offset_to_line(&self, offset: usize) -> usize {
        byte_offset_to_line_indexed(&self.line_offsets, self.current_text.len(), offset)
    }

    fn replace_range(&mut self, start: usize, end: usize, replacement: &str) {
        let start_position = self.point_at_offset(start);
        let old_end_position = self.point_at_offset(end);
        if let Some(tree) = self.syntax.current.as_mut() {
            tree.edit(&InputEdit {
                start_byte: start,
                old_end_byte: end,
                new_end_byte: start + replacement.len(),
                start_position,
                old_end_position,
                new_end_position: advance_point(start_position, replacement),
            });
        }
        self.current_text.replace_range(start..end, replacement);
        update_line_offsets_for_replace(&mut self.line_offsets, start, end, replacement);
        self.edits_log.push(ByteEdit {
            pos: start,
            deleted_len: end - start,
            inserted_len: replacement.len(),
        });
        self.syntax.dirty = true;
        self.syntax.symbols = None;
    }

    /// Applies sorted, pairwise non-overlapping byte edits `(start, end, replacement)` in a single
    /// linear `String` rebuild (O(file_len + K)) instead of K quadratic `String::replace_range` shifts.
    fn replace_ranges_batch(&mut self, edits: Vec<(usize, usize, String)>) {
        if edits.is_empty() {
            return;
        }
        if edits.len() == 1 {
            let (start, end, rep) = edits.into_iter().next().unwrap();
            self.replace_range(start, end, &rep);
            return;
        }
        debug_assert!(edits.windows(2).all(|w| w[0].1 <= w[1].0));
        // Apply Tree-sitter edits and `edits_log` entries from highest offset downward so earlier
        // (higher-offset) edits never shift byte offsets or `Point` positions of lower-offset edits.
        for (start, end, rep) in edits.iter().rev() {
            let start_position = self.point_at_offset(*start);
            let old_end_position = self.point_at_offset(*end);
            if let Some(tree) = self.syntax.current.as_mut() {
                tree.edit(&InputEdit {
                    start_byte: *start,
                    old_end_byte: *end,
                    new_end_byte: *start + rep.len(),
                    start_position,
                    old_end_position,
                    new_end_position: advance_point(start_position, rep),
                });
            }
            self.edits_log.push(ByteEdit {
                pos: *start,
                deleted_len: *end - *start,
                inserted_len: rep.len(),
            });
        }

        let total_deleted: usize = edits.iter().map(|(s, e, _)| e - s).sum();
        let total_inserted: usize = edits.iter().map(|(_, _, r)| r.len()).sum();
        let new_len = self.current_text.len() - total_deleted + total_inserted;
        let mut rebuilt = String::with_capacity(new_len);
        let mut cursor = 0usize;
        for (start, end, rep) in &edits {
            rebuilt.push_str(&self.current_text[cursor..*start]);
            rebuilt.push_str(rep);
            cursor = *end;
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
            let mut spans = Vec::new();
            if let Some(tree) = &self.syntax.current {
                collect_staged_symbols(
                    tree.root_node(),
                    self.grammar,
                    &self.current_text,
                    None,
                    &mut spans,
                );
            }
            spans
        })
    }

    fn find_symbols(&mut self, symbol: &str) -> Vec<SymbolSpan> {
        let spans = self.symbols();
        find_symbol_spans_in(spans, symbol)
    }

    fn import_span(&mut self) -> Option<SymbolSpan> {
        self.syntax.refresh(&self.current_text);
        let root = self.syntax.current.as_ref()?.root_node();
        let mut cursor = root.walk();
        let mut first = None;
        let mut last = None;
        let mut pending_attr = None;
        for child in root.named_children(&mut cursor) {
            let kind = child.kind();
            let is_import = match self.grammar {
                GrammarId::Rust => matches!(kind, "use_declaration" | "extern_crate_declaration"),
                GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript => {
                    kind == "import_statement"
                }
                GrammarId::Python => matches!(kind, "import_statement" | "import_from_statement"),
                GrammarId::Go | GrammarId::Java => kind == "import_declaration",
                GrammarId::C | GrammarId::Cpp => kind == "preproc_include",
                GrammarId::Bash | GrammarId::PlainText => false,
            };
            if is_import {
                let start = pending_attr
                    .take()
                    .unwrap_or((child.start_byte(), child.start_position().row + 1));
                first.get_or_insert(start);
                last = Some((child.end_byte(), child.end_position().row + 1));
                continue;
            }
            if self.grammar == GrammarId::Rust
                && kind == "attribute_item"
                && !self.current_text[child.byte_range()].starts_with("#![")
            {
                pending_attr.get_or_insert((child.start_byte(), child.start_position().row + 1));
                continue;
            }
            pending_attr = None;
            if matches!(
                kind,
                "line_comment"
                    | "block_comment"
                    | "comment"
                    | "shebang"
                    | "inner_attribute_item"
                    | "package_clause"
                    | "package_declaration"
            ) {
                continue;
            }
            if first.is_some() {
                break;
            }
        }
        let ((start_byte, start_line), (end_byte, end_line)) = (first?, last?);
        Some(SymbolSpan {
            name: "imports".into(),
            qualified_name: "imports".into(),
            kind: "imports".into(),
            start_byte,
            end_byte,
            start_line,
            end_line,
            signature: self.current_text[start_byte..end_byte]
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .into(),
        })
    }
}

fn build_line_offsets(text: &str) -> Vec<usize> {
    let mut offsets = Vec::new();
    offsets.push(0);
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            offsets.push(idx + 1);
        }
    }
    offsets
}

fn update_line_offsets_for_replace(
    line_offsets: &mut Vec<usize>,
    start: usize,
    end: usize,
    replacement: &str,
) {
    let rm_start = line_offsets.partition_point(|&o| o <= start);
    let rm_end = line_offsets.partition_point(|&o| o <= end);
    let mut inserted = Vec::new();
    for (i, b) in replacement.bytes().enumerate() {
        if b == b'\n' {
            inserted.push(start + i + 1);
        }
    }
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
        .partition_point(|&start| start <= offset)
        .saturating_sub(1);
    let col = offset.saturating_sub(line_offsets[row]);
    Point::new(row, col)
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
    let start_l = start_line.unwrap_or(1).max(1);
    let end_l = end_line.unwrap_or(usize::MAX);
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
    let clamped = offset.min(text_len);
    line_offsets.partition_point(|&start| start <= clamped)
}

#[cfg(test)]
fn text_point(text: &str) -> Point {
    advance_point(Point::new(0, 0), text)
}

fn advance_point(start: Point, text: &str) -> Point {
    let rows = text.bytes().filter(|&b| b == b'\n').count();
    match text.rfind('\n') {
        Some(last) => Point::new(start.row + rows, text.len() - last - 1),
        None => Point::new(start.row, start.column + text.len()),
    }
}

fn staged_symbol_kind(
    node: Node<'_>,
    grammar: GrammarId,
    source: &str,
) -> Option<(String, String, Option<String>)> {
    let field = |field: &str| {
        node.child_by_field_name(field)
            .map(|n| source[n.byte_range()].trim().to_owned())
    };
    let node_kind = node.kind();
    let (kind, scope) = match grammar {
        GrammarId::Rust => match node_kind {
            "function_item" => ("fn", false),
            "struct_item" => ("struct", false),
            "enum_item" => ("enum", false),
            "trait_item" => ("trait", true),
            "mod_item" => ("mod", true),
            "const_item" => ("const", false),
            "static_item" => ("static", false),
            "type_item" => ("type", false),
            "impl_item" => {
                let ty = field("type")?;
                let name = field("trait").map_or_else(|| ty.clone(), |tr| format!("{tr} for {ty}"));
                return Some((name, "impl".into(), Some(ty)));
            }
            _ => return None,
        },
        GrammarId::TypeScript | GrammarId::Tsx | GrammarId::JavaScript => match node_kind {
            "function_declaration" => ("function", false),
            "class_declaration" => ("class", true),
            "interface_declaration" => ("interface", false),
            "type_alias_declaration" => ("type", false),
            "enum_declaration" => ("enum", false),
            "method_definition" => ("method", false),
            "variable_declarator"
                if matches!(
                    node.child_by_field_name("value")?.kind(),
                    "arrow_function" | "function_expression" | "function"
                ) =>
            {
                ("function", false)
            }
            _ => return None,
        },
        GrammarId::Python => match node_kind {
            "function_definition" => ("def", false),
            "class_definition" => ("class", true),
            _ => return None,
        },
        GrammarId::Go => match node_kind {
            "function_declaration" => ("func", false),
            "method_declaration" => ("method", false),
            "type_spec" => ("type", false),
            _ => return None,
        },
        GrammarId::Java => match node_kind {
            "class_declaration" => ("class", true),
            "interface_declaration" | "annotation_type_declaration" => ("interface", true),
            "enum_declaration" => ("enum", true),
            "record_declaration" => ("record", true),
            "method_declaration" | "constructor_declaration" => ("method", false),
            _ => return None,
        },
        GrammarId::C | GrammarId::Cpp => match node_kind {
            "function_definition" => {
                let mut cur = node.child_by_field_name("declarator")?;
                for _ in 0..8 {
                    if matches!(
                        cur.kind(),
                        "identifier"
                            | "field_identifier"
                            | "type_identifier"
                            | "destructor_name"
                            | "qualified_identifier"
                    ) {
                        return Some((
                            source[cur.byte_range()].trim().into(),
                            "function".into(),
                            None,
                        ));
                    }
                    cur = cur.child_by_field_name("declarator").or_else(|| {
                        let mut cursor = cur.walk();
                        cur.named_children(&mut cursor).find(|n| {
                            matches!(
                                n.kind(),
                                "identifier"
                                    | "field_identifier"
                                    | "qualified_identifier"
                                    | "function_declarator"
                                    | "pointer_declarator"
                            )
                        })
                    })?;
                }
                return None;
            }
            "struct_specifier" | "class_specifier" => {
                node.child_by_field_name("body")?;
                (
                    if node_kind == "class_specifier" {
                        "class"
                    } else {
                        "struct"
                    },
                    true,
                )
            }
            _ => return None,
        },
        GrammarId::Bash if node_kind == "function_definition" => ("function", false),
        _ => return None,
    };
    let name = field("name")?;
    let child_scope = scope.then(|| name.clone());
    Some((name, kind.into(), child_scope))
}

fn collect_staged_symbols(
    node: Node<'_>,
    grammar: GrammarId,
    source: &str,
    scope: Option<&str>,
    out: &mut Vec<SymbolSpan>,
) {
    let mut child_scope = None;
    if let Some((name, kind, nested_scope)) = staged_symbol_kind(node, grammar, source) {
        let explicit_parent = if grammar == GrammarId::Go && node.kind() == "method_declaration" {
            extract_go_receiver_type(node, source)
        } else {
            None
        };
        let parent_scope = explicit_parent.as_deref().or(scope);
        let qualified_name = match parent_scope {
            Some(parent) if kind != "impl" => format!("{parent}::{name}"),
            _ => name.clone(),
        };
        let first = source[node.byte_range()]
            .lines()
            .next()
            .unwrap_or("")
            .trim();
        let signature = if first.len() > 120 {
            let mut end = 120;
            while !first.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &first[..end])
        } else {
            first.into()
        };
        out.push(SymbolSpan {
            name,
            qualified_name,
            kind,
            signature,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
        });
        child_scope = nested_scope;
    }
    let scope = child_scope.as_deref().or(scope);
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_staged_symbols(child, grammar, source, scope, out);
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxJournalEntry {
    rel_path: String,
    abs_path: PathBuf,
    existed_before: bool,
    original_hash: String,
    target_new_hash: String,
    original_mode: u32,
    original_bytes: Vec<u8>,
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

type PreparedEditEntry = (StagedFile, Vec<u8>, String, Vec<String>, Vec<String>);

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

fn aborted_outcome(
    request: &ApplyRequest,
    status: EditStatus,
    err: String,
    diags: Vec<AstDiagnostic>,
    failed: Vec<FailedFileEdit>,
) -> ApplyOutcome {
    ApplyOutcome {
        response: ApplyResponse {
            op_id: request.op_id.clone(),
            edit_status: status,
            verify_status: if request.verify.is_some() {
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

/// Optional deterministic fault-injection callback invoked right after each file's `rename(tmp, target)`.
pub type PostRenameHook<'a> = Option<&'a dyn Fn(usize, &str) -> Result<()>>;

/// Optional deterministic fault-injection callback invoked right after a journal is atomically
/// marked committed (`rename(prepared -> committed)` + `sync_dir(tx_dir)`), before SQLite write.
pub type PostCommitJournalHook<'a> = Option<&'a dyn Fn(&Path) -> Result<()>>;

fn op_journal_key(op_id: &str) -> String {
    let hex = blake3::hash(op_id.as_bytes()).to_hex();
    hex[..32].to_string()
}

fn prepared_journal_path_for_op(tx_dir: &Path, op_id: &str) -> PathBuf {
    tx_dir.join(format!("prepared-{}.journal", op_journal_key(op_id)))
}

/// Deterministic path of the durable committed transaction journal for `op_id`.
pub fn committed_journal_path_for_op(tx_dir: &Path, op_id: &str) -> PathBuf {
    tx_dir.join(format!("committed-{}.journal", op_journal_key(op_id)))
}

/// Reads the committed journal receipt for `op_id` if present in `tx_dir`.
pub fn read_committed_journal(tx_dir: &Path, op_id: &str) -> Option<(PathBuf, TxCommittedReceipt)> {
    let path = committed_journal_path_for_op(tx_dir, op_id);
    let raw = fs::read(&path).ok()?;
    let journal = serde_json::from_slice::<TxJournal>(&raw).ok()?;
    let receipt = journal.receipt?;
    if receipt.op_id != op_id {
        return None;
    }
    Some((path, receipt))
}

/// Lists all committed transaction journals (`committed-*.journal` or `state == "committed"`)
/// currently pending SQLite receipt backfill in `tx_dir`.
pub fn list_committed_journals(tx_dir: &Path) -> Vec<(PathBuf, TxCommittedReceipt)> {
    let Ok(entries) = fs::read_dir(tx_dir) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("journal") {
            continue;
        }
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_committed_name = fname.starts_with("committed-");
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        let Ok(journal) = serde_json::from_slice::<TxJournal>(&raw) else {
            continue;
        };
        if !is_committed_name && journal.state.as_deref() != Some("committed") {
            continue;
        }
        if let Some(receipt) = journal.receipt {
            out.push((path, receipt));
        }
    }
    out
}

/// Applies edits without an external durable journal directory (in-memory three-state rollback).
pub fn apply_edits(root: &Path, request: &ApplyRequest) -> Result<ApplyResponse> {
    Ok(apply_edits_with_tx_and_hook(root, None, request, None)?.response)
}

/// Applies edits with a durable `Prepared` journal in `tx_dir`.
pub fn apply_edits_with_tx(
    root: &Path,
    tx_dir: Option<&Path>,
    request: &ApplyRequest,
) -> Result<ApplyResponse> {
    Ok(apply_edits_with_tx_and_hook(root, tx_dir, request, None)?.response)
}

/// Full transactional edit pipeline returning post-apply hashes and supporting
/// deterministic fault injection for online rollback & crash-recovery verification.
pub fn apply_edits_with_tx_and_hook(
    root: &Path,
    tx_dir: Option<&Path>,
    request: &ApplyRequest,
    post_rename_hook: PostRenameHook<'_>,
) -> Result<ApplyOutcome> {
    apply_edits_with_tx_receipt_and_hooks(root, tx_dir, request, None, post_rename_hook, None)
}

/// Unified transactional edit pipeline that optionally embeds `TxCommittedReceipt` inside the
/// transaction journal during Phase 3 and atomically renames `prepared-<key>.journal` to
/// `committed-<key>.journal` + `sync_dir(tx_dir)` in Phase 5 with zero extra file `fsync`.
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
    let make_aborted = |status, err, diags, failed| PreparedApply {
        request: request.clone(),
        staged: Err(aborted_outcome(request, status, err, diags, failed)),
    };

    if request.edits.is_empty() {
        return Ok(make_aborted(
            EditStatus::AbortedConflict,
            "edits list cannot be empty".to_string(),
            vec![],
            vec![],
        ));
    }

    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

    // Group edits by relative path preserving first-seen order so each file can be
    // staged, AST-checked, and encoded independently (enabling `best_effort: true`).
    let mut file_order: Vec<String> = Vec::new();
    let mut edits_by_file: BTreeMap<String, Vec<&FileEdit>> = BTreeMap::new();
    for edit in &request.edits {
        let rel_path = match edit {
            FileEdit::ReplaceSymbolBody { path, .. }
            | FileEdit::InsertBeforeSymbol { path, .. }
            | FileEdit::InsertAfterSymbol { path, .. }
            | FileEdit::ReplaceBlocks { path, .. }
            | FileEdit::ReplaceLines { path, .. }
            | FileEdit::CreateFile { path, .. }
            | FileEdit::FastApplyDraft { path, .. } => path.clone(),
        };
        if !edits_by_file.contains_key(&rel_path) {
            file_order.push(rel_path.clone());
        }
        edits_by_file.entry(rel_path).or_default().push(edit);
    }

    // Phase 1 & 2: Stage, AST-validate, and encode each file independently in memory (zero disk writes).
    let mut prepared_owned: Vec<PreparedEditEntry> = Vec::with_capacity(file_order.len());
    let mut failed_files: Vec<FailedFileEdit> = Vec::new();
    let mut all_ast_diagnostics: Vec<AstDiagnostic> = Vec::new();
    let mut shared_sidecar: Option<(Option<sidecar::SidecarConfig>, Option<std::time::Instant>)> =
        None;

    for rel_path in file_order {
        let file_edits = &edits_by_file[&rel_path];
        let first_is_create = matches!(file_edits[0], FileEdit::CreateFile { .. });
        let first_overwrite = match file_edits[0] {
            FileEdit::CreateFile { overwrite, .. } => *overwrite,
            _ => false,
        };

        let abs_path = match resolve_target_path(&canon_root, &rel_path, first_is_create) {
            Ok(p) => p,
            Err(err) => {
                failed_files.push(FailedFileEdit {
                    path: rel_path,
                    error: err.to_string(),
                    ast_diagnostic: None,
                });
                continue;
            }
        };

        if is_sensitive_path(&abs_path) {
            failed_files.push(FailedFileEdit {
                path: rel_path.clone(),
                error: format!("refusing to edit sensitive credential file '{rel_path}'"),
                ast_diagnostic: None,
            });
            continue;
        }

        let existed_before = abs_path.exists();
        if first_is_create && existed_before && !first_overwrite {
            failed_files.push(FailedFileEdit {
                path: rel_path.clone(),
                error: format!(
                    "target file '{rel_path}' already exists (set overwrite=true to replace)"
                ),
                ast_diagnostic: None,
            });
            continue;
        }

        let (original_bytes, original_mode, decoded, original_hash) = if existed_before {
            let bytes = match fs::read(&abs_path) {
                Ok(b) => b,
                Err(e) => {
                    failed_files.push(FailedFileEdit {
                        path: rel_path.clone(),
                        error: format!("failed to read '{rel_path}': {e}"),
                        ast_diagnostic: None,
                    });
                    continue;
                }
            };
            let meta = match fs::metadata(&abs_path) {
                Ok(m) => m,
                Err(e) => {
                    failed_files.push(FailedFileEdit {
                        path: rel_path.clone(),
                        error: format!("failed to stat '{}': {e}", abs_path.display()),
                        ast_diagnostic: None,
                    });
                    continue;
                }
            };
            let mode = get_unix_mode(&meta.permissions());
            let dec = DecodedFile::from_bytes(&bytes);
            if dec.had_decode_errors {
                failed_files.push(FailedFileEdit {
                    path: rel_path.clone(),
                    error: format!(
                        "refusing lossy edit on binary or non-roundtrip-decodable file '{rel_path}'"
                    ),
                    ast_diagnostic: None,
                });
                continue;
            }
            let hash = blake3::hash(&bytes).to_hex().to_string();
            (bytes, mode, dec, hash)
        } else {
            (Vec::new(), 0o644, DecodedFile::empty_utf8(), String::new())
        };

        let current_text = decoded.text.clone();
        let original_line_offsets = build_line_offsets(&current_text);
        let line_offsets = original_line_offsets.clone();
        let grammar = GrammarId::from_path(&abs_path);
        let mut staged_file = StagedFile {
            rel_path: rel_path.clone(),
            abs_path,
            canon_root: canon_root.clone(),
            existed_before,
            grammar,
            syntax: StagedSyntax::new(grammar, &current_text),
            decoded,
            original_bytes,
            original_hash,
            original_mode,
            original_line_offsets,
            current_text,
            line_offsets,
            edits_log: Vec::new(),
        };

        let mut edit_err: Option<String> = None;
        let mut edit_idx = 0usize;
        while edit_idx < file_edits.len() {
            if matches!(file_edits[edit_idx], FileEdit::ReplaceLines { .. }) {
                let run_start = edit_idx;
                while edit_idx < file_edits.len()
                    && matches!(file_edits[edit_idx], FileEdit::ReplaceLines { .. })
                {
                    edit_idx += 1;
                }
                if let Err(e) =
                    apply_line_replacements_batch(&mut staged_file, &file_edits[run_start..edit_idx])
                {
                    edit_err = Some(e.to_string());
                    break;
                }
                continue;
            }
            let edit = file_edits[edit_idx];
            edit_idx += 1;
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
                FileEdit::ReplaceLines { .. } => unreachable!("handled by ReplaceLines batch path"),
                FileEdit::CreateFile {
                    create, overwrite, ..
                } => {
                    if staged_file.existed_before && !*overwrite && staged_file.edits_log.is_empty()
                    {
                        Err(anyhow::anyhow!(
                            "target file '{}' already exists (set overwrite=true to replace)",
                            staged_file.rel_path
                        ))
                    } else {
                        let normalized = create.replace("\r\n", "\n");
                        staged_file.replace_range(0, staged_file.current_text.len(), &normalized);
                        Ok(())
                    }
                }
                FileEdit::FastApplyDraft { draft, .. } => {
                    let (cfg_opt, deadline_opt) = shared_sidecar.get_or_insert_with(|| {
                        let cfg = sidecar::SidecarConfig::from_env_or_repo(&canon_root);
                        let deadline = cfg
                            .as_ref()
                            .and_then(|c| sidecar::compute_request_deadline(c).ok());
                        (cfg, deadline)
                    });
                    let Some(cfg) = cfg_opt.as_ref() else {
                        edit_err = Some(
                            "fast_apply_draft unavailable: no inference sidecar configured"
                                .to_string(),
                        );
                        break;
                    };
                    let Some(deadline) = *deadline_opt else {
                        edit_err = Some(
                            "fast_apply_draft sidecar merge failed: invalid sidecar timeout"
                                .to_string(),
                        );
                        break;
                    };
                    match sidecar::merge_fast_apply_draft_with_deadline(
                        cfg,
                        &staged_file.rel_path,
                        &staged_file.current_text,
                        draft,
                        deadline,
                    ) {
                        Ok(merged) => {
                            let normalized = merged.replace("\r\n", "\n");
                            staged_file.replace_range(
                                0,
                                staged_file.current_text.len(),
                                &normalized,
                            );
                            Ok(())
                        }
                        Err(e) => Err(anyhow::anyhow!(
                            "fast_apply_draft sidecar merge failed: {e}"
                        )),
                    }
                }
            };
            if let Err(e) = res {
                edit_err = Some(e.to_string());
                break;
            }
        }

        if let Some(err) = edit_err {
            failed_files.push(FailedFileEdit {
                path: rel_path,
                error: err,
                ast_diagnostic: None,
            });
            continue;
        }

        if let Some(diag) = check_ast_regression(&mut staged_file)
            && !try_heal_off_by_one_line_end(&mut staged_file, file_edits)
        {
            let likely_partial_symbol = file_edits.iter().any(|ed| match ed {
                FileEdit::ReplaceSymbolBody {
                    symbol,
                    replacement,
                    ..
                } if symbol != "imports" && symbol != "__imports__" => {
                    !looks_like_declaration_start(replacement)
                }
                _ => false,
            });
            let has_line_edit = file_edits
                .iter()
                .any(|ed| matches!(ed, FileEdit::ReplaceLines { .. }));
            let hint = if likely_partial_symbol {
                "\nHint: 'symbol' replacement replaces the entire declaration including its signature (e.g. 'pub fn ... { ... }'). For a partial snippet edit inside a function, use {\"path\": \"...\", \"target\": \"<old lines>\", \"replacement\": \"<new lines>\"} instead."
            } else if has_line_edit {
                "\nHint: verify inclusive start_line..=end_line bounds against surrounding closing braces in the snippet above, or use {\"path\": \"...\", \"target\": \"<old lines>\", \"replacement\": \"<new lines>\"}."
            } else {
                ""
            };
            let msg = format!(
                "AST syntax gate rejected '{}' at L{}:{} ({}): newly introduced syntax error{hint}",
                diag.path, diag.line, diag.column, diag.kind
            );
            all_ast_diagnostics.push(diag.clone());
            failed_files.push(FailedFileEdit {
                path: rel_path,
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
                failed_files.push(FailedFileEdit {
                    path: rel_path.clone(),
                    error: format!("encoding check failed for '{rel_path}': {err}"),
                    ast_diagnostic: None,
                });
                continue;
            }
        };

        let new_hash = blake3::hash(&new_bytes).to_hex().to_string();
        let (changed_ranges, modified_symbols) = compute_post_edit_locations(&mut staged_file);
        prepared_owned.push((
            staged_file,
            new_bytes,
            new_hash,
            changed_ranges,
            modified_symbols,
        ));
    }

    if !failed_files.is_empty() && (!request.best_effort || prepared_owned.is_empty()) {
        if let Some(conflict) = failed_files.iter().find(|f| f.ast_diagnostic.is_none()) {
            let msg = conflict.error.clone();
            return Ok(make_aborted(
                EditStatus::AbortedConflict,
                msg,
                vec![],
                failed_files,
            ));
        }
        return Ok(make_aborted(
            EditStatus::AbortedAst,
            "AST syntax gate rejected edit: newly introduced ERROR or MISSING syntax node(s); 0 files modified on disk."
                .to_string(),
            all_ast_diagnostics,
            failed_files,
        ));
    }

    Ok(PreparedApply {
        request: request.clone(),
        staged: Ok(PreparedFiles {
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
    let request = prepared.request;
    let staged = match prepared.staged {
        Ok(staged) => staged,
        Err(outcome) => return Ok(outcome),
    };
    let PreparedFiles {
        canon_root,
        files: prepared_owned,
        mut failed_files,
        ast_diagnostics: all_ast_diagnostics,
    } = staged;
    let verify_requested = request.verify.is_some();
    let make_aborted =
        |status, err, diags, failed| aborted_outcome(&request, status, err, diags, failed);
    for (file, _, _, _, _) in &prepared_owned {
        if let Err(err) = validate_prepared_file(&canon_root, file) {
            failed_files.push(FailedFileEdit {
                path: file.rel_path.clone(),
                error: err.to_string(),
                ast_diagnostic: None,
            });
            return Ok(make_aborted(
                EditStatus::AbortedConflict,
                err.to_string(),
                all_ast_diagnostics,
                failed_files,
            ));
        }
    }

    // Phase 3: Build durable `Prepared` journal (plus embedded committed receipt when requested)
    // using `.preparing-<tx_id>.tmp -> sync_all -> rename -> sync_dir` so no `.journal` file can
    // ever contain torn/half-written bytes on crash or power loss.
    let mut journal_entries = Vec::with_capacity(prepared_owned.len());
    let mut summaries = Vec::with_capacity(prepared_owned.len());
    let mut post_apply_hashes = BTreeMap::new();
    for (file, new_bytes, new_hash, changed_ranges, modified_symbols) in &prepared_owned {
        journal_entries.push(TxJournalEntry {
            rel_path: file.rel_path.clone(),
            abs_path: file.abs_path.clone(),
            existed_before: file.existed_before,
            original_hash: file.original_hash.clone(),
            target_new_hash: new_hash.clone(),
            original_mode: file.original_mode,
            original_bytes: file.original_bytes.clone(),
        });
        post_apply_hashes.insert(file.rel_path.clone(), new_hash.clone());
        summaries.push(EditedFileSummary {
            path: file.rel_path.clone(),
            encoding: file.decoded.encoding_name.clone(),
            line_ending: match file.decoded.line_ending {
                LineEnding::Lf => "lf".to_string(),
                LineEnding::CrLf => "crlf".to_string(),
            },
            old_hash: short_hash(&file.original_hash),
            new_hash: short_hash(new_hash),
            bytes_before: file.original_bytes.len(),
            bytes_after: new_bytes.len(),
            changed_ranges: changed_ranges.clone(),
            modified_symbols: modified_symbols.clone(),
        });
    }

    let final_response = if failed_files.is_empty() {
        ApplyResponse {
            op_id: commit_meta
                .map(|m| m.op_id.clone())
                .or_else(|| request.op_id.clone()),
            edit_status: EditStatus::Committed,
            verify_status: VerifyStatus::NotRequested,
            files: summaries,
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: None,
            verify_report: None,
        }
    } else {
        let total = summaries.len() + failed_files.len();
        let committed_n = summaries.len();
        ApplyResponse {
            op_id: commit_meta
                .map(|m| m.op_id.clone())
                .or_else(|| request.op_id.clone()),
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

    let tx_id = Uuid::new_v4().simple().to_string();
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
                Some("prepared".to_string()),
                request.op_id.clone(),
                None,
            )
        };
        let journal = TxJournal {
            tx_id: tx_id.clone(),
            op_id: op_id_field,
            state,
            worktree_root: canon_root.clone(),
            entries: journal_entries.clone(),
            receipt,
        };
        let jbytes = serde_json::to_vec(&journal)?;
        let prep_tmp = dir.join(format!(".preparing-{tx_id}.tmp"));
        let stage_res = (|| -> Result<()> {
            {
                let mut jf = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&prep_tmp)?;
                jf.write_all(&jbytes)?;
                sync_temp_file_ordered(&jf)?;
            }
            fs::rename(&prep_tmp, &jpath)?;
            sync_dir_ordered(dir)?;
            Ok(())
        })();
        if let Err(err) = stage_res {
            let _ = fs::remove_file(&prep_tmp);
            return Err(err);
        }
        Some((dir.to_path_buf(), jpath, committed_target))
    } else {
        None
    };

    // Phase 4: Per-file `tmp -> set_permissions -> fsync(tmp) -> re-verify -> rename`
    let mut committed_entries: Vec<TxJournalEntry> = Vec::new();
    let mut parent_dirs = BTreeSet::<PathBuf>::new();

    for (idx, (file, new_bytes, _, _, _)) in prepared_owned.iter().enumerate() {
        if let Some(p) = file.abs_path.parent() {
            let norm_parent = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            parent_dirs.insert(norm_parent);
        }
        if let Err(err) = write_file_atomically(file, new_bytes) {
            let rb = rollback_journal_entries(&committed_entries);
            let mut dir_sync_errs = Vec::new();
            for pdir in &parent_dirs {
                if let Err(e) = sync_dir_checked(pdir) {
                    dir_sync_errs.push(format!("parent sync '{}': {e}", pdir.display()));
                }
            }
            let mut j_cleanup_err = None;
            if rb.errors.is_empty()
                && dir_sync_errs.is_empty()
                && let Some((ref dir, ref jpath, _)) = journal_path
            {
                if let Err(e) = fs::remove_file(jpath) {
                    j_cleanup_err = Some(format!("journal unlink '{}': {e}", jpath.display()));
                } else if let Err(e) = sync_dir_checked(dir) {
                    j_cleanup_err = Some(format!("tx_dir sync '{}': {e}", dir.display()));
                }
            }
            let mut msg = format!("atomic commit aborted on '{}': {err}", file.rel_path);
            if !rb.warnings.is_empty() {
                msg.push_str(&format!(" | rollback warnings: {}", rb.warnings.join("; ")));
            }
            if !rb.errors.is_empty() || !dir_sync_errs.is_empty() || j_cleanup_err.is_some() {
                let mut errs = rb.errors;
                errs.extend(dir_sync_errs);
                if let Some(je) = j_cleanup_err {
                    errs.push(je);
                }
                anyhow::bail!(
                    "{msg} | CRITICAL rollback/journal persistence failure (journal retained): {}",
                    errs.join("; ")
                );
            }
            return Ok(make_aborted(
                EditStatus::AbortedConflict,
                msg,
                vec![],
                failed_files,
            ));
        }

        committed_entries.push(journal_entries[idx].clone());

        if let Some(hook) = post_rename_hook {
            // If hook returns Err, simulate hard process abort BEFORE journal commit/unlink (for crash recovery tests).
            hook(idx, &file.rel_path)?;
        }
    }

    // Phase 5: Durable parent dir fsync + atomic journal commit transition (or unlink) + fsync(tx_dir)
    // BEFORE returning Committed.
    let finalize_res: Result<Option<PathBuf>> = (|| {
        let last_parent_idx = parent_dirs.len().saturating_sub(1);
        for (i, pdir) in parent_dirs.iter().enumerate() {
            let durable_here = journal_path.is_none() && i == last_parent_idx;
            let synced = if durable_here {
                sync_dir_checked(pdir)
            } else {
                sync_dir_ordered(pdir)
            };
            synced.with_context(|| format!("failed to fsync parent dir '{}'", pdir.display()))?;
        }
        if let Some((ref dir, ref jpath, ref committed_target)) = journal_path {
            if let Some(cpath) = committed_target {
                fs::rename(jpath, cpath).with_context(|| {
                    format!(
                        "failed to mark journal committed '{}' -> '{}'",
                        jpath.display(),
                        cpath.display()
                    )
                })?;
                sync_dir_checked(dir)
                    .with_context(|| format!("failed to fsync tx_dir '{}'", dir.display()))?;
                return Ok(Some(cpath.clone()));
            } else {
                fs::remove_file(jpath).with_context(|| {
                    format!("failed to unlink committed journal '{}'", jpath.display())
                })?;
                sync_dir_checked(dir)
                    .with_context(|| format!("failed to fsync tx_dir '{}'", dir.display()))?;
            }
        }
        Ok(None)
    })();

    let committed_journal_path = match finalize_res {
        Ok(cpath) => cpath,
        Err(fin_err) => {
            // Never report `Committed` while a `prepared` journal (or unsynced commit) remains!
            // Attempt clean rollback so workspace and journal state remain consistent.
            let rb = rollback_journal_entries(&committed_entries);
            for pdir in &parent_dirs {
                let _ = sync_dir_checked(pdir);
            }
            if rb.errors.is_empty()
                && let Some((ref dir, ref jpath, ref committed_target)) = journal_path
            {
                let mut removed = false;
                if jpath.exists() && fs::remove_file(jpath).is_ok() {
                    removed = true;
                }
                if let Some(cpath) = committed_target
                    && cpath.exists()
                    && fs::remove_file(cpath).is_ok()
                {
                    removed = true;
                }
                if removed {
                    let _ = sync_dir_checked(dir);
                }
            }
            anyhow::bail!(
                "transaction durability finalization failed ({fin_err}); rollback_errors={:?}, rollback_warnings={:?}",
                rb.errors,
                rb.warnings
            );
        }
    };

    if let (Some(hook), Some(cpath)) = (post_commit_hook, committed_journal_path.as_ref()) {
        hook(cpath)?;
    }

    Ok(ApplyOutcome {
        response: final_response,
        post_apply_hashes,
        committed_journal_path,
    })
}

/// Scans `tx_dir` for leftover uncommitted `*.journal` files (`prepared-*.journal` or legacy
/// `<tx_id>.journal`) after a crash and executes three-state recovery:
/// - disk hash == `target_new_hash` & mode == `original_mode` -> restore `original_bytes` & `original_mode` (or unlink newly created file)
/// - disk hash == `original_hash` & mode == `original_mode` -> already untouched, skip
/// - otherwise -> user saved a newer version or changed permissions after crash; preserve user state and report!
///
/// Committed journals (`committed-*.journal` or `state == "committed"`) are NEVER rolled back and
/// are left in `tx_dir` for SQLite receipt backfill. Incomplete `.preparing-*.tmp` / `.committed-*.tmp`
/// staging files are safely removed.
/// Retains a `prepared` `.journal` and returns `Err` if any file restoration or journal cleanup fails.
pub fn recover_pending_journals(tx_dir: &Path) -> Result<Vec<String>> {
    if !tx_dir.exists() {
        return Ok(vec![]);
    }
    let mut notes = Vec::new();
    let mut errors = Vec::new();
    let mut unlinked_any = false;

    for entry in fs::read_dir(tx_dir)? {
        let entry = entry?;
        let path = entry.path();
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if path.extension().and_then(|e| e.to_str()) == Some("tmp")
            && (fname.starts_with(".preparing-") || fname.starts_with(".committed-"))
        {
            if fs::remove_file(&path).is_ok() {
                unlinked_any = true;
            }
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("journal") {
            continue;
        }
        if fname.starts_with("committed-") {
            continue;
        }
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!("failed to read journal '{}': {e}", path.display()));
                continue;
            }
        };
        let journal = match serde_json::from_slice::<TxJournal>(&raw) {
            Ok(j) => j,
            Err(e) => {
                errors.push(format!("corrupt journal '{}': {e}", path.display()));
                continue;
            }
        };
        if journal.state.as_deref() == Some("committed") {
            continue;
        }
        let rb = rollback_journal_entries(&journal.entries);
        notes.push(format!("recovered journal {}", journal.tx_id));
        notes.extend(rb.warnings);
        if !rb.errors.is_empty() {
            errors.extend(
                rb.errors
                    .into_iter()
                    .map(|e| format!("journal {}: {e}", journal.tx_id)),
            );
            continue;
        }
        if let Err(e) = fs::remove_file(&path) {
            errors.push(format!(
                "failed to remove recovered journal '{}': {e}",
                path.display()
            ));
        } else {
            unlinked_any = true;
        }
    }

    if unlinked_any && let Err(e) = sync_dir_checked(tx_dir) {
        errors.push(format!("failed to sync tx_dir '{}': {e}", tx_dir.display()));
    }

    if !errors.is_empty() {
        anyhow::bail!("journal recovery incomplete: {}", errors.join("; "));
    }
    Ok(notes)
}

fn short_hash(h: &str) -> String {
    if h.len() > 16 {
        h[..16].to_string()
    } else {
        h.to_string()
    }
}

fn sync_dir_ordered(dir: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    if std::env::var("OLEM_STRICT_FSYNC").ok().as_deref() != Some("1")
        && let Ok(d) = fs::File::open(dir)
    {
        use std::os::fd::AsRawFd;
        let rc = unsafe { libc::fcntl(d.as_raw_fd(), libc::F_BARRIERFSYNC) };
        if rc == 0 {
            return Ok(());
        }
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
    {
        let _ = dir;
    }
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
        let perms = fs::Permissions::from_mode(mode);
        file.set_permissions(perms)
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

fn resolve_target_path(canon_root: &Path, rel: &str, allow_missing: bool) -> Result<PathBuf> {
    let candidate = if Path::new(rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        canon_root.join(rel)
    };

    if candidate.exists() {
        let canon = fs::canonicalize(&candidate)
            .with_context(|| format!("failed to canonicalize '{rel}'"))?;
        if !canon.starts_with(canon_root) {
            anyhow::bail!("path '{rel}' escapes workspace root");
        }
        return Ok(canon);
    }

    if !allow_missing {
        anyhow::bail!("target file '{rel}' does not exist");
    }

    // For CreateFile, walk up to the nearest existing ancestor to verify containment within canon_root.
    let mut ancestor = candidate.parent();
    while let Some(anc) = ancestor {
        if anc.exists() {
            let canon_anc = fs::canonicalize(anc)?;
            if !canon_anc.starts_with(canon_root) {
                anyhow::bail!("path '{rel}' escapes workspace root");
            }
            let suffix = candidate.strip_prefix(anc)?;
            if suffix
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                anyhow::bail!("path '{rel}' contains '..' components");
            }
            return Ok(canon_anc.join(suffix));
        }
        ancestor = anc.parent();
    }

    anyhow::bail!("cannot resolve parent directory for '{rel}'")
}

/// Computes exact post-edit 1-based changed line ranges and overlapping symbol spans so callers
/// can cite `#Lstart-Lend` immediately without re-reading edited files.
fn compute_post_edit_locations(file: &mut StagedFile) -> (Vec<String>, Vec<String>) {
    let old_lines: Vec<&str> = file.decoded.text.lines().collect();
    let new_lines: Vec<&str> = file.current_text.lines().collect();

    if new_lines.is_empty() {
        return (vec![], vec![]);
    }

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }

    let start_line = (prefix + 1).min(new_lines.len());
    let end_line = new_end.max(start_line).min(new_lines.len());
    let range_str = if start_line == end_line {
        format!("L{start_line}")
    } else {
        format!("L{start_line}-L{end_line}")
    };

    let modified_symbols: Vec<String> = file
        .symbols()
        .iter()
        .filter(|s| s.kind != "impl" && s.start_line <= end_line && s.end_line >= start_line)
        .take(8)
        .map(|s| format!("{} (L{}-L{})", s.qualified_name, s.start_line, s.end_line))
        .collect();

    (vec![range_str], modified_symbols)
}

fn find_import_insert_offset(grammar: GrammarId, text: &str) -> usize {
    let mut pos = 0usize;
    for seg in text.split_inclusive('\n') {
        let t = seg.trim();
        let keep_above = t.is_empty()
            || t.starts_with("#!")
            || t.starts_with("//!")
            || (grammar == GrammarId::Rust && t.starts_with("#!["))
            || (matches!(grammar, GrammarId::Go | GrammarId::Java) && t.starts_with("package "));
        if keep_above {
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
    let extra_hint = if lower.contains("import") || lower.contains("use") {
        let head = numbered_context_snippet(&file.current_text, 4, 4);
        format!(
            "\nHint: use symbol=\"imports\" to edit the top-of-file import block.\nFile header:\n{head}"
        )
    } else {
        String::new()
    };
    format!(
        "symbol '{}' not found in '{}'. Available symbols: [{}]{}",
        symbol,
        file.rel_path,
        available.join(", "),
        extra_hint
    )
}

fn apply_symbol_replacement(file: &mut StagedFile, symbol: &str, replacement: &str) -> Result<()> {
    let normalized_rep = replacement.replace("\r\n", "\n");
    if symbol == "imports" || symbol == "__imports__" {
        let trimmed_rep = normalized_rep.trim_end_matches('\n');
        if let Some(span) = file.import_span() {
            file.replace_range(span.start_byte, span.end_byte, trimmed_rep);
        } else {
            let pos = find_import_insert_offset(file.grammar, &file.current_text);
            let mut payload = String::new();
            if pos > 0 && !file.current_text[..pos].ends_with('\n') {
                payload.push('\n');
            }
            payload.push_str(trimmed_rep);
            payload.push('\n');
            if pos < file.current_text.len() && !file.current_text[pos..].starts_with('\n') {
                payload.push('\n');
            }
            file.replace_range(pos, pos, &payload);
        }
        return Ok(());
    }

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

    let span = &spans[0];
    let (attr_start_byte, _) = leading_attributed_start_byte(&file.current_text, span.start_byte);
    let sym_line_start_byte = file.current_text[..span.start_byte]
        .rfind('\n')
        .map_or(0, |i| i + 1);
    let line_indent = &file.current_text[sym_line_start_byte..span.start_byte];
    let is_pure_indent =
        !line_indent.is_empty() && line_indent.chars().all(|c| c == ' ' || c == '\t');

    let mut final_rep = normalized_rep;
    if final_rep.ends_with('\n')
        && span.end_byte < file.current_text.len()
        && file.current_text.as_bytes()[span.end_byte] == b'\n'
    {
        final_rep.pop();
    }

    let rep_trimmed = final_rep.trim_start_matches([' ', '\t']);
    let rep_has_doc_or_attr = rep_trimmed.starts_with("///")
        || rep_trimmed.starts_with("/**")
        || rep_trimmed.starts_with("#[")
        || rep_trimmed.starts_with('@');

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
        .find(|l| {
            !l.is_empty()
                && !l.starts_with("//")
                && !l.starts_with('#')
                && !l.starts_with("/*")
                && !l.starts_with('*')
                && !l.starts_with('@')
        })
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
                let pos = find_import_insert_offset(file.grammar, &file.current_text);
                let mut payload = String::new();
                if pos > 0 && !file.current_text[..pos].ends_with('\n') {
                    payload.push('\n');
                }
                payload.push_str(normalized_ins.trim_end_matches('\n'));
                payload.push('\n');
                if pos < file.current_text.len() && !file.current_text[pos..].starts_with('\n') {
                    payload.push('\n');
                }
                file.replace_range(pos, pos, &payload);
                return Ok(());
            }
        }
    } else {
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
        spans.into_iter().next().unwrap()
    };

    let (pos, payload) = if before {
        let (adj_pos, _) = leading_attributed_start_byte(&file.current_text, span.start_byte);
        let mut p = normalized_ins;
        if !p.ends_with('\n') {
            p.push('\n');
        }
        (adj_pos, p)
    } else {
        let tail = &file.current_text[span.end_byte..];
        let line_end = match tail.find('\n') {
            Some(nl) => span.end_byte + nl + 1,
            None => file.current_text.len(),
        };
        let mut p = String::new();
        if line_end > 0 && !file.current_text[..line_end].ends_with('\n') {
            p.push('\n');
        }
        p.push_str(&normalized_ins);
        if !p.ends_with('\n') {
            p.push('\n');
        }
        (line_end, p)
    };

    file.replace_range(pos, pos, &payload);
    Ok(())
}

fn format_block_failure_context(text: &str, target: &str, hint_line: Option<usize>) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return "\nActual file is empty.".to_string();
    }
    let center = if let Some(h) = hint_line {
        h.clamp(1, lines.len())
    } else {
        let first_non_empty = target
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("");
        let target_tokens: Vec<&str> = first_non_empty
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|t| t.len() >= 2)
            .collect();
        let mut best_line = 1usize;
        let mut best_score = 0usize;
        if !target_tokens.is_empty() {
            for (i, line) in lines.iter().enumerate() {
                let score = target_tokens
                    .iter()
                    .filter(|tok| line.contains(**tok))
                    .count();
                if score > best_score {
                    best_score = score;
                    best_line = i + 1;
                }
            }
        }
        best_line
    };
    let start_show = center.saturating_sub(2).max(1);
    let end_show = (center + 2).min(lines.len());
    format!(
        "\nActual file lines near L{start_show}-L{end_show}:\n{}",
        numbered_context_snippet(text, center, 2)
    )
}

fn resolve_block_spans(
    file: &StagedFile,
    idx: usize,
    block: &TextBlock,
    target: &str,
    replacement: &str,
) -> Result<Vec<(usize, usize, String)>> {
    const MAX_DRIFT_LINES: usize = 50;

    let (scope_start, scope_end) = file.line_bounds_to_byte_range(block.start_line, block.end_line);
    let scope = &file.current_text[scope_start..scope_end];

    // 1. Exact substring match inside line scope
    let exact_hits: Vec<usize> = scope
        .match_indices(target)
        .map(|(off, _)| scope_start + off)
        .collect();

    if !exact_hits.is_empty() {
        if exact_hits.len() > 1 && !block.replace_all {
            let lines: Vec<String> = exact_hits
                .iter()
                .map(|off| format!("L{}", file.byte_offset_to_line(*off)))
                .collect();
            let ctx = format_block_failure_context(&file.current_text, target, block.start_line);
            anyhow::bail!(
                "ambiguous target in '{}' (block #{idx}): matched {} occurrences at [{}]; provide more context, line bounds, or replace_all=true{ctx}",
                file.rel_path,
                exact_hits.len(),
                lines.join(", ")
            );
        }
        return if block.replace_all {
            Ok(exact_hits
                .into_iter()
                .map(|pos| (pos, pos + target.len(), replacement.to_string()))
                .collect())
        } else {
            let pos = exact_hits[0];
            Ok(vec![(pos, pos + target.len(), replacement.to_string())])
        };
    }

    // 2. Whitespace-tolerant line-normalized fallback within bounds
    let tolerant_hits = find_whitespace_tolerant_matches(
        &file.current_text,
        target,
        block.start_line,
        block.end_line,
    );
    if !tolerant_hits.is_empty() {
        if tolerant_hits.len() > 1 && !block.replace_all {
            let lines: Vec<String> = tolerant_hits
                .iter()
                .map(|(s, _)| format!("L{}", file.byte_offset_to_line(*s)))
                .collect();
            let ctx = format_block_failure_context(&file.current_text, target, block.start_line);
            anyhow::bail!(
                "ambiguous whitespace-tolerant match in '{}' (block #{idx}): matched {} occurrences at [{}]{ctx}",
                file.rel_path,
                tolerant_hits.len(),
                lines.join(", ")
            );
        }
        return Ok(tolerant_hits
            .into_iter()
            .map(|(start, end)| {
                let matched_slice = &file.current_text[start..end];
                let rep = if matched_slice.ends_with('\n') && !replacement.ends_with('\n') {
                    format!("{replacement}\n")
                } else {
                    replacement.to_string()
                };
                (start, end, rep)
            })
            .collect());
    }

    // 3. Unique <=50-line drift auto-recovery when caller supplied stale line bounds
    if block.start_line.is_some() || block.end_line.is_some() {
        let hint_line = block.start_line.or(block.end_line).unwrap_or(1);
        let full_exact: Vec<usize> = file
            .current_text
            .match_indices(target)
            .map(|(off, _)| off)
            .collect();
        if full_exact.len() == 1 {
            let pos = full_exact[0];
            let actual_line = file.byte_offset_to_line(pos);
            if actual_line.abs_diff(hint_line) <= MAX_DRIFT_LINES {
                return Ok(vec![(pos, pos + target.len(), replacement.to_string())]);
            }
        }

        let full_tolerant =
            find_whitespace_tolerant_matches(&file.current_text, target, None, None);
        if full_tolerant.len() == 1 {
            let (start, end) = full_tolerant[0];
            let actual_line = file.byte_offset_to_line(start);
            if actual_line.abs_diff(hint_line) <= MAX_DRIFT_LINES {
                let matched_slice = &file.current_text[start..end];
                let rep = if matched_slice.ends_with('\n') && !replacement.ends_with('\n') {
                    format!("{replacement}\n")
                } else {
                    replacement.to_string()
                };
                return Ok(vec![(start, end, rep)]);
            }
        }
    }

    let ctx = format_block_failure_context(&file.current_text, target, block.start_line);
    let sym_hint = if !target.contains('\n')
        && (target.contains("::")
            || target.starts_with("impl ")
            || target.starts_with("fn ")
            || target.starts_with("pub fn "))
    {
        "\nHint: 'target' matches literal source lines; to replace a function/type by name, use {\"path\": \"...\", \"symbol\": \"...\", \"replacement\": \"...\"} instead."
    } else {
        ""
    };
    anyhow::bail!(
        "target block #{idx} not found in '{}' (tried exact, whitespace-tolerant, and <=50-line drift recovery){sym_hint}{ctx}",
        file.rel_path
    );
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn spans_overlap_pending(pending: &BTreeMap<usize, (usize, String)>, start: usize, end: usize) -> bool {
    if let Some((_, &(prev_end, _))) = pending.range(..=start).next_back()
        && prev_end > start
    {
        return true;
    }
    if let Some((&next_start, _)) = pending.range(start..).next()
        && next_start < end
    {
        return true;
    }
    false
}

/// Checks whether applying `pending` edits could create a new exact or whitespace-tolerant match
/// for `target` anywhere in the stitched local neighborhood around those pending edits.
/// Also updates `batch_scan_bytes`; returns `true` (forcing a flush) if cumulative neighborhood
/// scanning would exceed `file.current_text.len()`, keeping multi-block work strictly linear.
fn pending_edits_could_create_match(
    file: &StagedFile,
    pending: &BTreeMap<usize, (usize, String)>,
    target: &str,
    batch_scan_bytes: &mut usize,
) -> bool {
    if pending.is_empty() {
        return false;
    }
    let text = file.current_text.as_str();
    let tlen = target.len();
    let t_lines = target.lines().count().max(1);

    type LocalEditWindow<'a> = (usize, usize, Vec<(usize, usize, &'a str)>);
    // Build merged local windows around every pending edit (already sorted by `start`).
    let mut windows: Vec<LocalEditWindow<'_>> = Vec::new();
    let mut est_bytes = 0usize;
    for (&start, (end, rep)) in pending {
        let start_line = file.byte_offset_to_line(start);
        let end_line = file.byte_offset_to_line(*end);
        let (line_win_start, line_win_end) = file.line_bounds_to_byte_range(
            Some(start_line.saturating_sub(t_lines).max(1)),
            Some(end_line.saturating_add(t_lines)),
        );
        let win_start = floor_char_boundary(text, start.saturating_sub(tlen)).min(line_win_start);
        let win_end = ceil_char_boundary(text, end.saturating_add(tlen)).max(line_win_end);
        if let Some(last) = windows.last_mut()
            && win_start <= last.1
        {
            let added_tail = win_end.saturating_sub(last.1);
            last.1 = last.1.max(win_end);
            last.2.push((start, *end, rep.as_str()));
            est_bytes = est_bytes.saturating_add(added_tail).saturating_add(rep.len());
        } else {
            est_bytes = est_bytes
                .saturating_add(win_end.saturating_sub(win_start))
                .saturating_add(rep.len());
            windows.push((win_start, win_end, vec![(start, *end, rep.as_str())]));
        }
    }

    *batch_scan_bytes = batch_scan_bytes.saturating_add(est_bytes);
    if *batch_scan_bytes > text.len().max(4096) {
        return true;
    }

    for (win_start, win_end, edits) in windows {
        let mut stitched = String::with_capacity(win_end - win_start + 64);
        let mut cursor = win_start;
        for (s, e, rep) in edits {
            stitched.push_str(&text[cursor..s]);
            stitched.push_str(rep);
            cursor = e;
        }
        stitched.push_str(&text[cursor..win_end]);
        if stitched.contains(target)
            || !find_whitespace_tolerant_matches(&stitched, target, None, None).is_empty()
        {
            return true;
        }
    }
    false
}

fn spans_overlap_occupied(occupied: &BTreeMap<usize, usize>, start: usize, end: usize) -> bool {
    if let Some((_, &prev_end)) = occupied.range(..=start).next_back()
        && prev_end > start
    {
        return true;
    }
    if let Some((&next_start, _)) = occupied.range(start..).next()
        && next_start < end
    {
        return true;
    }
    false
}

fn apply_block_replacements(file: &mut StagedFile, blocks: &[TextBlock]) -> Result<()> {
    if blocks.is_empty() {
        anyhow::bail!("empty blocks list for '{}'", file.rel_path);
    }

    let mut pending: BTreeMap<usize, (usize, String)> = BTreeMap::new();
    let mut line_shifting_starts: Vec<usize> = Vec::new();
    let mut batch_scan_bytes = 0usize;

    let flush_pending = |file: &mut StagedFile,
                         pending: &mut BTreeMap<usize, (usize, String)>,
                         line_shifting_starts: &mut Vec<usize>,
                         batch_scan_bytes: &mut usize| {
        if !pending.is_empty() {
            let batch: Vec<(usize, usize, String)> = std::mem::take(pending)
                .into_iter()
                .map(|(s, (e, rep))| (s, e, rep))
                .collect();
            file.replace_ranges_batch(batch);
            line_shifting_starts.clear();
            *batch_scan_bytes = 0;
        }
    };

    for (idx, block) in blocks.iter().enumerate() {
        let target = block.target.replace("\r\n", "\n");
        let replacement = block.replacement.replace("\r\n", "\n");
        if target.is_empty() {
            anyhow::bail!("block #{idx} in '{}' has empty target", file.rel_path);
        }

        // Flush accumulated batch first if any pending edit's stitched neighborhood could create a
        // match for this block's target, or if a line-count-changing edit sits above this block's bounds.
        if !pending.is_empty() {
            let line_bounds_shifted = if block.start_line.is_some() || block.end_line.is_some() {
                let (_, scope_end) = file.line_bounds_to_byte_range(block.start_line, block.end_line);
                line_shifting_starts.iter().any(|&pos| pos < scope_end)
            } else {
                false
            };
            if line_bounds_shifted
                || pending_edits_could_create_match(file, &pending, &target, &mut batch_scan_bytes)
            {
                flush_pending(
                    file,
                    &mut pending,
                    &mut line_shifting_starts,
                    &mut batch_scan_bytes,
                );
            }
        }

        let resolved = match resolve_block_spans(file, idx, block, &target, &replacement) {
            Ok(spans) => {
                let overlaps = spans
                    .iter()
                    .any(|(s, e, _)| spans_overlap_pending(&pending, *s, *e));
                if overlaps && !pending.is_empty() {
                    flush_pending(
                        file,
                        &mut pending,
                        &mut line_shifting_starts,
                        &mut batch_scan_bytes,
                    );
                    resolve_block_spans(file, idx, block, &target, &replacement)?
                } else {
                    spans
                }
            }
            Err(err) => {
                if !pending.is_empty() {
                    flush_pending(
                        file,
                        &mut pending,
                        &mut line_shifting_starts,
                        &mut batch_scan_bytes,
                    );
                    resolve_block_spans(file, idx, block, &target, &replacement)?
                } else {
                    return Err(err);
                }
            }
        };

        for (start, end, rep) in resolved {
            let old_nls = file.current_text[start..end]
                .bytes()
                .filter(|&b| b == b'\n')
                .count();
            let new_nls = rep.bytes().filter(|&b| b == b'\n').count();
            if old_nls != new_nls {
                line_shifting_starts.push(start);
            }
            pending.insert(start, (end, rep));
        }
    }

    flush_pending(
        file,
        &mut pending,
        &mut line_shifting_starts,
        &mut batch_scan_bytes,
    );
    Ok(())
}

fn short_rev(hash: &str) -> String {
    hash.chars().take(6).collect()
}

fn map_old_end_to_new(edits: &[ByteEdit], old_end: usize) -> Option<usize> {
    let mut cur = old_end;
    for e in edits {
        if cur <= e.pos {
            continue;
        } else if cur >= e.pos + e.deleted_len {
            cur = cur - e.deleted_len + e.inserted_len;
        } else {
            return None;
        }
    }
    Some(cur)
}

/// Validates and batch-splices a consecutive run of `FileEdit::ReplaceLines` edits (1-based,
/// ORIGINAL file numbering) in a single linear `String` rebuild (O(file_len + K log K)).
fn apply_line_replacements_batch(file: &mut StagedFile, edits: &[&FileEdit]) -> Result<()> {
    let path = file.rel_path.clone();
    let current = short_rev(&file.original_hash);
    let line_count = file.original_line_count();
    let mut occupied: BTreeMap<usize, usize> = BTreeMap::new();
    let mut batch: Vec<(usize, usize, String)> = Vec::with_capacity(edits.len());

    for edit in edits {
        let FileEdit::ReplaceLines {
            start_line,
            end_line,
            replacement,
            rev,
            ..
        } = edit
        else {
            continue;
        };
        let Some(rev) = rev.as_deref().map(str::trim).filter(|r| !r.is_empty()) else {
            anyhow::bail!(
                "line-range edit needs \"rev\" from the \"=== Slice … rev=xxxxxx ===\" header of the read that showed these lines; re-read \"{path}:{start_line}-{end_line}\" or use {{path,target,replacement}}"
            );
        };
        if !rev.eq_ignore_ascii_case(&current) {
            anyhow::bail!(
                "stale rev {rev} (file is now {current}): \"{path}\" changed since it was read; re-read \"{path}:{start_line}-{end_line}\""
            );
        }
        if *start_line < 1 || *start_line > *end_line || *end_line > line_count {
            anyhow::bail!(
                "line range L{start_line}-L{end_line} is out of range for '{path}' ({line_count} lines)"
            );
        }
        let (old_start, old_end) =
            file.original_line_bounds_to_byte_range(Some(*start_line), Some(*end_line));
        let ended_with_newline = file.decoded.text[old_start..old_end].ends_with('\n');
        let (new_start, new_end) = if file.edits_log.is_empty() {
            (old_start, old_end)
        } else {
            let (Some(ns), Some(ne)) = (
                map_old_offset_to_new(&file.edits_log, old_start),
                map_old_end_to_new(&file.edits_log, old_end),
            ) else {
                anyhow::bail!(
                    "line range L{start_line}-L{end_line} overlaps an earlier edit in this request"
                );
            };
            (ns, ne)
        };
        if new_start > new_end
            || new_end > file.current_text.len()
            || spans_overlap_occupied(&occupied, new_start, new_end)
        {
            anyhow::bail!(
                "line range L{start_line}-L{end_line} overlaps an earlier edit in this request"
            );
        }
        occupied.insert(new_start, new_end);
        let mut rep = replacement.replace("\r\n", "\n");
        if ended_with_newline && !rep.is_empty() && !rep.ends_with('\n') {
            rep.push('\n');
        }
        batch.push((new_start, new_end, rep));
    }

    batch.sort_by_key(|(s, e, _)| (*s, *e));
    file.replace_ranges_batch(batch);
    Ok(())
}

#[cfg(test)]
fn line_bounds_to_byte_range(
    text: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> (usize, usize) {
    let offsets = build_line_offsets(text);
    line_bounds_to_byte_range_indexed(&offsets, text.len(), start_line, end_line)
}

#[cfg(test)]
fn byte_offset_to_line(text: &str, offset: usize) -> usize {
    let offsets = build_line_offsets(text);
    byte_offset_to_line_indexed(&offsets, text.len(), offset)
}

fn find_whitespace_tolerant_matches(
    text: &str,
    target: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> Vec<(usize, usize)> {
    let target_lines: Vec<&str> = target.lines().map(str::trim).collect();
    if target_lines.is_empty() {
        return vec![];
    }

    let mut line_spans: Vec<(usize, usize, &str)> = Vec::new();
    let mut pos = 0usize;
    for seg in text.split_inclusive('\n') {
        let trimmed = seg.trim_end_matches('\n').trim();
        line_spans.push((pos, pos + seg.len(), trimmed));
        pos += seg.len();
    }
    if pos < text.len() {
        let tail = &text[pos..];
        line_spans.push((pos, text.len(), tail.trim()));
    }

    let min_idx = start_line.unwrap_or(1).saturating_sub(1);
    let max_idx_exclusive = end_line.unwrap_or(line_spans.len()).min(line_spans.len());

    let mut matches = Vec::new();
    if target_lines.len() > max_idx_exclusive || min_idx >= max_idx_exclusive {
        return matches;
    }

    let mut i = min_idx;
    while i + target_lines.len() <= max_idx_exclusive {
        let mut all_match = true;
        for (j, t_line) in target_lines.iter().enumerate() {
            if line_spans[i + j].2 != *t_line {
                all_match = false;
                break;
            }
        }
        if all_match {
            let start_b = line_spans[i].0;
            let end_b = line_spans[i + target_lines.len() - 1].1;
            matches.push((start_b, end_b));
            i += target_lines.len();
        } else {
            i += 1;
        }
    }

    matches
}

fn collect_syntax_errors(node: Node<'_>, out: &mut Vec<SyntaxErrorSite>) {
    if !node.has_error() && !node.is_missing() && !node.is_error() {
        return;
    }
    if node.is_missing() {
        let pos = node.start_position();
        out.push(SyntaxErrorSite {
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            line: pos.row + 1,
            column: pos.column + 1,
            kind: format!("MISSING({})", node.kind()),
        });
        return;
    }
    if node.is_error() {
        let pos = node.start_position();
        out.push(SyntaxErrorSite {
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            line: pos.row + 1,
            column: pos.column + 1,
            kind: "ERROR".to_string(),
        });
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_syntax_errors(child, out);
    }
}

fn map_old_offset_to_new(edits: &[ByteEdit], old_off: usize) -> Option<usize> {
    let mut cur = old_off;
    for e in edits {
        if cur < e.pos {
            continue;
        } else if e.deleted_len == 0 {
            cur += e.inserted_len;
        } else if cur >= e.pos + e.deleted_len {
            cur = cur - e.deleted_len + e.inserted_len;
        } else {
            return None;
        }
    }
    Some(cur)
}

fn compute_edited_new_ranges(edits: &[ByteEdit]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for e in edits {
        let del_end = e.pos + e.deleted_len;
        let ins_end = e.pos + e.inserted_len;
        let mut next = Vec::with_capacity(ranges.len() + 1);
        for (rs, re) in ranges {
            if re <= e.pos {
                next.push((rs, re));
            } else if rs >= del_end {
                let shifted_s = rs - e.deleted_len + e.inserted_len;
                let shifted_e = re - e.deleted_len + e.inserted_len;
                next.push((shifted_s, shifted_e));
            } else {
                let clipped_s = rs.min(e.pos);
                let clipped_e = if re > del_end {
                    re - e.deleted_len + e.inserted_len
                } else {
                    ins_end
                };
                next.push((clipped_s, clipped_e));
            }
        }
        next.push((e.pos, ins_end));
        next.sort_by_key(|r| (r.0, r.1));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(next.len());
        for (s, end) in next {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(end);
                continue;
            }
            merged.push((s, end));
        }
        ranges = merged;
    }
    ranges
}

fn error_touches_edited_range(err: &SyntaxErrorSite, edited_ranges: &[(usize, usize)]) -> bool {
    edited_ranges.iter().any(|&(es, ee)| {
        if err.start_byte == err.end_byte {
            err.start_byte >= es && err.start_byte <= ee
        } else if es == ee {
            err.start_byte <= es && err.end_byte >= ee
        } else {
            err.start_byte < ee && err.end_byte > es
        }
    })
}

fn is_closing_delimiter_only(trimmed: &str) -> bool {
    matches!(
        trimmed,
        "}" | "};" | "}," | ")" | ");" | ")," | "]" | "];" | "],"
    )
}

fn trim_line_end_ws(line: &str) -> &str {
    line.trim_end_matches(&['\r', ' ', '\t'][..])
}

fn try_apply_adjusted_lines(file: &mut StagedFile, adjusted: &[FileEdit]) -> bool {
    let saved_text = file.current_text.clone();
    let saved_offsets = file.line_offsets.clone();
    let saved_log = file.edits_log.clone();

    file.current_text = file.decoded.text.clone();
    file.line_offsets = file.original_line_offsets.clone();
    file.edits_log.clear();

    let refs: Vec<&FileEdit> = adjusted.iter().collect();
    let healed = apply_line_replacements_batch(file, &refs).is_ok()
        && check_ast_regression(file).is_none();
    if healed {
        true
    } else {
        file.current_text = saved_text;
        file.line_offsets = saved_offsets;
        file.edits_log = saved_log;
        file.syntax.refresh(&file.current_text);
        false
    }
}

/// Invoked ONLY after `check_ast_regression` already failed on a file whose edits are exclusively
/// `ReplaceLines` (with valid `rev`). Handles 1..=3 duplicated trailing boundary lines (preserving
/// indentation so nested `    }\n}` vs outer `}` heals cleanly) and symmetric 1..=2 duplicated
/// leading boundary lines, accepting a healed candidate ONLY if Tree-sitter AST regression passes
/// with zero newly introduced syntax errors.
fn try_heal_off_by_one_line_end(file: &mut StagedFile, file_edits: &[&FileEdit]) -> bool {
    if file_edits.is_empty()
        || !file_edits
            .iter()
            .all(|e| matches!(e, FileEdit::ReplaceLines { .. }))
    {
        return false;
    }
    let orig_lines: Vec<&str> = file.decoded.text.lines().collect();

    // Compute per-edit candidate `(start_delta_back, end_delta_fwd)` pairs in order of
    // smallest adjustment first (indentation-exact matches before closing-delimiter trim fallback).
    let mut per_edit_candidates: Vec<Vec<(usize, usize)>> = Vec::with_capacity(file_edits.len());
    for ed in file_edits {
        let FileEdit::ReplaceLines {
            start_line,
            end_line,
            replacement,
            ..
        } = ed
        else {
            return false;
        };
        let rep_norm = replacement.trim_end_matches(&['\r', '\n'][..]);
        let rep_lines: Vec<&str> = rep_norm.lines().collect();
        let mut cands: Vec<(usize, usize)> = Vec::new();
        let mut push_cand = |sd: usize, ed_f: usize| {
            if !cands.contains(&(sd, ed_f)) {
                cands.push((sd, ed_f));
            }
        };

        if !rep_lines.is_empty() && *start_line >= 1 && *end_line >= *start_line {
            // 1. Trailing overlap k = 1..=3 with exact indentation (`trim_end`).
            let mut end_hits: Vec<usize> = Vec::new();
            for k in 1..=3usize {
                if rep_lines.len() >= k && *end_line + k <= orig_lines.len() {
                    let tail = &rep_lines[rep_lines.len() - k..];
                    let after = &orig_lines[*end_line..*end_line + k];
                    if tail
                        .iter()
                        .zip(after.iter())
                        .all(|(a, b)| trim_line_end_ws(a) == trim_line_end_ws(b))
                    {
                        end_hits.push(k);
                        push_cand(0, k);
                    }
                }
            }
            // Fallback k = 1: single closing delimiter line matching ignoring leading indent.
            if *end_line < orig_lines.len() {
                let rep_last_trim = rep_lines.last().copied().unwrap_or("").trim();
                let after_trim = orig_lines[*end_line].trim();
                if is_closing_delimiter_only(rep_last_trim) && rep_last_trim == after_trim {
                    if !end_hits.contains(&1) {
                        end_hits.push(1);
                    }
                    push_cand(0, 1);
                }
            }
            // 2. Leading overlap j = 1..=2 with exact indentation (`trim_end`).
            let mut start_hits: Vec<usize> = Vec::new();
            for j in 1..=2usize {
                if rep_lines.len() >= j && *start_line > j {
                    let head = &rep_lines[..j];
                    let before = &orig_lines[*start_line - 1 - j..*start_line - 1];
                    if head
                        .iter()
                        .zip(before.iter())
                        .all(|(a, b)| trim_line_end_ws(a) == trim_line_end_ws(b))
                    {
                        start_hits.push(j);
                        push_cand(j, 0);
                    }
                }
            }
            // 3. Combined (start_delta, end_delta) when both boundaries overlapped.
            for &j in &start_hits {
                for &k in &end_hits {
                    push_cand(j, k);
                }
            }
        }
        push_cand(0, 0);
        per_edit_candidates.push(cands);
    }

    if per_edit_candidates.iter().all(|c| c.len() == 1) {
        return false;
    }

    // Build bounded combinations (prefer adjusting all matching edits together, then per-edit steps).
    let mut combos: Vec<Vec<(usize, usize)>> = Vec::new();
    // Strategy A: apply the first non-(0,0) candidate for every edit that has one.
    let first_all: Vec<(usize, usize)> = per_edit_candidates
        .iter()
        .map(|c| c.first().copied().unwrap_or((0, 0)))
        .collect();
    if first_all.iter().any(|&(s, e)| s > 0 || e > 0) {
        combos.push(first_all);
    }
    // Strategy B: try each individual candidate on a single edit (handles multi-hunk files cleanly).
    for (idx, cands) in per_edit_candidates.iter().enumerate() {
        for &(sd, ed_f) in cands {
            if sd == 0 && ed_f == 0 {
                continue;
            }
            let mut combo = vec![(0, 0); file_edits.len()];
            combo[idx] = (sd, ed_f);
            if !combos.contains(&combo) {
                combos.push(combo);
            }
        }
    }
    // Strategy C: for single-edit files, also ensure every secondary candidate is tried.
    if file_edits.len() == 1 {
        for &(sd, ed_f) in &per_edit_candidates[0] {
            if sd == 0 && ed_f == 0 {
                continue;
            }
            let combo = vec![(sd, ed_f)];
            if !combos.contains(&combo) {
                combos.push(combo);
            }
        }
    }

    for combo in combos.into_iter().take(12) {
        let mut adjusted: Vec<FileEdit> = Vec::with_capacity(file_edits.len());
        for (ed, &(sd, ed_f)) in file_edits.iter().zip(combo.iter()) {
            let FileEdit::ReplaceLines {
                path,
                start_line,
                end_line,
                replacement,
                rev,
            } = ed
            else {
                return false;
            };
            adjusted.push(FileEdit::ReplaceLines {
                path: path.clone(),
                start_line: start_line.saturating_sub(sd).max(1),
                end_line: end_line + ed_f,
                replacement: replacement.clone(),
                rev: rev.clone(),
            });
        }
        if try_apply_adjusted_lines(file, &adjusted) {
            return true;
        }
    }

    false
}

fn check_ast_regression(file: &mut StagedFile) -> Option<AstDiagnostic> {
    file.syntax.refresh(&file.current_text);
    let baseline_tree = file.syntax.baseline.as_ref()?;
    let new_tree = file.syntax.current.as_ref()?;

    let mut baseline_sites = Vec::new();
    collect_syntax_errors(baseline_tree.root_node(), &mut baseline_sites);

    let mut new_sites = Vec::new();
    collect_syntax_errors(new_tree.root_node(), &mut new_sites);

    if new_sites.is_empty() {
        return None;
    }

    let edited_ranges = compute_edited_new_ranges(&file.edits_log);
    let mut used_baseline = vec![false; baseline_sites.len()];
    let mut offending: Option<&SyntaxErrorSite> = None;

    for s in &new_sites {
        // 1. Any syntax error inside a newly edited byte range is unconditionally rejected,
        //    even if another error elsewhere in the file was simultaneously fixed!
        if error_touches_edited_range(s, &edited_ranges) {
            offending = Some(s);
            break;
        }

        // 2. Outside edited ranges, every syntax error must match 1-to-1 with an untouched
        //    baseline error shifted by the exact byte delta, without widening its error span.
        let new_span_len = s.end_byte.saturating_sub(s.start_byte);
        let matched_idx = baseline_sites.iter().enumerate().position(|(i, b)| {
            if used_baseline[i] || b.kind != s.kind {
                return false;
            }
            let base_span_len = b.end_byte.saturating_sub(b.start_byte);
            new_span_len <= base_span_len
                && map_old_offset_to_new(&file.edits_log, b.start_byte) == Some(s.start_byte)
        });

        if let Some(idx) = matched_idx {
            used_baseline[idx] = true;
        } else {
            offending = Some(s);
            break;
        }
    }

    let first_new = offending?;
    let snippet = numbered_context_snippet(&file.current_text, first_new.line, 5);

    Some(AstDiagnostic {
        path: file.rel_path.clone(),
        grammar: file.grammar,
        baseline_errors: baseline_sites.len(),
        new_errors: new_sites.len(),
        line: first_new.line,
        column: first_new.column,
        kind: first_new.kind.clone(),
        context_snippet: snippet,
    })
}

fn numbered_context_snippet(text: &str, center_line: usize, radius: usize) -> String {
    let (safe_text, _) = olem_firewall::redact_secrets_keep_lines(text);
    let lines: Vec<&str> = safe_text.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let start = center_line.saturating_sub(radius + 1);
    let end = (center_line + radius).min(lines.len());
    let mut out = String::new();
    for (idx, line) in lines[start..end].iter().enumerate() {
        let lineno = start + idx + 1;
        let marker = if lineno == center_line { ">" } else { " " };
        out.push_str(&format!("{marker}{lineno}|{line}\n"));
    }
    out.trim_end().to_string()
}

fn sync_temp_file_ordered(f: &fs::File) -> std::io::Result<()> {
    if std::env::var("OLEM_STRICT_FSYNC").ok().as_deref() == Some("1") {
        return f.sync_all();
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // APFS write-barrier ordering avoids per-file NVMe controller flush stalls while
        // guaranteeing temp file blocks land before directory rename & journal transition.
        let rc = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_BARRIERFSYNC) };
        if rc == 0 {
            return Ok(());
        }
    }
    f.sync_all()
}

fn validate_prepared_file(canon_root: &Path, file: &StagedFile) -> Result<()> {
    let resolved = resolve_target_path(canon_root, &file.rel_path, !file.existed_before)?;
    if resolved != file.abs_path || is_sensitive_path(&resolved) {
        anyhow::bail!(
            "concurrent target path change detected on '{}'",
            file.rel_path
        );
    }
    if file.existed_before {
        let meta = fs::metadata(&resolved)?;
        let (expected_mode, current_mode) = (
            file.original_mode & 0o7777,
            get_unix_mode(&meta.permissions()) & 0o7777,
        );
        if current_mode != expected_mode {
            anyhow::bail!(
                "concurrent external permission change detected on '{}' ({expected_mode:o} -> {current_mode:o}) before rename",
                file.rel_path
            );
        }
        if blake3::hash(&fs::read(&resolved)?).to_hex().as_str() != file.original_hash {
            anyhow::bail!(
                "concurrent external modification detected on '{}' before rename",
                file.rel_path
            );
        }
    } else if fs::symlink_metadata(&resolved).is_ok() {
        anyhow::bail!(
            "concurrent external file creation detected on '{}' before rename",
            file.rel_path
        );
    }
    Ok(())
}

fn write_file_atomically(file: &StagedFile, new_bytes: &[u8]) -> Result<()> {
    let parent = file
        .abs_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("target file has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let tmp_name = format!(".olem-tmp-{}", Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);

    // 1. Write temp file -> set original permissions -> barrier/fsync(tmp)
    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(new_bytes)?;
        apply_unix_mode(&f, file.original_mode)?;
        sync_temp_file_ordered(&f)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // 2. Re-verify target file hash AND Unix permissions right before rename (minimal race window)
    if let Err(err) = validate_prepared_file(&file.canon_root, file) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // 3. Atomic rename
    if let Err(e) = fs::rename(&tmp_path, &file.abs_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }

    Ok(())
}

/// Three-state rollback shared by online conflict abort and crash-restart journal recovery:
/// 1. Disk hash == `target_new_hash` & mode == `original_mode` -> restore `original_bytes` + `original_mode` (or unlink if newly created).
/// 2. Disk hash == `original_hash` & mode == `original_mode` (or file absent when `!existed_before`) -> already old state, skip.
/// 3. Otherwise -> user saved a concurrent newer version or modified permissions; preserve user file untouched and return warning!
///
/// Any I/O or rename failure is recorded in `RollbackOutcome::errors` so callers retain the journal.
fn rollback_journal_entries(entries: &[TxJournalEntry]) -> RollbackOutcome {
    let mut outcome = RollbackOutcome::default();
    let mut dirty_parents = BTreeSet::<PathBuf>::new();
    for entry in entries.iter().rev() {
        if !entry.abs_path.exists() {
            if entry.existed_before {
                outcome.warnings.push(format!(
                    "target '{}' was externally removed before rollback",
                    entry.rel_path
                ));
            }
            continue;
        }

        let meta = match fs::metadata(&entry.abs_path) {
            Ok(m) => m,
            Err(e) => {
                outcome.errors.push(format!(
                    "failed to stat '{}' during rollback: {e}",
                    entry.rel_path
                ));
                continue;
            }
        };
        let disk_bytes = match fs::read(&entry.abs_path) {
            Ok(b) => b,
            Err(e) => {
                outcome.errors.push(format!(
                    "failed to read '{}' during rollback: {e}",
                    entry.rel_path
                ));
                continue;
            }
        };
        let disk_hash = blake3::hash(&disk_bytes).to_hex().to_string();
        let current_mode = get_unix_mode(&meta.permissions()) & 0o7777;
        let expected_mode = entry.original_mode & 0o7777;

        if entry.existed_before && disk_hash == entry.original_hash && current_mode == expected_mode
        {
            continue;
        }

        if disk_hash == entry.target_new_hash {
            let mode_matches = if entry.existed_before {
                current_mode == expected_mode
            } else {
                (current_mode & 0o777) == (expected_mode & 0o777)
            };
            if !mode_matches {
                outcome.warnings.push(format!(
                    "preserved concurrent user permission change on '{}' ({:o} -> {:o}) during three-state rollback",
                    entry.rel_path, expected_mode, current_mode
                ));
                continue;
            }

            let Some(parent) = entry.abs_path.parent() else {
                outcome.errors.push(format!(
                    "missing parent directory for '{}' during rollback",
                    entry.rel_path
                ));
                continue;
            };
            let norm_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            if !entry.existed_before {
                if let Err(e) = fs::remove_file(&entry.abs_path) {
                    outcome.errors.push(format!(
                        "failed to unlink newly created '{}' during rollback: {e}",
                        entry.rel_path
                    ));
                    continue;
                }
                dirty_parents.insert(norm_parent);
                continue;
            }

            let tmp = parent.join(format!(".olem-rb-{}", Uuid::new_v4().simple()));
            let restore_res = (|| -> Result<()> {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)?;
                f.write_all(&entry.original_bytes)?;
                apply_unix_mode(&f, entry.original_mode)?;
                sync_temp_file_ordered(&f)?;
                drop(f);
                fs::rename(&tmp, &entry.abs_path)?;
                Ok(())
            })();

            if let Err(e) = restore_res {
                let _ = fs::remove_file(&tmp);
                outcome.errors.push(format!(
                    "failed to restore '{}' during rollback: {e}",
                    entry.rel_path
                ));
            } else {
                dirty_parents.insert(norm_parent);
            }
        } else {
            outcome.warnings.push(format!(
                "preserved concurrent user version of '{}' during three-state rollback",
                entry.rel_path
            ));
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
    use olem_proto::VerifyScope;
    use tempfile::tempdir;

    fn staged_fixture(grammar: GrammarId, source: &str) -> StagedFile {
        let offsets = build_line_offsets(source);
        StagedFile {
            rel_path: "fixture".into(),
            abs_path: PathBuf::from("fixture"),
            canon_root: PathBuf::new(),
            existed_before: true,
            grammar,
            decoded: DecodedFile::from_bytes(source.as_bytes()),
            original_bytes: source.as_bytes().to_vec(),
            original_hash: blake3::hash(source.as_bytes()).to_hex().to_string(),
            original_mode: 0o644,
            original_line_offsets: offsets.clone(),
            current_text: source.into(),
            line_offsets: offsets,
            edits_log: Vec::new(),
            syntax: StagedSyntax::new(grammar, source),
        }
    }

    #[test]
    fn cached_symbols_match_graph_for_all_grammars_and_incremental_edits() {
        let cases = [
            (
                GrammarId::Rust,
                "use std::fmt;\nmod m { pub struct T; impl T { pub fn f() {} } }\n",
            ),
            (
                GrammarId::TypeScript,
                "import x from 'x';\nclass A { f() { return 1; } }\nconst g = () => 2;\n",
            ),
            (
                GrammarId::Tsx,
                "import x from 'x';\nconst App = () => <div/>;\n",
            ),
            (
                GrammarId::JavaScript,
                "import x from 'x';\nfunction f() {}\nclass A { g() {} }\n",
            ),
            (
                GrammarId::Python,
                "import os\nclass A:\n    def f(self):\n        return 1\n",
            ),
            (
                GrammarId::Go,
                "package p\nimport \"fmt\"\ntype A struct {}\nfunc f() {}\n",
            ),
            (
                GrammarId::Java,
                "package p;\nimport java.util.List;\nclass A { A() {} public void f() {} }\n",
            ),
            (
                GrammarId::C,
                "#include <stdio.h>\nstruct A { int x; };\nint f(void) { return 1; }\n",
            ),
            (
                GrammarId::Cpp,
                "#include <vector>\nclass A { public: int f() { return 1; } };\n",
            ),
            (GrammarId::Bash, "function f() { true; }\n"),
        ];
        for (grammar, source) in cases {
            let mut file = staged_fixture(grammar, source);
            for pass in 0..3 {
                let outline = extract_outline("fixture", grammar, &file.current_text);
                let cached = file.symbols().to_vec();
                assert_eq!(cached.len(), outline.symbols.len(), "{grammar:?}");
                for symbol in &outline.symbols {
                    assert_eq!(
                        format!("{:?}", file.find_symbols(&symbol.name)),
                        format!(
                            "{:?}",
                            find_symbol_spans(grammar, &file.current_text, &symbol.name)
                        ),
                        "{grammar:?} pass {pass}"
                    );
                }
                assert_eq!(
                    format!("{:?}", file.import_span()),
                    format!(
                        "{:?}",
                        olem_graph::find_import_block_span(grammar, &file.current_text)
                    )
                );
                assert_eq!(
                    file.syntax.current.as_ref().unwrap().root_node().to_sexp(),
                    parse_tree(grammar, &file.current_text)
                        .unwrap()
                        .root_node()
                        .to_sexp()
                );
                assert!(check_ast_regression(&mut file).is_none(), "{grammar:?}");
                file.replace_range(0, 0, "\n");
            }
        }
    }

    #[test]
    fn sequential_symbol_lookup_rejects_new_ambiguity_and_ast_regression() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let original = "pub fn first() {}\npub fn second() {}\n";
        fs::write(root.join("ambiguous.rs"), original).unwrap();
        let response = apply_edits(
            root,
            &ApplyRequest {
                edits: vec![
                    FileEdit::ReplaceSymbolBody {
                        path: "ambiguous.rs".into(),
                        symbol: "first".into(),
                        replacement: "pub fn second() {}".into(),
                    },
                    FileEdit::ReplaceSymbolBody {
                        path: "ambiguous.rs".into(),
                        symbol: "second".into(),
                        replacement: "pub fn changed() {}".into(),
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(response.edit_status, EditStatus::AbortedConflict);
        assert!(response.error.unwrap().contains("ambiguous"));
        assert_eq!(
            fs::read_to_string(root.join("ambiguous.rs")).unwrap(),
            original
        );
        let mut file = staged_fixture(GrammarId::Rust, original);
        apply_symbol_replacement(
            &mut file,
            "first",
            "pub fn first() { let text = \"中文\"; }",
        )
        .unwrap();
        apply_symbol_replacement(&mut file, "second", "pub fn second() { let bad = ( ; }").unwrap();
        assert!(check_ast_regression(&mut file).is_some());
        assert_eq!(
            file.syntax.current.as_ref().unwrap().root_node().to_sexp(),
            parse_tree(GrammarId::Rust, &file.current_text)
                .unwrap()
                .root_node()
                .to_sexp()
        );
        assert_eq!(
            file.syntax.baseline.as_ref().unwrap().root_node().to_sexp(),
            parse_tree(GrammarId::Rust, original)
                .unwrap()
                .root_node()
                .to_sexp()
        );
    }

    #[test]
    fn sequential_symbols_and_original_lines_preserve_bom_crlf_and_reports() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("multi.rs");
        let original = "\u{feff}pub fn first() -> i32 { 1 }\r\npub fn second() -> i32 { 2 }\r\npub fn third() -> i32 { 3 }\r\n";
        fs::write(&path, original).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o751)).unwrap();
        }
        let req = ApplyRequest {
            edits: vec![
                FileEdit::ReplaceSymbolBody {
                    path: "multi.rs".into(),
                    symbol: "first".into(),
                    replacement: "pub fn renamed() -> i32 {\n    10\n}".into(),
                },
                FileEdit::InsertBeforeSymbol {
                    path: "multi.rs".into(),
                    symbol: "second".into(),
                    insert: "pub fn inserted() {}".into(),
                },
                FileEdit::ReplaceSymbolBody {
                    path: "multi.rs".into(),
                    symbol: "second".into(),
                    replacement: "pub fn second() -> i32 { 20 }".into(),
                },
                FileEdit::ReplaceSymbolBody {
                    path: "multi.rs".into(),
                    symbol: "renamed".into(),
                    replacement: "pub fn first() -> i32 { 11 }".into(),
                },
                FileEdit::ReplaceLines {
                    path: "multi.rs".into(),
                    start_line: 3,
                    end_line: 3,
                    replacement: "pub fn third() -> i32 { 30 }".into(),
                    rev: Some(short_rev(
                        blake3::hash(original.as_bytes()).to_hex().as_ref(),
                    )),
                },
            ],
            ..Default::default()
        };
        let prepared = prepare_edits(dir.path(), &req).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        let response = commit_prepared_edits_with_hooks(prepared, None, None, None, None)
            .unwrap()
            .response;
        assert_eq!(response.edit_status, EditStatus::Committed, "{response:?}");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "\u{feff}pub fn first() -> i32 { 11 }\r\npub fn inserted() {}\r\npub fn second() -> i32 { 20 }\r\npub fn third() -> i32 { 30 }\r\n"
        );
        assert_eq!(response.files[0].changed_ranges, ["L1-L4"]);
        assert_eq!(
            response.files[0].modified_symbols,
            [
                "first (L1-L1)",
                "inserted (L2-L2)",
                "second (L3-L3)",
                "third (L4-L4)"
            ]
        );
        #[cfg(unix)]
        assert_eq!(
            get_unix_mode(&fs::metadata(&path).unwrap().permissions()) & 0o7777,
            0o751
        );
    }

    #[test]
    fn prepared_commit_preflights_every_file_before_any_journal_or_rename() {
        for conflict in ["content", "mode", "creation"] {
            let dir = tempdir().unwrap();
            let root = dir.path();
            fs::write(root.join("first.txt"), "old").unwrap();
            if conflict != "creation" {
                fs::write(root.join("second.txt"), "old").unwrap();
            }
            let req = ApplyRequest {
                edits: vec!["first.txt", "second.txt"]
                    .into_iter()
                    .map(|path| FileEdit::CreateFile {
                        path: path.into(),
                        create: "new".into(),
                        overwrite: true,
                    })
                    .collect(),
                ..Default::default()
            };
            let prepared = prepare_edits(root, &req).unwrap();
            if conflict == "mode" {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(root.join("second.txt"), fs::Permissions::from_mode(0o700))
                        .unwrap();
                }
                #[cfg(not(unix))]
                continue;
            } else {
                fs::write(root.join("second.txt"), "external").unwrap();
            }
            let tx_dir = root.join("transactions");
            let hook = |_: usize, _: &str| -> Result<()> { panic!("must not rename any file") };
            let outcome =
                commit_prepared_edits_with_hooks(prepared, Some(&tx_dir), None, Some(&hook), None)
                    .unwrap();
            assert_eq!(outcome.response.edit_status, EditStatus::AbortedConflict);
            assert_eq!(fs::read_to_string(root.join("first.txt")).unwrap(), "old");
            assert!(!tx_dir.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn prepared_commit_rejects_a_target_redirected_to_identical_content() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for sub in ["a", "b"] {
            fs::create_dir_all(root.join(sub)).unwrap();
            fs::write(root.join(sub).join("f.txt"), "old").unwrap();
        }
        let req = ApplyRequest {
            edits: vec![FileEdit::CreateFile {
                path: "a/f.txt".into(),
                create: "new".into(),
                overwrite: true,
            }],
            ..Default::default()
        };
        let prepared = prepare_edits(root, &req).unwrap();
        fs::rename(root.join("a"), root.join("moved")).unwrap();
        std::os::unix::fs::symlink(root.join("b"), root.join("a")).unwrap();
        let tx_dir = root.join("transactions");
        let outcome =
            commit_prepared_edits_with_hooks(prepared, Some(&tx_dir), None, None, None).unwrap();
        assert_eq!(outcome.response.edit_status, EditStatus::AbortedConflict);
        assert!(
            outcome.response.failed_files[0]
                .error
                .contains("target path change")
        );
        assert_eq!(fs::read_to_string(root.join("b/f.txt")).unwrap(), "old");
        assert_eq!(fs::read_to_string(root.join("moved/f.txt")).unwrap(), "old");
        assert!(!tx_dir.exists());
    }

    #[test]
    fn cross_file_symbol_and_tolerant_block_edit_preserves_crlf_mode_and_reports_changed_ranges() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let tx_dir = root.join(".tx");
        fs::create_dir_all(root.join("src")).unwrap();

        let a_path = root.join("src/a.rs");
        let b_path = root.join("src/b.rs");
        fs::write(
            &a_path,
            "pub fn add(x: i32, y: i32) -> i32 {\r\n    x + y\r\n}\r\n",
        )
        .unwrap();
        fs::write(
            &b_path,
            "pub fn caller() -> i32 {\n    let v = add(1, 2);\n    v * 2\n}\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&b_path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&b_path, perms).unwrap();
        }

        let req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![
                FileEdit::ReplaceSymbolBody {
                    path: "src/a.rs".into(),
                    symbol: "add".into(),
                    replacement: "pub fn add(x: i32, y: i32) -> i32 {\n    x + y + 1\n}".into(),
                },
                FileEdit::ReplaceBlocks {
                    path: "src/b.rs".into(),
                    blocks: vec![TextBlock {
                        target: "  let v = add(1, 2);\n  v * 2".into(),
                        replacement: "    let v = add(2, 3);\n    v * 3".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                },
            ],
            verify: None,
            best_effort: false,
        };

        let resp = apply_edits_with_tx(root, Some(&tx_dir), &req).unwrap();
        assert_eq!(resp.edit_status, EditStatus::Committed);
        assert_eq!(resp.verify_status, VerifyStatus::NotRequested);
        assert_eq!(resp.files.len(), 2);
        assert!(!resp.files[0].changed_ranges.is_empty());
        assert!(
            resp.files[0]
                .modified_symbols
                .iter()
                .any(|s| s.contains("add"))
        );

        // Journal must be cleaned up before response returns
        let leftover: Vec<_> = fs::read_dir(&tx_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("journal"))
            .collect();
        assert!(leftover.is_empty());

        let a_raw = fs::read(&a_path).unwrap();
        assert_eq!(
            String::from_utf8(a_raw).unwrap(),
            "pub fn add(x: i32, y: i32) -> i32 {\r\n    x + y + 1\r\n}\r\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&b_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn three_state_journal_recovery_restores_tx_version_and_preserves_user_edits() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let tx_dir = root.join(".tx");
        fs::create_dir_all(&tx_dir).unwrap();

        let a_path = root.join("a.rs");
        let b_path = root.join("b.rs");
        let a_orig = b"pub fn a() -> i32 { 1 }\n";
        let a_tx = b"pub fn a() -> i32 { 2 }\n";
        let b_orig = b"pub fn b() -> i32 { 10 }\n";
        let b_tx = b"pub fn b() -> i32 { 20 }\n";
        let b_user = b"pub fn b() -> i32 { 999 }\n";

        // Simulate crash: `a.rs` still holds tx bytes, while user subsequently saved `b_user` to `b.rs`!
        fs::write(&a_path, a_tx).unwrap();
        fs::write(&b_path, b_user).unwrap();

        let journal = TxJournal {
            tx_id: "crash-tx-1".into(),
            op_id: None,
            state: Some("prepared".into()),
            worktree_root: root.to_path_buf(),
            receipt: None,
            entries: vec![
                TxJournalEntry {
                    rel_path: "a.rs".into(),
                    abs_path: a_path.clone(),
                    existed_before: true,
                    original_hash: blake3::hash(a_orig).to_hex().to_string(),
                    target_new_hash: blake3::hash(a_tx).to_hex().to_string(),
                    original_mode: 0o644,
                    original_bytes: a_orig.to_vec(),
                },
                TxJournalEntry {
                    rel_path: "b.rs".into(),
                    abs_path: b_path.clone(),
                    existed_before: true,
                    original_hash: blake3::hash(b_orig).to_hex().to_string(),
                    target_new_hash: blake3::hash(b_tx).to_hex().to_string(),
                    original_mode: 0o644,
                    original_bytes: b_orig.to_vec(),
                },
            ],
        };
        fs::write(
            tx_dir.join("crash-tx-1.journal"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();

        let notes = recover_pending_journals(&tx_dir).unwrap();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("preserved concurrent user version of 'b.rs'"))
        );
        // `a.rs` reverted cleanly to `a_orig`, while `b.rs` preserved `b_user`!
        assert_eq!(fs::read(&a_path).unwrap(), a_orig);
        assert_eq!(fs::read(&b_path).unwrap(), b_user);
    }

    #[test]
    fn rejects_ambiguous_duplicate_match_with_zero_disk_writes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let p = root.join("dup.rs");
        let original = "fn one() { let x = 1; }\nfn two() { let x = 1; }\n";
        fs::write(&p, original).unwrap();

        let req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![FileEdit::ReplaceBlocks {
                path: "dup.rs".into(),
                blocks: vec![TextBlock {
                    target: "let x = 1;".into(),
                    replacement: "let x = 2;".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            }],
            verify: Some(VerifyScope::Affected),
            best_effort: false,
        };

        let resp = apply_edits(root, &req).unwrap();
        assert_eq!(resp.edit_status, EditStatus::AbortedConflict);
        assert_eq!(resp.verify_status, VerifyStatus::SkippedEditAborted);
        assert!(resp.error.unwrap().contains("ambiguous"));
        assert_eq!(fs::read_to_string(&p).unwrap(), original);
    }

    #[test]
    fn ast_gate_blocks_new_error_or_missing_and_leaves_all_files_untouched() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let good_path = root.join("good.rs");
        let broken_path = root.join("broken.rs");
        let good_orig = "pub fn ok() -> i32 { 1 }\n";
        let broken_orig = "pub fn calc(a: i32) -> i32 {\n    let b = a + 1;\n    b\n}\n";
        fs::write(&good_path, good_orig).unwrap();
        fs::write(&broken_path, broken_orig).unwrap();

        let req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![
                FileEdit::ReplaceSymbolBody {
                    path: "good.rs".into(),
                    symbol: "ok".into(),
                    replacement: "pub fn ok() -> i32 { 2 }".into(),
                },
                FileEdit::ReplaceSymbolBody {
                    path: "broken.rs".into(),
                    symbol: "calc".into(),
                    replacement: "pub fn calc(a: i32) -> i32 {\n    let b = a + ;\n    b\n".into(),
                },
            ],
            verify: Some(VerifyScope::Affected),
            best_effort: false,
        };

        let resp = apply_edits(root, &req).unwrap();
        assert_eq!(resp.edit_status, EditStatus::AbortedAst);
        assert_eq!(resp.verify_status, VerifyStatus::SkippedEditAborted);
        assert_eq!(resp.ast_diagnostics.len(), 1);
        assert_eq!(fs::read_to_string(&good_path).unwrap(), good_orig);
        assert_eq!(fs::read_to_string(&broken_path).unwrap(), broken_orig);
    }

    #[test]
    fn allows_edit_on_file_with_preexisting_syntax_error_when_not_worsened_and_infers_omitted_mode()
    {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let p = root.join("preexisting.rs");
        let orig = "fn broken( { }\npub fn healthy() -> i32 { 1 }\n";
        fs::write(&p, orig).unwrap();

        // Also test untagged FileEdit JSON without `mode`!
        let req_json = r#"{"edits":[{"path":"preexisting.rs","symbol":"healthy","replacement":"pub fn healthy() -> i32 { 42 }"}]}"#;
        let req: ApplyRequest = serde_json::from_str(req_json).unwrap();

        let resp = apply_edits(root, &req).unwrap();
        assert_eq!(resp.edit_status, EditStatus::Committed);
        assert!(fs::read_to_string(&p).unwrap().contains("42"));
    }

    #[test]
    fn online_rollback_covers_b_conflict_both_a_and_b_user_save_and_chmod_conflict() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let tx_dir = root.join(".tx");
        let a_path = root.join("a.rs");
        let b_path = root.join("b.rs");

        // Case 1: After A is renamed, user modifies B -> A rolled back to original, user B preserved!
        fs::write(&a_path, "pub fn a() -> i32 { 1 }\n").unwrap();
        fs::write(&b_path, "pub fn b() -> i32 { 10 }\n").unwrap();
        let req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![
                FileEdit::ReplaceSymbolBody {
                    path: "a.rs".into(),
                    symbol: "a".into(),
                    replacement: "pub fn a() -> i32 { 2 }".into(),
                },
                FileEdit::ReplaceSymbolBody {
                    path: "b.rs".into(),
                    symbol: "b".into(),
                    replacement: "pub fn b() -> i32 { 20 }".into(),
                },
            ],
            verify: Some(VerifyScope::Affected),
            best_effort: false,
        };
        let b_for_hook = b_path.clone();
        let out1 = apply_edits_with_tx_and_hook(
            root,
            Some(&tx_dir),
            &req,
            Some(&move |idx, _| {
                if idx == 0 {
                    fs::write(&b_for_hook, "pub fn b() -> i32 { 777 }\n").unwrap();
                }
                Ok(())
            }),
        )
        .unwrap();
        assert_eq!(out1.response.edit_status, EditStatus::AbortedConflict);
        assert_eq!(
            out1.response.verify_status,
            VerifyStatus::SkippedEditAborted
        );
        assert_eq!(
            fs::read_to_string(&a_path).unwrap(),
            "pub fn a() -> i32 { 1 }\n"
        );
        assert_eq!(
            fs::read_to_string(&b_path).unwrap(),
            "pub fn b() -> i32 { 777 }\n"
        );

        // Case 2: After A is renamed, user saves BOTH B AND a newer A -> BOTH user files preserved!
        fs::write(&a_path, "pub fn a() -> i32 { 1 }\n").unwrap();
        fs::write(&b_path, "pub fn b() -> i32 { 10 }\n").unwrap();
        let a_for_hook = a_path.clone();
        let b_for_hook2 = b_path.clone();
        let out2 = apply_edits_with_tx_and_hook(
            root,
            Some(&tx_dir),
            &req,
            Some(&move |idx, _| {
                if idx == 0 {
                    fs::write(&a_for_hook, "pub fn a() -> i32 { 888 }\n").unwrap();
                    fs::write(&b_for_hook2, "pub fn b() -> i32 { 999 }\n").unwrap();
                }
                Ok(())
            }),
        )
        .unwrap();
        assert_eq!(out2.response.edit_status, EditStatus::AbortedConflict);
        assert!(
            out2.response
                .error
                .as_deref()
                .unwrap_or("")
                .contains("preserved concurrent user version of 'a.rs'")
        );
        assert_eq!(
            fs::read_to_string(&a_path).unwrap(),
            "pub fn a() -> i32 { 888 }\n"
        );
        assert_eq!(
            fs::read_to_string(&b_path).unwrap(),
            "pub fn b() -> i32 { 999 }\n"
        );

        // Case 3: Only B's executable bit changed externally before B rename -> detected & A rolled back!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&a_path, "pub fn a() -> i32 { 1 }\n").unwrap();
            fs::write(&b_path, "pub fn b() -> i32 { 10 }\n").unwrap();
            fs::set_permissions(&b_path, fs::Permissions::from_mode(0o755)).unwrap();
            let b_chmod = b_path.clone();
            let out3 = apply_edits_with_tx_and_hook(
                root,
                Some(&tx_dir),
                &req,
                Some(&move |idx, _| {
                    if idx == 0 {
                        fs::set_permissions(&b_chmod, fs::Permissions::from_mode(0o644)).unwrap();
                    }
                    Ok(())
                }),
            )
            .unwrap();
            assert_eq!(out3.response.edit_status, EditStatus::AbortedConflict);
            assert!(
                out3.response
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("permission change")
            );
            assert_eq!(
                fs::read_to_string(&a_path).unwrap(),
                "pub fn a() -> i32 { 1 }\n"
            );
        }
    }

    #[test]
    fn ast_gate_rejects_same_count_error_swap_allows_pure_shift_and_locates_true_new_error() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let p = root.join("swap.rs");
        // Baseline has 1 syntax error in `broken_a`, while `healthy_b` is valid.
        let orig = "fn broken_a( {\n    let x = 1;\n}\n\npub fn healthy_b(v: i32) -> i32 {\n    v + 1\n}\n";
        fs::write(&p, orig).unwrap();

        // 1. Report Reproduction #3: Fix `broken_a` AND introduce a new error in `healthy_b` (1 -> 1 swap).
        // Must be REJECTED (`AbortedAst`) with diagnostic pointing to `healthy_b`!
        let swap_req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![
                FileEdit::ReplaceBlocks {
                    path: "swap.rs".into(),
                    blocks: vec![TextBlock {
                        target: "fn broken_a( {".into(),
                        replacement: "fn broken_a() {".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                },
                FileEdit::ReplaceSymbolBody {
                    path: "swap.rs".into(),
                    symbol: "healthy_b".into(),
                    replacement: "pub fn healthy_b(v: i32) -> i32 {\n    v +\n}".into(),
                },
            ],
            verify: None,
            best_effort: false,
        };
        let r_swap = apply_edits(root, &swap_req).unwrap();
        assert_eq!(
            r_swap.edit_status,
            EditStatus::AbortedAst,
            "fixing error A while breaking fn B must be rejected!"
        );
        assert_eq!(fs::read_to_string(&p).unwrap(), orig);
        assert!(r_swap.ast_diagnostics[0].line >= 5);

        // 2. Pure line-shift: insert valid header lines above `broken_a`, shifting old error down without new errors -> ALLOWED!
        let shift_req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![FileEdit::ReplaceBlocks {
                path: "swap.rs".into(),
                blocks: vec![TextBlock {
                    target: "pub fn healthy_b(v: i32) -> i32 {\n    v + 1\n}".into(),
                    replacement: "pub fn helper_zero() -> i32 {\n    0\n}\n\npub fn healthy_b(v: i32) -> i32 {\n    v + 2\n}".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            }],
            verify: None,
            best_effort: false,
        };
        let r_shift = apply_edits(root, &shift_req).unwrap();
        assert_eq!(r_shift.edit_status, EditStatus::Committed);

        // 3. Insert lines at top (shifting old error) AND add new error at bottom -> diagnostic must point to bottom, NOT shifted old error!
        let p2 = root.join("shift_diag.rs");
        let orig2 = "pub fn top() -> i32 {\n    1\n}\n\nfn old_broken( {\n}\n\npub fn bottom() -> i32 {\n    10\n}\n";
        fs::write(&p2, orig2).unwrap();
        let shift_plus_new_err = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![
                FileEdit::ReplaceSymbolBody {
                    path: "shift_diag.rs".into(),
                    symbol: "top".into(),
                    replacement:
                        "pub fn top() -> i32 {\n    let a = 1;\n    let b = 2;\n    a + b\n}".into(),
                },
                FileEdit::ReplaceSymbolBody {
                    path: "shift_diag.rs".into(),
                    symbol: "bottom".into(),
                    replacement: "pub fn bottom() -> i32 {\n    let z = ;\n    10\n}".into(),
                },
            ],
            verify: None,
            best_effort: false,
        };
        let r_diag = apply_edits(root, &shift_plus_new_err).unwrap();
        assert_eq!(r_diag.edit_status, EditStatus::AbortedAst);
        assert!(
            r_diag.ast_diagnostics[0].line >= 10,
            "diagnostic should point to newly broken `bottom` (>=L10), got L{}",
            r_diag.ast_diagnostics[0].line
        );
    }

    #[test]
    fn rollback_preserves_user_chmod_retains_journal_on_restore_failure_and_guards_mixed_endings() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        #[cfg_attr(not(unix), allow(unused_variables))]
        let tx_dir = root.join(".tx");

        // 1. Mixed CRLF + LF file preserves untouched line endings & rejects binary NUL files
        let mixed_path = root.join("mixed.rs");
        fs::write(
            &mixed_path,
            b"pub fn first() -> i32 { 1 }\r\npub fn second() -> i32 { 2 }\npub fn third() -> i32 { 3 }\r\n",
        )
        .unwrap();
        let m_resp = apply_edits(
            root,
            &ApplyRequest {
                worktree_root: None,
                op_id: None,
                edits: vec![FileEdit::ReplaceSymbolBody {
                    path: "mixed.rs".into(),
                    symbol: "second".into(),
                    replacement: "pub fn second() -> i32 { 22 }".into(),
                }],
                verify: None,
                best_effort: false,
            },
        )
        .unwrap();
        assert_eq!(m_resp.edit_status, EditStatus::Committed);
        let mixed_after = fs::read(&mixed_path).unwrap();
        assert!(mixed_after.starts_with(b"pub fn first() -> i32 { 1 }\r\n"));
        assert!(mixed_after.ends_with(b"pub fn third() -> i32 { 3 }\r\n"));

        let bin_path = root.join("bad.rs");
        fs::write(&bin_path, b"pub fn x() {}\x00\xff\xfe").unwrap();
        let b_resp = apply_edits(
            root,
            &ApplyRequest {
                worktree_root: None,
                op_id: None,
                edits: vec![FileEdit::ReplaceBlocks {
                    path: "bad.rs".into(),
                    blocks: vec![TextBlock {
                        target: "fn x() {}".into(),
                        replacement: "fn x() { 1 }".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                }],
                verify: None,
                best_effort: false,
            },
        )
        .unwrap();
        assert_eq!(b_resp.edit_status, EditStatus::AbortedConflict);

        // 2. Unix permission preservation when user chmods A after A is renamed + journal retention on restore failure
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let a_p = root.join("pa.rs");
            let b_p = root.join("pb.rs");
            fs::write(&a_p, "pub fn pa() -> i32 { 1 }\n").unwrap();
            fs::write(&b_p, "pub fn pb() -> i32 { 2 }\n").unwrap();
            fs::set_permissions(&a_p, fs::Permissions::from_mode(0o644)).unwrap();

            let a_hook = a_p.clone();
            let b_hook = b_p.clone();
            let req = ApplyRequest {
                worktree_root: None,
                op_id: None,
                edits: vec![
                    FileEdit::ReplaceSymbolBody {
                        path: "pa.rs".into(),
                        symbol: "pa".into(),
                        replacement: "pub fn pa() -> i32 { 11 }".into(),
                    },
                    FileEdit::ReplaceSymbolBody {
                        path: "pb.rs".into(),
                        symbol: "pb".into(),
                        replacement: "pub fn pb() -> i32 { 22 }".into(),
                    },
                ],
                verify: None,
                best_effort: false,
            };
            let out = apply_edits_with_tx_and_hook(
                root,
                Some(&tx_dir),
                &req,
                Some(&move |idx, _| {
                    if idx == 0 {
                        // User exclusively chmods already-written `pa.rs` to 0755 and modifies `pb.rs`!
                        fs::set_permissions(&a_hook, fs::Permissions::from_mode(0o755)).unwrap();
                        fs::write(&b_hook, "pub fn pb() -> i32 { 999 }\n").unwrap();
                    }
                    Ok(())
                }),
            )
            .unwrap();
            assert_eq!(out.response.edit_status, EditStatus::AbortedConflict);
            let mode_pa = fs::metadata(&a_p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode_pa, 0o755,
                "user chmod on pa.rs must not be wiped by rollback"
            );

            // Test journal retention when rollback cannot write to read-only parent directory (when non-root)
            let ro_sub = root.join("ro_dir");
            fs::create_dir_all(&ro_sub).unwrap();
            let ro_file = ro_sub.join("f.rs");
            let orig_b = b"pub fn f() -> i32 { 1 }\n";
            let tx_b = b"pub fn f() -> i32 { 2 }\n";
            fs::write(&ro_file, tx_b).unwrap();
            let j_file = tx_dir.join("retain-test.journal");
            let journal = TxJournal {
                tx_id: "retain-test".into(),
                op_id: None,
                state: Some("prepared".into()),
                worktree_root: root.to_path_buf(),
                receipt: None,
                entries: vec![TxJournalEntry {
                    rel_path: "ro_dir/f.rs".into(),
                    abs_path: ro_file.clone(),
                    existed_before: true,
                    original_hash: blake3::hash(orig_b).to_hex().to_string(),
                    target_new_hash: blake3::hash(tx_b).to_hex().to_string(),
                    original_mode: 0o644,
                    original_bytes: orig_b.to_vec(),
                }],
            };
            fs::create_dir_all(&tx_dir).unwrap();
            fs::write(&j_file, serde_json::to_vec(&journal).unwrap()).unwrap();
            fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555)).unwrap();

            if fs::write(ro_sub.join(".probe"), b"x").is_err() {
                let rec_err = recover_pending_journals(&tx_dir);
                assert!(
                    rec_err.is_err(),
                    "recovery must fail when file restoration fails"
                );
                assert!(
                    j_file.exists(),
                    "journal MUST be retained when restoration fails!"
                );
            }

            fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o755)).unwrap();
            recover_pending_journals(&tx_dir).unwrap();
            assert!(!j_file.exists());
            assert_eq!(fs::read(&ro_file).unwrap(), orig_b);
        }
    }

    #[test]
    fn best_effort_partial_commit_imports_insert_around_symbol_and_drift_recovery() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();

        fs::write(
            root.join("src/a.rs"),
            "use std::collections::HashMap;\n\n/// Doc for alpha\n#[inline]\npub fn alpha() -> i32 {\n    1\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/b.rs"),
            "// header\n\n\n\n\n\n\n\n\n\npub fn drifted() -> i32 {\n    let target_val = 10;\n    target_val\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/c.rs"),
            "use crate::a;\n\npub fn gamma() -> i32 {\n    3\n}\n",
        )
        .unwrap();

        // 1. best_effort: true with 2 valid files (`a.rs` imports + insert_before, `b.rs` 10-line drifted bounds)
        //    and 1 failing file (`c.rs` wrong block target) -> commits a.rs & b.rs, reports c.rs with line context!
        let req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![
                FileEdit::ReplaceSymbolBody {
                    path: "src/a.rs".into(),
                    symbol: "imports".into(),
                    replacement: "use std::collections::{BTreeMap, HashMap};".into(),
                },
                FileEdit::InsertBeforeSymbol {
                    path: "src/a.rs".into(),
                    symbol: "alpha".into(),
                    insert: "pub const FLAG: bool = true;".into(),
                },
                FileEdit::InsertAfterSymbol {
                    path: "src/a.rs".into(),
                    symbol: "alpha".into(),
                    insert: "pub fn beta() -> i32 { 2 }".into(),
                },
                FileEdit::ReplaceBlocks {
                    path: "src/b.rs".into(),
                    blocks: vec![TextBlock {
                        target: "let target_val = 10;".into(),
                        replacement: "let target_val = 99;".into(),
                        start_line: Some(1),
                        end_line: Some(3),
                        replace_all: false,
                    }],
                },
                FileEdit::ReplaceBlocks {
                    path: "src/c.rs".into(),
                    blocks: vec![TextBlock {
                        target: "nonexistent_import_line".into(),
                        replacement: "use crate::b;".into(),
                        start_line: Some(1),
                        end_line: Some(1),
                        replace_all: false,
                    }],
                },
            ],
            verify: Some(VerifyScope::Affected),
            best_effort: true,
        };

        let resp = apply_edits(root, &req).unwrap();
        assert_eq!(resp.edit_status, EditStatus::PartiallyCommitted);
        assert_eq!(resp.verify_status, VerifyStatus::SkippedPartialCommit);
        assert_eq!(resp.files.len(), 2);
        assert_eq!(resp.failed_files.len(), 1);
        assert_eq!(resp.failed_files[0].path, "src/c.rs");
        assert!(
            resp.failed_files[0]
                .error
                .contains("Actual file lines near")
                && resp.failed_files[0].error.contains("use crate::a;"),
            "failure error must include nearby line snippet, got:\n{}",
            resp.failed_files[0].error
        );

        let a_after = fs::read_to_string(root.join("src/a.rs")).unwrap();
        assert!(a_after.contains("use std::collections::{BTreeMap, HashMap};"));
        // FLAG must be inserted BEFORE `/// Doc for alpha` & `#[inline]`, not splitting attributes!
        let flag_pos = a_after.find("pub const FLAG").unwrap();
        let doc_pos = a_after.find("/// Doc for alpha").unwrap();
        assert!(
            flag_pos < doc_pos,
            "insert_before must precede doc/attributes:\n{a_after}"
        );
        assert!(a_after.contains("pub fn beta() -> i32 { 2 }"));

        let b_after = fs::read_to_string(root.join("src/b.rs")).unwrap();
        assert!(
            b_after.contains("let target_val = 99;"),
            "<=50-line drifted block must auto-recover"
        );
        // c.rs must remain untouched on disk
        assert!(
            fs::read_to_string(root.join("src/c.rs"))
                .unwrap()
                .contains("use crate::a;")
        );
    }

    #[test]
    fn flat_target_and_old_string_aliases_and_symbol_doc_comment_dedup_work() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/shipping.rs"),
            "pub struct S;\n\nimpl S {\n    /// Computes shipping cost.\n    pub fn compute(&self, x: i64) -> i64 {\n        x + 1\n    }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/invoice.rs"),
            "pub fn calc(x: i64) -> i64 {\n    let a = x + 1;\n    let b = a * 2;\n    b\n}\n",
        )
        .unwrap();

        // 1. Flat `{path, target, replacement}` + `old_string`/`new_string` compat + symbol replacement WITH leading doc comment
        let raw_json = serde_json::json!({
            "edits": [
                {
                    "path": "src/shipping.rs",
                    "symbol": "S::compute",
                    "replacement": "    /// Computes shipping cost.\n    pub fn compute(&self, x: i64) -> i64 {\n        x * 2\n    }"
                },
                {
                    "path": "src/invoice.rs",
                    "old_string": "    let b = a * 2;",
                    "new_string": "    let b = a * 3;"
                }
            ]
        });
        let req: ApplyRequest = serde_json::from_value(raw_json).unwrap();
        let resp = apply_edits(root, &req).unwrap();
        assert_eq!(resp.edit_status, EditStatus::Committed);

        let ship = fs::read_to_string(root.join("src/shipping.rs")).unwrap();
        assert_eq!(
            ship.matches("/// Computes shipping cost.").count(),
            1,
            "symbol replacement must NOT duplicate leading doc comment:\n{ship}"
        );
        assert!(
            ship.contains("\n    pub fn compute(&self, x: i64) -> i64 {"),
            "symbol replacement must NOT double-indent:\n{ship}"
        );

        let inv = fs::read_to_string(root.join("src/invoice.rs")).unwrap();
        assert!(inv.contains("let b = a * 3;"));

        // 2. Partial snippet mistakenly passed to `symbol` replacement produces actionable AST hint
        let bad_sym: ApplyRequest = serde_json::from_value(serde_json::json!({
            "edits": [{
                "path": "src/invoice.rs",
                "symbol": "calc",
                "replacement": "    let b = a * 4;\n    b"
            }]
        }))
        .unwrap();
        let bad_resp = apply_edits(root, &bad_sym).unwrap();
        assert_eq!(bad_resp.edit_status, EditStatus::AbortedAst);
        assert!(
            bad_resp.failed_files[0]
                .error
                .contains("replaces the entire declaration including its signature"),
            "expected partial-symbol hint, got: {}",
            bad_resp.failed_files[0].error
        );
    }

    #[test]
    fn committed_journal_is_preserved_by_pending_recovery_and_incomplete_preparing_tmp_is_cleaned()
    {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let tx_dir = root.join(".tx");
        fs::create_dir_all(&tx_dir).unwrap();

        let committed_file = root.join("committed.rs");
        fs::write(&committed_file, "pub fn c() -> i32 { 1 }\n").unwrap();
        let req = ApplyRequest {
            worktree_root: None,
            op_id: Some("op-unified-committed".into()),
            edits: vec![FileEdit::ReplaceBlocks {
                path: "committed.rs".into(),
                blocks: vec![TextBlock {
                    target: "{ 1 }".into(),
                    replacement: "{ 2 }".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            }],
            verify: None,
            best_effort: false,
        };
        let meta = TxCommitMeta {
            op_id: "op-unified-committed".into(),
            edits_fingerprint: "fp-unified-1".into(),
            active_verify_instance: String::new(),
            active_verify_pid: 0,
            updated_at_secs: 1_700_000_000,
        };
        let out = apply_edits_with_tx_receipt_and_hooks(
            root,
            Some(&tx_dir),
            &req,
            Some(&meta),
            None,
            None,
        )
        .unwrap();
        assert_eq!(out.response.edit_status, EditStatus::Committed);
        let cpath = out
            .committed_journal_path
            .expect("committed journal path returned");
        assert!(cpath.exists());
        assert!(
            cpath
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("committed-")
        );

        // Simulate a torn `.preparing-*.tmp` file left by a mid-Phase-3 crash or power loss.
        let torn_tmp = tx_dir.join(".preparing-torn-crash.tmp");
        fs::write(&torn_tmp, b"{\"tx_id\":\"torn\",").unwrap();

        // Simulate an uncommitted `prepared-*.journal` from another crashed transaction.
        let rolled_file = root.join("rolled.rs");
        let orig_b = b"pub fn r() -> i32 { 10 }\n";
        let tx_b = b"pub fn r() -> i32 { 20 }\n";
        fs::write(&rolled_file, tx_b).unwrap();
        let prepared_j = TxJournal {
            tx_id: "prep-crash".into(),
            op_id: Some("op-prep-crash".into()),
            state: None,
            worktree_root: root.to_path_buf(),
            entries: vec![TxJournalEntry {
                rel_path: "rolled.rs".into(),
                abs_path: rolled_file.clone(),
                existed_before: true,
                original_hash: blake3::hash(orig_b).to_hex().to_string(),
                target_new_hash: blake3::hash(tx_b).to_hex().to_string(),
                original_mode: 0o644,
                original_bytes: orig_b.to_vec(),
            }],
            receipt: None,
        };
        let prep_path = prepared_journal_path_for_op(&tx_dir, "op-prep-crash");
        fs::write(&prep_path, serde_json::to_vec(&prepared_j).unwrap()).unwrap();

        recover_pending_journals(&tx_dir).unwrap();

        assert!(
            !torn_tmp.exists(),
            "incomplete .preparing-*.tmp must be cleaned"
        );
        assert!(
            !prep_path.exists(),
            "prepared journal must be rolled back and removed"
        );
        assert_eq!(fs::read(&rolled_file).unwrap(), orig_b);

        // Committed journal and its target file must remain completely untouched!
        assert!(
            cpath.exists(),
            "committed journal must NEVER be rolled back or removed"
        );
        assert_eq!(
            fs::read_to_string(&committed_file).unwrap(),
            "pub fn c() -> i32 { 2 }\n"
        );
        let (read_path, read_rec) =
            read_committed_journal(&tx_dir, "op-unified-committed").expect("receipt readable");
        assert_eq!(read_path, cpath);
        assert_eq!(read_rec.op_id, "op-unified-committed");
        assert_eq!(read_rec.edits_fingerprint, "fp-unified-1");
        assert_eq!(list_committed_journals(&tx_dir).len(), 1);
    }

    fn file_rev(path: &Path) -> String {
        blake3::hash(&fs::read(path).unwrap()).to_hex()[..6].to_string()
    }

    fn line_edit(path: &str, s: usize, e: usize, rep: &str, rev: Option<&str>) -> FileEdit {
        FileEdit::ReplaceLines {
            path: path.into(),
            start_line: s,
            end_line: e,
            replacement: rep.into(),
            rev: rev.map(String::from),
        }
    }

    fn run_edits(root: &Path, edits: Vec<FileEdit>) -> ApplyResponse {
        apply_edits(
            root,
            &ApplyRequest {
                worktree_root: None,
                op_id: None,
                edits,
                verify: None,
                best_effort: false,
            },
        )
        .unwrap()
    }

    fn numbered_rs(n: usize) -> String {
        (1..=n).map(|i| format!("// line {i}\n")).collect()
    }

    #[test]
    fn line_edits_replace_original_lines_in_any_order_and_with_block_edits() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let p = root.join("a.rs");
        fs::write(&p, numbered_rs(10)).unwrap();
        let rev = file_rev(&p);

        let r = run_edits(
            root,
            vec![line_edit(
                "a.rs",
                3,
                4,
                "// new three\n// new four\n// extra",
                Some(&rev),
            )],
        );
        assert_eq!(r.edit_status, EditStatus::Committed, "{:?}", r.error);
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.contains("// line 2\n// new three\n// new four\n// extra\n// line 5\n"));

        for descending in [true, false] {
            fs::write(&p, numbered_rs(10)).unwrap();
            let rev = file_rev(&p);
            let mut edits = vec![
                line_edit("a.rs", 2, 3, "// A\n", Some(&rev)),
                line_edit("a.rs", 7, 9, "// B\n// B2\n", Some(&rev)),
            ];
            if descending {
                edits.reverse();
            }
            let r = run_edits(root, edits);
            assert_eq!(r.edit_status, EditStatus::Committed, "{:?}", r.error);
            assert_eq!(
                fs::read_to_string(&p).unwrap(),
                "// line 1\n// A\n// line 4\n// line 5\n// line 6\n// B\n// B2\n// line 10\n"
            );
        }

        fs::write(&p, numbered_rs(10)).unwrap();
        let rev = file_rev(&p);
        let r = run_edits(
            root,
            vec![
                FileEdit::ReplaceBlocks {
                    path: "a.rs".into(),
                    blocks: vec![TextBlock {
                        target: "// line 2".into(),
                        replacement: "// block two\n// block two b".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                },
                line_edit("a.rs", 5, 5, "// five\n", Some(&rev)),
            ],
        );
        assert_eq!(r.edit_status, EditStatus::Committed, "{:?}", r.error);
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.contains("// block two\n// block two b\n// line 3"));
        assert!(text.contains("// line 4\n// five\n// line 6"));

        fs::write(&p, numbered_rs(6)).unwrap();
        let rev = file_rev(&p);
        let r = run_edits(root, vec![line_edit("a.rs", 2, 3, "", Some(&rev))]);
        assert_eq!(r.edit_status, EditStatus::Committed);
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            "// line 1\n// line 4\n// line 5\n// line 6\n"
        );
    }

    #[test]
    fn line_edit_keeps_crlf_and_reports_guard_failures_without_writes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let p = root.join("c.rs");
        fs::write(&p, "// one\r\n// two\r\n// three\r\n").unwrap();
        let rev = file_rev(&p);
        let r = run_edits(
            root,
            vec![line_edit("c.rs", 2, 2, "// TWO\n// TWO b", Some(&rev))],
        );
        assert_eq!(r.edit_status, EditStatus::Committed, "{:?}", r.error);
        assert_eq!(
            fs::read(&p).unwrap(),
            b"// one\r\n// TWO\r\n// TWO b\r\n// three\r\n"
        );

        let orig = numbered_rs(8);
        let q = root.join("g.rs");
        fs::write(&q, &orig).unwrap();
        let rev = file_rev(&q);

        let r = run_edits(root, vec![line_edit("g.rs", 2, 3, "// x\n", None)]);
        assert_ne!(r.edit_status, EditStatus::Committed);
        assert!(
            r.error.as_deref().unwrap_or("").contains("needs \"rev\""),
            "{:?}",
            r.error
        );

        let r = run_edits(
            root,
            vec![line_edit("g.rs", 2, 3, "// x\n", Some("000000"))],
        );
        assert_ne!(r.edit_status, EditStatus::Committed);
        let msg = r.error.clone().unwrap_or_default();
        assert!(
            msg.contains("stale rev 000000") && msg.contains(&format!("file is now {rev}")),
            "{msg}"
        );

        let r = run_edits(root, vec![line_edit("g.rs", 5, 9, "// x\n", Some(&rev))]);
        assert!(
            r.error.as_deref().unwrap_or("").contains("8 lines"),
            "{:?}",
            r.error
        );

        let r = run_edits(
            root,
            vec![
                line_edit("g.rs", 2, 4, "// x\n", Some(&rev)),
                line_edit("g.rs", 4, 5, "// y\n", Some(&rev)),
            ],
        );
        assert!(
            r.error
                .as_deref()
                .unwrap_or("")
                .contains("overlaps an earlier edit"),
            "{:?}",
            r.error
        );

        let r = run_edits(root, vec![line_edit("g.rs", 2, 3, "// x\n", Some(&rev))]);
        assert_eq!(r.edit_status, EditStatus::Committed);
        let r = run_edits(
            root,
            vec![line_edit("g.rs", 2, 3, "// again\n", Some(&rev))],
        );
        assert!(
            r.error.as_deref().unwrap_or("").contains("stale rev"),
            "{:?}",
            r.error
        );

        let w = root.join("w.rs");
        let wsrc = "pub fn a() -> i32 {\n    1\n}\n";
        fs::write(&w, wsrc).unwrap();
        let rev = file_rev(&w);
        let r = run_edits(root, vec![line_edit("w.rs", 2, 2, "    1 +\n", Some(&rev))]);
        assert_eq!(r.edit_status, EditStatus::AbortedAst);
        assert_eq!(fs::read_to_string(&w).unwrap(), wsrc);
    }

    #[test]
    fn incremental_line_offsets_and_batch_splice_match_linear_reference() {
        let mut staged = staged_fixture(
            GrammarId::Rust,
            "fn a() -> i32 {\n    1\n}\nfn b() -> i32 {\n    2\n}\nfn c() -> i32 {\n    3\n}",
        );

        let assert_invariants = |f: &StagedFile| {
            assert_eq!(f.line_offsets, build_line_offsets(&f.current_text));
            for off in 0..=f.current_text.len() {
                if !f.current_text.is_char_boundary(off) {
                    continue;
                }
                assert_eq!(
                    f.point_at_offset(off),
                    text_point(&f.current_text[..off]),
                    "point mismatch at byte {off}"
                );
                assert_eq!(
                    f.byte_offset_to_line(off),
                    byte_offset_to_line(&f.current_text, off),
                    "line mismatch at byte {off}"
                );
                assert_eq!(
                    f.byte_offset_to_line(off),
                    f.current_text[..off].matches('\n').count() + 1,
                    "line reference mismatch at byte {off}"
                );
            }
            for s in [None, Some(1), Some(2), Some(5), Some(99)] {
                for e in [None, Some(0), Some(1), Some(3), Some(9), Some(99)] {
                    assert_eq!(
                        f.line_bounds_to_byte_range(s, e),
                        line_bounds_to_byte_range(&f.current_text, s, e),
                        "bounds mismatch for ({s:?}, {e:?})"
                    );
                }
            }
        };

        assert_invariants(&staged);
        staged.replace_range(20, 21, "10\n    + 20");
        assert_invariants(&staged);
        staged.replace_range(0, 0, "// header\n");
        assert_invariants(&staged);
        staged.replace_range(0, 10, "");
        assert_invariants(&staged);

        // Batch-splice multiple sorted non-overlapping edits in one linear rebuild.
        let dir = tempdir().unwrap();
        let root = dir.path();
        let mut src = String::new();
        for i in 0..40 {
            src.push_str(&format!("pub fn f_{i:02}() -> i32 {{ {i} }}\n"));
        }
        let file = root.join("batch.rs");
        fs::write(&file, &src).unwrap();
        let rev = file_rev(&file);

        // Unsorted non-overlapping multi-line ReplaceLines edits -> batch-spliced atomically.
        let mut edits = Vec::new();
        for line in [35, 5, 20, 1, 40] {
            let idx = line - 1;
            edits.push(line_edit(
                "batch.rs",
                line,
                line,
                &format!("pub fn f_{idx:02}() -> i32 {{ {} }}\n", idx + 1000),
                Some(&rev),
            ));
        }
        let resp = run_edits(root, edits);
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        let after = fs::read_to_string(&file).unwrap();
        for line in [1, 5, 20, 35, 40] {
            let idx = line - 1;
            assert!(
                after.contains(&format!("pub fn f_{idx:02}() -> i32 {{ {} }}", idx + 1000)),
                "missing updated f_{idx:02}"
            );
        }

        // Multi-block + replace_all batch splice.
        let resp2 = run_edits(
            root,
            vec![FileEdit::ReplaceBlocks {
                path: "batch.rs".into(),
                blocks: vec![
                    TextBlock {
                        target: "-> i32".into(),
                        replacement: "-> i64".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: true,
                    },
                    TextBlock {
                        target: "f_01() -> i64 { 1 }".into(),
                        replacement: "f_01() -> i64 { 999 }".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    },
                ],
            }],
        );
        assert_eq!(resp2.edit_status, EditStatus::Committed, "{resp2:?}");
        let after2 = fs::read_to_string(&file).unwrap();
        assert!(!after2.contains("-> i32"));
        assert!(after2.contains("f_01() -> i64 { 999 }"));
    }

    #[test]
    fn best_effort_commit_preserves_prepare_failed_files_on_validation_conflict() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let bad = root.join("bad.rs");
        let good = root.join("good.rs");
        fs::write(&bad, "pub fn broken() -> i32 { 1 }\n").unwrap();
        fs::write(&good, "pub fn ok() -> i32 { 1 }\n").unwrap();

        let req = ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![
                FileEdit::ReplaceSymbolBody {
                    path: "bad.rs".into(),
                    symbol: "broken".into(),
                    replacement: "pub fn broken() -> i32 { ((( }".into(),
                },
                FileEdit::ReplaceSymbolBody {
                    path: "good.rs".into(),
                    symbol: "ok".into(),
                    replacement: "pub fn ok() -> i32 { 2 }".into(),
                },
            ],
            verify: None,
            best_effort: true,
        };
        let prepared = prepare_edits(root, &req).unwrap();

        // Mutate `good.rs` externally before commit so `validate_prepared_file` fails!
        fs::write(&good, "pub fn ok() -> i32 { 99 }\n").unwrap();
        let outcome = commit_prepared_edits_with_hooks(prepared, None, None, None, None).unwrap();
        assert_eq!(outcome.response.edit_status, EditStatus::AbortedConflict);
        let failed_paths: Vec<&str> = outcome
            .response
            .failed_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(
            failed_paths.contains(&"bad.rs"),
            "prepare_edits failed_files must be preserved: {:?}",
            outcome.response.failed_files
        );
        assert!(
            failed_paths.contains(&"good.rs"),
            "validate_prepared_file conflict must also be reported: {:?}",
            outcome.response.failed_files
        );
        assert!(
            !outcome.response.ast_diagnostics.is_empty(),
            "prepare_edits AST diagnostics should be preserved"
        );
    }

    #[test]
    fn block_batching_flushes_when_pending_edit_stitches_later_target() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        // 1a. Substring edit creating a match for a later block (`replace_all: true`):
        // "old" -> "new" turns `foo_old_bar()` into `foo_new_bar()`, so both must be replaced.
        let f1 = root.join("stitch_all.rs");
        fs::write(&f1, "fn a() { foo_old_bar(); }\nfn b() { foo_new_bar(); }\n").unwrap();
        let resp = run_edits(
            root,
            vec![FileEdit::ReplaceBlocks {
                path: "stitch_all.rs".into(),
                blocks: vec![
                    TextBlock {
                        target: "old".into(),
                        replacement: "new".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    },
                    TextBlock {
                        target: "foo_new_bar()".into(),
                        replacement: "baz()".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: true,
                    },
                ],
            }],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        assert_eq!(
            fs::read_to_string(&f1).unwrap(),
            "fn a() { baz(); }\nfn b() { baz(); }\n"
        );

        // 1b. Same case with `replace_all: false` MUST detect ambiguity across L1 and L2!
        let f2 = root.join("stitch_ambig.rs");
        let orig2 = "fn a() { foo_old_bar(); }\nfn b() { foo_new_bar(); }\n";
        fs::write(&f2, orig2).unwrap();
        let resp_ambig = run_edits(
            root,
            vec![FileEdit::ReplaceBlocks {
                path: "stitch_ambig.rs".into(),
                blocks: vec![
                    TextBlock {
                        target: "old".into(),
                        replacement: "new".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    },
                    TextBlock {
                        target: "foo_new_bar()".into(),
                        replacement: "baz()".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    },
                ],
            }],
        );
        assert_eq!(resp_ambig.edit_status, EditStatus::AbortedConflict);
        assert!(
            resp_ambig
                .error
                .as_deref()
                .unwrap_or("")
                .contains("ambiguous target"),
            "{:?}",
            resp_ambig.error
        );
        assert_eq!(fs::read_to_string(&f2).unwrap(), orig2);

        // 2. Deletion-stitching: deleting `/*x*/` stitches `foo/*x*/bar` into `foobar` while
        // another `foobar` already exists later in the file.
        let f3 = root.join("stitch_del.rs");
        fs::write(&f3, "fn a() { foo/*x*/bar(); }\nfn b() { foobar(); }\n").unwrap();
        let resp_del = run_edits(
            root,
            vec![FileEdit::ReplaceBlocks {
                path: "stitch_del.rs".into(),
                blocks: vec![
                    TextBlock {
                        target: "/*x*/".into(),
                        replacement: "".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    },
                    TextBlock {
                        target: "foobar()".into(),
                        replacement: "qux()".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: true,
                    },
                ],
            }],
        );
        assert_eq!(resp_del.edit_status, EditStatus::Committed, "{resp_del:?}");
        assert_eq!(
            fs::read_to_string(&f3).unwrap(),
            "fn a() { qux(); }\nfn b() { qux(); }\n"
        );

        // 3. Boundary-stitching: `x_old` -> `x_foo` next to `_y` creates `foo_y` when another `foo_y` exists.
        let f4 = root.join("stitch_boundary.rs");
        fs::write(&f4, "fn a() { x_old_y(); }\nfn b() { foo_y(); }\n").unwrap();
        let resp_b = run_edits(
            root,
            vec![FileEdit::ReplaceBlocks {
                path: "stitch_boundary.rs".into(),
                blocks: vec![
                    TextBlock {
                        target: "x_old".into(),
                        replacement: "x_foo".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    },
                    TextBlock {
                        target: "foo_y".into(),
                        replacement: "bar_z".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: true,
                    },
                ],
            }],
        );
        assert_eq!(resp_b.edit_status, EditStatus::Committed, "{resp_b:?}");
        assert_eq!(
            fs::read_to_string(&f4).unwrap(),
            "fn a() { x_bar_z(); }\nfn b() { bar_z(); }\n"
        );
    }

    #[test]
    fn replace_lines_heals_off_by_one_duplicate_closing_brace_when_ast_verifies() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let src = r#"/// Parses duration.
/// Examples.
pub fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Some(num) = s.strip_suffix('s') {
        return num
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("bad s {raw}: {e}"));
    }
    if let Some(num) = s.strip_suffix("ms") {
        return num
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("bad ms {raw}: {e}"));
    }
    if let Some(num) = s.strip_suffix('m') {
        return num
            .trim()
            .parse::<u64>()
            .map(|m| m * 60_000)
            .map_err(|e| format!("bad m {raw}: {e}"));
    }
    Err(format!("unsupported '{raw}'"))
}
"#;
        let f = root.join("parser.rs");
        fs::write(&f, src).unwrap();
        let rev = short_rev(&blake3::hash(src.as_bytes()).to_hex());

        // 1. Off-by-one `end_line=22` (line 23 is `    }`, replacement ends with `    }`) heals cleanly!
        let replacement = r#"    if let Some(num) = s.strip_suffix("ms") {
        return num.trim().parse::<u64>().map_err(|e| format!("bad ms {raw}: {e}"));
    }
    if let Some(num) = s.strip_suffix('s') {
        return num.trim().parse::<u64>().map(|v| v * 1_000).map_err(|e| format!("bad s {raw}: {e}"));
    }
    if let Some(num) = s.strip_suffix('m') {
        return num.trim().parse::<u64>().map(|v| v * 60_000).map_err(|e| format!("bad m {raw}: {e}"));
    }"#;
        let resp = run_edits(
            root,
            vec![FileEdit::ReplaceLines {
                path: "parser.rs".into(),
                start_line: 5,
                end_line: 22,
                replacement: replacement.into(),
                rev: Some(rev),
            }],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        let after = fs::read_to_string(&f).unwrap();
        assert!(after.contains("map(|v| v * 1_000)"), "{after}");
        assert!(
            !after.contains("    }\n    }\n    Err("),
            "duplicate closing brace must be healed: {after}"
        );
        assert!(after.ends_with("    Err(format!(\"unsupported '{raw}'\"))\n}\n"));
    }

    #[test]
    fn replace_lines_never_touches_adjacent_outer_brace_when_as_written_ast_is_valid() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let src = "pub fn outer(x: i32) -> i32 {\n    if x > 0 {\n        return x;\n    }\n    0\n}\n";
        let f = root.join("outer.rs");
        fs::write(&f, src).unwrap();
        let rev = short_rev(&blake3::hash(src.as_bytes()).to_hex());

        // Replace lines 2..=5 (`if` block + `0`) with a valid `if`/`else` block ending in `    }`
        // directly before outer `}` on line 6: AST is valid as-written, so line 6 MUST stay untouched!
        let resp = run_edits(
            root,
            vec![FileEdit::ReplaceLines {
                path: "outer.rs".into(),
                start_line: 2,
                end_line: 5,
                replacement: "    if x > 0 {\n        x\n    } else {\n        0\n    }".into(),
                rev: Some(rev),
            }],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        let after = fs::read_to_string(&f).unwrap();
        assert_eq!(
            after,
            "pub fn outer(x: i32) -> i32 {\n    if x > 0 {\n        x\n    } else {\n        0\n    }\n}\n"
        );
    }

    #[test]
    fn replace_lines_still_rejects_genuine_syntax_error_with_ast_gate() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let src = "pub fn demo(x: i32) -> i32 {\n    let y = x + 1;\n    y\n}\n";
        let f = root.join("broken.rs");
        fs::write(&f, src).unwrap();
        let rev = short_rev(&blake3::hash(src.as_bytes()).to_hex());

        let resp = run_edits(
            root,
            vec![FileEdit::ReplaceLines {
                path: "broken.rs".into(),
                start_line: 2,
                end_line: 3,
                replacement: "    let y = (x + 1;\n    }".into(),
                rev: Some(rev),
            }],
        );
        assert_eq!(resp.edit_status, EditStatus::AbortedAst, "{resp:?}");
        assert_eq!(fs::read_to_string(&f).unwrap(), src);
        let err = resp
            .failed_files
            .first()
            .map(|ff| ff.error.as_str())
            .unwrap_or("");
        assert!(err.contains("Hint: verify inclusive start_line..=end_line"), "{err}");
    }

    #[test]
    fn replace_lines_heals_nested_closing_braces_with_different_indentation_and_leading_overlap() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        // Exact B2 reproducer from S7 settlement.rs:
        // line 7 is `    }` (4-space indent) and line 8 is `}` (0-space indent).
        let src = "pub fn compute(x: i64) -> i64 {\n    x + 1\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        assert_eq!(compute(1), 2);\n    }\n}\n";
        let f = root.join("settlement.rs");
        fs::write(&f, src).unwrap();
        let rev = short_rev(&blake3::hash(src.as_bytes()).to_hex());

        // end_line=9 (`    }`), line 10 is `}`, replacement includes BOTH `    }` and `}`!
        let replacement = "pub fn compute(x: i64) -> Result<i64, String> {\n    if x <= 0 { return Err(\"bad\".into()); }\n    Ok(x + 1)\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        assert_eq!(compute(1).unwrap(), 2);\n    }\n    #[test]\n    fn rejects() {\n        assert!(compute(0).is_err());\n    }\n}";
        let resp = run_edits(
            root,
            vec![FileEdit::ReplaceLines {
                path: "settlement.rs".into(),
                start_line: 1,
                end_line: 9,
                replacement: replacement.into(),
                rev: Some(rev),
            }],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        let after = fs::read_to_string(&f).unwrap();
        assert!(!after.ends_with("\n}\n}\n"), "duplicate outer brace must be healed: {after}");
        assert!(after.contains("fn rejects()"), "{after}");

        // Leading overlap: start_line=2 (`    if x <= 0...`) while replacement repeats line 1 (`pub fn compute...`).
        let rev2 = short_rev(&blake3::hash(after.as_bytes()).to_hex());
        let resp2 = run_edits(
            root,
            vec![FileEdit::ReplaceLines {
                path: "settlement.rs".into(),
                start_line: 2,
                end_line: 4,
                replacement: "pub fn compute(x: i64) -> Result<i64, String> {\n    if x <= 0 { return Err(\"non-positive\".into()); }\n    Ok(x + 2)\n}".into(),
                rev: Some(rev2),
            }],
        );
        assert_eq!(resp2.edit_status, EditStatus::Committed, "{resp2:?}");
        let after2 = fs::read_to_string(&f).unwrap();
        assert_eq!(after2.matches("pub fn compute").count(), 1, "{after2}");
        assert!(after2.contains("non-positive"), "{after2}");
    }

    #[test]
    fn symbol_edit_supports_go_receiver_java_record_and_dot_qualified_lookup() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        let go_file = root.join("srv.go");
        fs::write(
            &go_file,
            "package srv\n\ntype Server struct{}\ntype Client struct{}\n\nfunc (s *Server) Close() error {\n\treturn nil\n}\n\nfunc (c *Client) Close() error {\n\treturn nil\n}\n",
        )
        .unwrap();

        // Dot-qualified edit targets only Server::Close, leaving Client::Close untouched.
        let resp = run_edits(
            root,
            vec![FileEdit::ReplaceSymbolBody {
                path: "srv.go".into(),
                symbol: "Server.Close".into(),
                replacement: "func (s *Server) Close() error {\n\tprintln(\"closed\")\n\treturn nil\n}".into(),
            }],
        );
        assert_eq!(resp.edit_status, EditStatus::Committed, "{resp:?}");
        let go_after = fs::read_to_string(&go_file).unwrap();
        assert!(go_after.contains("println(\"closed\")"), "{go_after}");
        assert_eq!(go_after.matches("Close() error").count(), 2, "{go_after}");

        // Non-existent qualified symbol must fail rather than mutating unrelated `Close`.
        let miss = run_edits(
            root,
            vec![FileEdit::ReplaceSymbolBody {
                path: "srv.go".into(),
                symbol: "Unknown.Close".into(),
                replacement: "func (u *Unknown) Close() error { return nil }".into(),
            }],
        );
        assert_ne!(miss.edit_status, EditStatus::Committed, "{miss:?}");

        let java_file = root.join("Order.java");
        fs::write(
            &java_file,
            "package demo;\n\npublic record Order(String id) {\n    public String label() {\n        return id;\n    }\n}\n",
        )
        .unwrap();
        let jresp = run_edits(
            root,
            vec![FileEdit::ReplaceSymbolBody {
                path: "Order.java".into(),
                symbol: "Order.label".into(),
                replacement: "public String label() {\n        return \"order:\" + id;\n    }".into(),
            }],
        );
        assert_eq!(jresp.edit_status, EditStatus::Committed, "{jresp:?}");
        let java_after = fs::read_to_string(&java_file).unwrap();
        assert!(java_after.contains("\"order:\" + id"), "{java_after}");
    }
}
