pub mod sidecar;

use anyhow::{Context, Result};
use olem_graph::{
    extract_outline, find_import_block_span, find_symbol_spans, is_sensitive_path,
    leading_attributed_start_byte, parse_tree,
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
use tree_sitter::Node;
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
    existed_before: bool,
    grammar: GrammarId,
    decoded: DecodedFile,
    original_bytes: Vec<u8>,
    original_hash: String,
    original_mode: u32,
    current_text: String,
    edits_log: Vec<ByteEdit>,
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
    let verify_requested = request.verify.is_some();
    let aborted_verify_status = if verify_requested {
        VerifyStatus::SkippedEditAborted
    } else {
        VerifyStatus::NotRequested
    };

    let make_aborted = |status: EditStatus,
                        err: String,
                        diags: Vec<AstDiagnostic>,
                        failed: Vec<FailedFileEdit>| ApplyOutcome {
        response: ApplyResponse {
            op_id: request.op_id.clone(),
            edit_status: status,
            verify_status: aborted_verify_status,
            files: vec![],
            failed_files: failed,
            ast_diagnostics: diags,
            error: Some(err),
            verify_report: None,
        },
        post_apply_hashes: BTreeMap::new(),
        committed_journal_path: None,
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
    type PreparedEditEntry = (StagedFile, Vec<u8>, String, Vec<String>, Vec<String>);
    let mut prepared_owned: Vec<PreparedEditEntry> = Vec::with_capacity(file_order.len());
    let mut failed_files: Vec<FailedFileEdit> = Vec::new();
    let mut all_ast_diagnostics: Vec<AstDiagnostic> = Vec::new();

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
        let grammar = GrammarId::from_path(&abs_path);
        let mut staged_file = StagedFile {
            rel_path: rel_path.clone(),
            abs_path,
            existed_before,
            grammar,
            decoded,
            original_bytes,
            original_hash,
            original_mode,
            current_text,
            edits_log: Vec::new(),
        };

        let mut edit_err: Option<String> = None;
        for edit in file_edits {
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
                FileEdit::ReplaceLines {
                    start_line,
                    end_line,
                    replacement,
                    rev,
                    ..
                } => apply_line_replacement(
                    &mut staged_file,
                    *start_line,
                    *end_line,
                    replacement,
                    rev.as_deref(),
                ),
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
                        let prev_len = staged_file.current_text.len();
                        staged_file.edits_log.push(ByteEdit {
                            pos: 0,
                            deleted_len: prev_len,
                            inserted_len: normalized.len(),
                        });
                        staged_file.current_text = normalized;
                        Ok(())
                    }
                }
                FileEdit::FastApplyDraft { draft, .. } => {
                    let Some(cfg) = sidecar::SidecarConfig::from_env_or_repo(&canon_root) else {
                        edit_err = Some(
                            "fast_apply_draft unavailable: no inference sidecar configured"
                                .to_string(),
                        );
                        break;
                    };
                    match sidecar::merge_fast_apply_draft(
                        &cfg,
                        &staged_file.rel_path,
                        &staged_file.current_text,
                        draft,
                    ) {
                        Ok(merged) => {
                            let normalized = merged.replace("\r\n", "\n");
                            let prev_len = staged_file.current_text.len();
                            staged_file.edits_log.push(ByteEdit {
                                pos: 0,
                                deleted_len: prev_len,
                                inserted_len: normalized.len(),
                            });
                            staged_file.current_text = normalized;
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

        if let Some(diag) = check_ast_regression(&staged_file) {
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
            let hint = if likely_partial_symbol {
                "\nHint: 'symbol' replacement replaces the entire declaration including its signature (e.g. 'pub fn ... { ... }'). For a partial snippet edit inside a function, use {\"path\": \"...\", \"target\": \"<old lines>\", \"replacement\": \"<new lines>\"} instead."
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
        let (changed_ranges, modified_symbols) = compute_post_edit_locations(&staged_file);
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
fn compute_post_edit_locations(file: &StagedFile) -> (Vec<String>, Vec<String>) {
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

    let outline = extract_outline(&file.rel_path, file.grammar, &file.current_text);
    let modified_symbols: Vec<String> = outline
        .symbols
        .into_iter()
        .filter(|s| s.kind != "impl" && s.start_line <= end_line && s.end_line >= start_line)
        .take(8)
        .map(|s| format!("{} (L{}-L{})", s.name, s.start_line, s.end_line))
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

fn format_symbol_not_found_err(file: &StagedFile, symbol: &str) -> String {
    let outline = extract_outline(&file.rel_path, file.grammar, &file.current_text);
    let available: Vec<String> = outline
        .symbols
        .iter()
        .take(12)
        .map(|s| format!("{} (L{}-L{})", s.name, s.start_line, s.end_line))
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
        if let Some(span) = find_import_block_span(file.grammar, &file.current_text) {
            file.edits_log.push(ByteEdit {
                pos: span.start_byte,
                deleted_len: span.end_byte - span.start_byte,
                inserted_len: trimmed_rep.len(),
            });
            let mut updated = String::with_capacity(file.current_text.len() + trimmed_rep.len());
            updated.push_str(&file.current_text[..span.start_byte]);
            updated.push_str(trimmed_rep);
            updated.push_str(&file.current_text[span.end_byte..]);
            file.current_text = updated;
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
            file.edits_log.push(ByteEdit {
                pos,
                deleted_len: 0,
                inserted_len: payload.len(),
            });
            let mut updated = String::with_capacity(file.current_text.len() + payload.len());
            updated.push_str(&file.current_text[..pos]);
            updated.push_str(&payload);
            updated.push_str(&file.current_text[pos..]);
            file.current_text = updated;
        }
        return Ok(());
    }

    let spans = find_symbol_spans(file.grammar, &file.current_text, symbol);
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

    file.edits_log.push(ByteEdit {
        pos: effective_start,
        deleted_len: span.end_byte - effective_start,
        inserted_len: final_rep.len(),
    });
    let mut updated = String::with_capacity(file.current_text.len() + final_rep.len());
    updated.push_str(&file.current_text[..effective_start]);
    updated.push_str(&final_rep);
    updated.push_str(&file.current_text[span.end_byte..]);
    file.current_text = updated;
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
        match find_import_block_span(file.grammar, &file.current_text) {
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
                file.edits_log.push(ByteEdit {
                    pos,
                    deleted_len: 0,
                    inserted_len: payload.len(),
                });
                let mut updated = String::with_capacity(file.current_text.len() + payload.len());
                updated.push_str(&file.current_text[..pos]);
                updated.push_str(&payload);
                updated.push_str(&file.current_text[pos..]);
                file.current_text = updated;
                return Ok(());
            }
        }
    } else {
        let spans = find_symbol_spans(file.grammar, &file.current_text, symbol);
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

    file.edits_log.push(ByteEdit {
        pos,
        deleted_len: 0,
        inserted_len: payload.len(),
    });
    let mut updated = String::with_capacity(file.current_text.len() + payload.len());
    updated.push_str(&file.current_text[..pos]);
    updated.push_str(&payload);
    updated.push_str(&file.current_text[pos..]);
    file.current_text = updated;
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

fn apply_block_replacements(file: &mut StagedFile, blocks: &[TextBlock]) -> Result<()> {
    if blocks.is_empty() {
        anyhow::bail!("empty blocks list for '{}'", file.rel_path);
    }
    const MAX_DRIFT_LINES: usize = 50;

    for (idx, block) in blocks.iter().enumerate() {
        let target = block.target.replace("\r\n", "\n");
        let replacement = block.replacement.replace("\r\n", "\n");
        if target.is_empty() {
            anyhow::bail!("block #{idx} in '{}' has empty target", file.rel_path);
        }

        let (scope_start, scope_end) =
            line_bounds_to_byte_range(&file.current_text, block.start_line, block.end_line);
        let scope = &file.current_text[scope_start..scope_end];

        // 1. Exact substring match inside line scope
        let exact_hits: Vec<usize> = scope
            .match_indices(&target)
            .map(|(off, _)| scope_start + off)
            .collect();

        if !exact_hits.is_empty() {
            if exact_hits.len() > 1 && !block.replace_all {
                let lines: Vec<String> = exact_hits
                    .iter()
                    .map(|off| format!("L{}", byte_offset_to_line(&file.current_text, *off)))
                    .collect();
                let ctx =
                    format_block_failure_context(&file.current_text, &target, block.start_line);
                anyhow::bail!(
                    "ambiguous target in '{}' (block #{idx}): matched {} occurrences at [{}]; provide more context, line bounds, or replace_all=true{ctx}",
                    file.rel_path,
                    exact_hits.len(),
                    lines.join(", ")
                );
            }
            if block.replace_all {
                let mut updated = file.current_text.clone();
                for &pos in exact_hits.iter().rev() {
                    file.edits_log.push(ByteEdit {
                        pos,
                        deleted_len: target.len(),
                        inserted_len: replacement.len(),
                    });
                    updated.replace_range(pos..pos + target.len(), &replacement);
                }
                file.current_text = updated;
            } else {
                let pos = exact_hits[0];
                file.edits_log.push(ByteEdit {
                    pos,
                    deleted_len: target.len(),
                    inserted_len: replacement.len(),
                });
                let mut updated = String::with_capacity(file.current_text.len());
                updated.push_str(&file.current_text[..pos]);
                updated.push_str(&replacement);
                updated.push_str(&file.current_text[pos + target.len()..]);
                file.current_text = updated;
            }
            continue;
        }

        // 2. Whitespace-tolerant line-normalized fallback within bounds
        let tolerant_hits = find_whitespace_tolerant_matches(
            &file.current_text,
            &target,
            block.start_line,
            block.end_line,
        );
        if !tolerant_hits.is_empty() {
            if tolerant_hits.len() > 1 && !block.replace_all {
                let lines: Vec<String> = tolerant_hits
                    .iter()
                    .map(|(s, _)| format!("L{}", byte_offset_to_line(&file.current_text, *s)))
                    .collect();
                let ctx =
                    format_block_failure_context(&file.current_text, &target, block.start_line);
                anyhow::bail!(
                    "ambiguous whitespace-tolerant match in '{}' (block #{idx}): matched {} occurrences at [{}]{ctx}",
                    file.rel_path,
                    tolerant_hits.len(),
                    lines.join(", ")
                );
            }

            let mut updated = file.current_text.clone();
            for (start, end) in tolerant_hits.into_iter().rev() {
                let matched_slice = &updated[start..end];
                let rep = if matched_slice.ends_with('\n') && !replacement.ends_with('\n') {
                    format!("{replacement}\n")
                } else {
                    replacement.clone()
                };
                file.edits_log.push(ByteEdit {
                    pos: start,
                    deleted_len: end - start,
                    inserted_len: rep.len(),
                });
                updated.replace_range(start..end, &rep);
            }
            file.current_text = updated;
            continue;
        }

        // 3. Unique <=50-line drift auto-recovery when caller supplied stale line bounds
        if block.start_line.is_some() || block.end_line.is_some() {
            let hint_line = block.start_line.or(block.end_line).unwrap_or(1);
            let full_exact: Vec<usize> = file
                .current_text
                .match_indices(&target)
                .map(|(off, _)| off)
                .collect();
            if full_exact.len() == 1 {
                let pos = full_exact[0];
                let actual_line = byte_offset_to_line(&file.current_text, pos);
                if actual_line.abs_diff(hint_line) <= MAX_DRIFT_LINES {
                    file.edits_log.push(ByteEdit {
                        pos,
                        deleted_len: target.len(),
                        inserted_len: replacement.len(),
                    });
                    let mut updated = String::with_capacity(file.current_text.len());
                    updated.push_str(&file.current_text[..pos]);
                    updated.push_str(&replacement);
                    updated.push_str(&file.current_text[pos + target.len()..]);
                    file.current_text = updated;
                    continue;
                }
            }

            let full_tolerant =
                find_whitespace_tolerant_matches(&file.current_text, &target, None, None);
            if full_tolerant.len() == 1 {
                let (start, end) = full_tolerant[0];
                let actual_line = byte_offset_to_line(&file.current_text, start);
                if actual_line.abs_diff(hint_line) <= MAX_DRIFT_LINES {
                    let matched_slice = &file.current_text[start..end];
                    let rep = if matched_slice.ends_with('\n') && !replacement.ends_with('\n') {
                        format!("{replacement}\n")
                    } else {
                        replacement.clone()
                    };
                    file.edits_log.push(ByteEdit {
                        pos: start,
                        deleted_len: end - start,
                        inserted_len: rep.len(),
                    });
                    let mut updated = file.current_text.clone();
                    updated.replace_range(start..end, &rep);
                    file.current_text = updated;
                    continue;
                }
            }
        }

        let ctx = format_block_failure_context(&file.current_text, &target, block.start_line);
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

/// Replaces whole lines `start_line..=end_line` (1-based, ORIGINAL file numbering) guarded by the
/// short content revision shown in the `Slice` header.
fn apply_line_replacement(
    file: &mut StagedFile,
    start_line: usize,
    end_line: usize,
    replacement: &str,
    rev: Option<&str>,
) -> Result<()> {
    let path = file.rel_path.clone();
    let Some(rev) = rev.map(str::trim).filter(|r| !r.is_empty()) else {
        anyhow::bail!(
            "line-range edit needs \"rev\" from the \"=== Slice … rev=xxxxxx ===\" header of the read that showed these lines; re-read \"{path}:{start_line}-{end_line}\" or use {{path,target,replacement}}"
        );
    };
    let current = short_rev(&file.original_hash);
    if !rev.eq_ignore_ascii_case(&current) {
        anyhow::bail!(
            "stale rev {rev} (file is now {current}): \"{path}\" changed since it was read; re-read \"{path}:{start_line}-{end_line}\""
        );
    }
    let original = file.decoded.text.as_str();
    let line_count = original.lines().count();
    if start_line < 1 || start_line > end_line || end_line > line_count {
        anyhow::bail!(
            "line range L{start_line}-L{end_line} is out of range for '{path}' ({line_count} lines)"
        );
    }
    let (old_start, old_end) =
        line_bounds_to_byte_range(original, Some(start_line), Some(end_line));
    let ended_with_newline = original[old_start..old_end].ends_with('\n');
    let (Some(new_start), Some(new_end)) = (
        map_old_offset_to_new(&file.edits_log, old_start),
        map_old_end_to_new(&file.edits_log, old_end),
    ) else {
        anyhow::bail!(
            "line range L{start_line}-L{end_line} overlaps an earlier edit in this request"
        );
    };
    if new_start > new_end || new_end > file.current_text.len() {
        anyhow::bail!(
            "line range L{start_line}-L{end_line} overlaps an earlier edit in this request"
        );
    }
    let mut rep = replacement.replace("\r\n", "\n");
    if ended_with_newline && !rep.is_empty() && !rep.ends_with('\n') {
        rep.push('\n');
    }
    file.edits_log.push(ByteEdit {
        pos: new_start,
        deleted_len: new_end - new_start,
        inserted_len: rep.len(),
    });
    let mut updated = String::with_capacity(file.current_text.len() + rep.len());
    updated.push_str(&file.current_text[..new_start]);
    updated.push_str(&rep);
    updated.push_str(&file.current_text[new_end..]);
    file.current_text = updated;
    Ok(())
}

fn line_bounds_to_byte_range(
    text: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> (usize, usize) {
    if start_line.is_none() && end_line.is_none() {
        return (0, text.len());
    }
    let start_l = start_line.unwrap_or(1).max(1);
    let end_l = end_line.unwrap_or(usize::MAX);

    let mut start_byte = text.len();
    let mut end_byte = text.len();
    let mut pos = 0usize;
    let mut found_start = false;

    for (cur_line, seg) in (1usize..).zip(text.split_inclusive('\n')) {
        if cur_line == start_l {
            start_byte = pos;
            found_start = true;
        }
        pos += seg.len();
        if cur_line == end_l {
            end_byte = pos;
            break;
        }
    }

    if !found_start {
        start_byte = text.len();
    }
    if end_byte < start_byte {
        end_byte = start_byte;
    }
    (start_byte, end_byte)
}

fn byte_offset_to_line(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())].matches('\n').count() + 1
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

fn check_ast_regression(file: &StagedFile) -> Option<AstDiagnostic> {
    let baseline_tree = parse_tree(file.grammar, &file.decoded.text)?;
    let new_tree = parse_tree(file.grammar, &file.current_text)?;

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
    if file.existed_before {
        let current_meta = match fs::metadata(&file.abs_path) {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        };
        let current_mode = get_unix_mode(&current_meta.permissions()) & 0o7777;
        let expected_mode = file.original_mode & 0o7777;
        if current_mode != expected_mode {
            let _ = fs::remove_file(&tmp_path);
            anyhow::bail!(
                "concurrent external permission change detected on '{}' ({:o} -> {:o}) before rename",
                file.rel_path,
                expected_mode,
                current_mode
            );
        }

        let current_disk_bytes = match fs::read(&file.abs_path) {
            Ok(b) => b,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        };
        let current_disk_hash = blake3::hash(&current_disk_bytes).to_hex().to_string();
        if current_disk_hash != file.original_hash {
            let _ = fs::remove_file(&tmp_path);
            anyhow::bail!(
                "concurrent external modification detected on '{}' before rename",
                file.rel_path
            );
        }
    } else if file.abs_path.exists() {
        let _ = fs::remove_file(&tmp_path);
        anyhow::bail!(
            "concurrent external file creation detected on '{}' before rename",
            file.rel_path
        );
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
}
