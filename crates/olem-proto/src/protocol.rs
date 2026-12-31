use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::{CallAnalysis, CallQuery, CallTraversal, GrammarId};

pub const MAX_EXPLORE_QUERIES: usize = 20;
pub const MAX_EXPLORE_OUTLINES: usize = 40;
pub const MAX_EXPLORE_SLICES: usize = 30;
pub const MAX_EXPLORE_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const FIREWALL_SPILL_THRESHOLD_BYTES: usize = 8 * 1024;
pub const FIREWALL_SUMMARY_TARGET_BYTES: usize = 4 * 1024;
/// Devin Desktop hard-truncates every tool result at 8,192 bytes.
pub const DSH_TOTAL_INLINE_CAP_BYTES: usize = 7_700;
/// Antigravity replaces tool outputs above ~10,000 chars with a middle-truncated preview.
pub const AGY_TOTAL_INLINE_CAP_BYTES: usize = 9_500;
/// Claude Code persists MCP text results above 50,000 chars to a file.
pub const CLAUDE_TOTAL_INLINE_CAP_BYTES: usize = 46_000;
/// Codex CLI middle-truncates tool outputs above ~10,000 tokens (~35-38 KB of code).
pub const CODEX_TOTAL_INLINE_CAP_BYTES: usize = 30_000;
/// Pi coding agent truncates tool outputs at 50 KB or 2,000 lines (whichever hits first).
pub const PI_TOTAL_INLINE_CAP_BYTES: usize = 46_000;
/// Fallback total budget for hosts that do not truncate tool output.
pub const DEFAULT_TOTAL_INLINE_CAP_BYTES: usize = 56 * 1024;
pub const DEFAULT_SLICE_INLINE_CAP_BYTES: usize = 48 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OlemMode {
    Lite,
    #[default]
    #[serde(alias = "ultra")] // Saved installations and requests from older hosts.
    Full,
}

impl OlemMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lite => "lite",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    Claude,
    Codex,
    Agy,
    Dsh,
    Pi,
    #[serde(rename = "codebuddy")]
    CodeBuddy,
    Kimi,
    Qoder,
    Custom,
    #[default]
    Auto,
}

impl HostKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Dsh => "dsh",
            Self::Pi => "pi",
            Self::CodeBuddy => "codebuddy",
            Self::Kimi => "kimi",
            Self::Qoder => "qoder",
            Self::Custom => "custom",
            Self::Auto => "auto",
        }
    }

    pub fn total_inline_cap_bytes(&self) -> Option<usize> {
        match self {
            Self::Dsh => Some(DSH_TOTAL_INLINE_CAP_BYTES),
            Self::Agy => Some(AGY_TOTAL_INLINE_CAP_BYTES),
            Self::Codex => Some(CODEX_TOTAL_INLINE_CAP_BYTES),
            Self::Claude => Some(CLAUDE_TOTAL_INLINE_CAP_BYTES),
            Self::Pi => Some(PI_TOTAL_INLINE_CAP_BYTES),
            Self::CodeBuddy | Self::Kimi | Self::Qoder | Self::Custom | Self::Auto => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SliceRequest {
    pub path: String,
    #[serde(default)]
    pub start_line: Option<usize>,
    #[serde(default)]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default)]
    pub fresh: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub full: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_whole_file_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_ranges: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileSliceResult {
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub saved_bytes: usize,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<MatchScope>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

fn is_default_encoding(s: &str) -> bool {
    s.is_empty() || s.eq_ignore_ascii_case("UTF-8")
}

fn is_default_line_ending(s: &str) -> bool {
    s.is_empty() || s == "lf"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchOutputMode {
    #[default]
    Content,
    FilesWithMatches,
    Count,
}

fn default_files_pattern() -> String {
    "*".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExploreQuery {
    Lexical {
        pattern: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        glob: Option<String>,
        #[serde(default)]
        case_sensitive: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        word: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_mode: Option<SearchOutputMode>,
        #[serde(default)]
        max_results: Option<usize>,
    },
    Regex {
        pattern: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        glob: Option<String>,
        #[serde(default)]
        case_sensitive: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        word: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_mode: Option<SearchOutputMode>,
        #[serde(default)]
        max_results: Option<usize>,
    },
    Ast {
        pattern: String,
        #[serde(default)]
        lang: Option<String>,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        glob: Option<String>,
        #[serde(default)]
        max_results: Option<usize>,
    },
    Git {
        args: String,
    },
    Svn {
        args: String,
    },
    Outline {
        paths: Vec<String>,
    },
    Spill {
        spill_id: String,
        #[serde(default, alias = "pattern")]
        query: Option<String>,
        #[serde(default)]
        offset: Option<usize>,
        #[serde(default, alias = "max_results")]
        limit: Option<usize>,
    },
    Files {
        #[serde(default = "default_files_pattern")]
        pattern: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        glob: Option<String>,
        #[serde(default)]
        max_results: Option<usize>,
    },
}

/// The MCP adapter supplies this for both explicit and automatically attached reads.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadContext {
    #[default]
    Connection,
    Bound(u64),
    Unbound,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExploreRequest {
    pub read_context: ReadContext,
    /// Resolve once for all source queries, outlines and slices in this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::svn::deserialize_revision",
        skip_serializing_if = "Option::is_none"
    )]
    pub svn_rev: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub queries: Vec<ExploreQuery>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outline_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub read_slices: Vec<SliceRequest>,
    /// Compact shorthand file/range list (e.g. `["src/lib.rs", "src/coupon.rs:10-60"]`)
    /// resolved in one Rust batch with automatic `SessionReadMap` deduplication.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub read_files: Vec<String>,
    /// Optional total rendered-text budget for the whole explore response (queries, outlines and slices combined).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inline_bytes: Option<usize>,
    /// Optional WarpGrep search pruning when an inference sidecar is configured and healthy.
    #[serde(skip_serializing_if = "is_false")]
    pub warp_grep: bool,
    /// Host-internal reads that must not arm or trigger the session dedup insist logic.
    #[serde(skip_serializing_if = "is_false")]
    pub internal_peek: bool,
    /// Enables MCP soft economic caps on speculative co-requested outlines and unranged whole-file
    /// reads without restricting explicit line ranges or raw CLI/library calls.
    #[serde(skip_serializing_if = "is_false")]
    pub economic_budget: bool,
    /// Defers committing loaded slice spans into `SessionReadMap` until the caller trims/selects
    /// the slices that are actually delivered in the final bounded response.
    #[serde(skip_serializing_if = "is_false")]
    pub defer_session_commit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<MatchScope>,
}

/// Innermost symbol enclosing a match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchScope {
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolEntry {
    pub name: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileOutline {
    pub path: String,
    pub grammar: GrammarId,
    pub total_lines: usize,
    pub symbols: Vec<SymbolEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpillPage {
    pub spill_id: String,
    pub total_chunks: usize,
    pub offset: usize,
    /// Offset in the same ranked query, only when another matching chunk exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    pub chunks: Vec<SpillChunkView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpillChunkView {
    pub chunk_index: usize,
    pub score: f64,
    pub content: String,
}

/// Source coordinates for a plain `git show <ref>:<path>` in a mixed query batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitFileView {
    pub git_commit: String,
    pub path: String,
    pub total_lines: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExploreResultItem {
    Matches {
        query_index: usize,
        pattern: String,
        total_matches: usize,
        #[serde(default, skip_serializing_if = "is_false")]
        count_truncated: bool,
        matches: Vec<SearchMatch>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        not_shown: Vec<(String, usize)>,
    },
    Git {
        query_index: usize,
        args: String,
        output: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file: Option<GitFileView>,
    },
    Svn {
        query_index: usize,
        args: String,
        output: String,
    },
    Outlines {
        outlines: Vec<FileOutline>,
    },
    Slices {
        slices: Vec<FileSliceResult>,
    },
    Spill(SpillPage),
    Spilled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query_index: Option<usize>,
        label: String,
        spill_id: String,
        summary: String,
    },
    Error {
        query_index: usize,
        message: String,
    },
    Note {
        text: String,
    },
}

impl ExploreResultItem {
    pub fn query_index(&self) -> Option<usize> {
        match self {
            Self::Matches { query_index, .. }
            | Self::Git { query_index, .. }
            | Self::Svn { query_index, .. }
            | Self::Error { query_index, .. } => Some(*query_index),
            Self::Spilled { query_index, .. } => *query_index,
            Self::Outlines { .. } | Self::Slices { .. } | Self::Spill(_) | Self::Note { .. } => {
                None
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExploreResponse {
    /// Full commit ID for a read-only Git snapshot. Omitted for working tree requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    /// Pinned SVN revision as rNNN. Git IDs are always full hexadecimal object IDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub svn_rev: Option<String>,
    pub results: Vec<ExploreResultItem>,
    /// Explicit outline requests that could not be read, excluding redacted files.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unavailable_outlines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_paths: Vec<String>,
    /// Pre-rendered safe redacted-paths summary (safe dotenv key names & batched Git status only;
    /// secret values never included), shared across budget estimation, IPC, and final rendering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_section: Option<String>,
    /// Internal IPC acknowledgement token. It is absent for direct calls and is
    /// consumed by the daemon client before the response is exposed to MCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_commit_token: Option<u64>,
}

impl ExploreResponse {
    pub fn snapshot_id(&self) -> Option<&str> {
        self.git_commit.as_deref().or(self.svn_rev.as_deref())
    }

    pub fn report_unavailable_outlines(&mut self, problems: &[String]) {
        if problems.is_empty() {
            return;
        }
        self.unavailable_outlines += problems.len();
        let shown = problems.len().min(5);
        let mut detail = problems[..shown].join(", ");
        if shown < problems.len() {
            detail.push_str(&format!(" (+{} more)", problems.len() - shown));
        }
        self.results.push(ExploreResultItem::Note {
            text: format!(
                "[outline: not found or unreadable inside the workspace: {detail} — locate files with {{\"kind\":\"files\",\"pattern\":\"<name>\"}}]"
            ),
        });
    }

    /// Report failed subqueries even when the caller uses only the successful results.
    pub fn for_each_problem(&self, mut report: impl FnMut(Option<usize>, &str)) {
        for item in &self.results {
            match item {
                ExploreResultItem::Error {
                    query_index,
                    message,
                } => report(Some(*query_index), message),
                ExploreResultItem::Slices { slices } => {
                    for slice in slices {
                        if let Some(message) = slice.content.strip_prefix("[Error] ") {
                            report(None, message);
                        }
                    }
                }
                ExploreResultItem::Note { text }
                    if self.unavailable_outlines > 0 && text.starts_with("[outline:") =>
                {
                    report(None, text)
                }
                _ => {}
            }
        }
    }

    pub fn all_failed(&self) -> bool {
        !self.results.is_empty()
            && self.results.iter().all(|item| match item {
                ExploreResultItem::Error { .. } => true,
                ExploreResultItem::Slices { slices } => {
                    !slices.is_empty() && slices.iter().all(|s| s.content.starts_with("[Error]"))
                }
                _ => false,
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextBlock {
    #[serde(alias = "old_string", alias = "old_text")]
    pub target: String,
    #[serde(alias = "new_string", alias = "new_text")]
    pub replacement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub replace_all: bool,
}

impl TextBlock {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.target.is_empty() {
            return Err("target must be nonempty");
        }
        let start = self.start_line.unwrap_or(1);
        if start == 0 || start > self.end_line.unwrap_or(usize::MAX) {
            return Err("expected 1 <= start_line <= end_line");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FileEdit {
    ReplaceSymbolBody {
        path: String,
        symbol: String,
        replacement: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rev: Option<String>,
    },
    InsertBeforeSymbol {
        path: String,
        symbol: String,
        insert: String,
    },
    InsertAfterSymbol {
        path: String,
        symbol: String,
        insert: String,
    },
    ReplaceBlocks {
        path: String,
        blocks: Vec<TextBlock>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rev: Option<String>,
    },
    ReplaceLines {
        path: String,
        start_line: usize,
        end_line: usize,
        replacement: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rev: Option<String>,
    },
    CreateFile {
        path: String,
        create: String,
        #[serde(default)]
        overwrite: bool,
    },
    FastApplyDraft {
        path: String,
        draft: String,
    },
}

impl<'de> Deserialize<'de> for FileEdit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawFileEdit {
            mode: Option<String>,
            path: String,
            symbol: Option<String>,
            #[serde(alias = "new_string", alias = "new_text", alias = "new_text_alias")]
            replacement: Option<String>,
            #[serde(alias = "old_string", alias = "old_text")]
            target: Option<String>,
            start_line: Option<usize>,
            end_line: Option<usize>,
            #[serde(default)]
            replace_all: bool,
            insert: Option<String>,
            insert_before: Option<String>,
            insert_after: Option<String>,
            blocks: Option<Vec<TextBlock>>,
            create: Option<String>,
            #[serde(default)]
            overwrite: bool,
            draft: Option<String>,
            #[serde(alias = "revision", alias = "hash")]
            rev: Option<String>,
        }

        let mut raw = RawFileEdit::deserialize(deserializer)?;
        let path = raw.path;
        if path.trim().is_empty() {
            return Err(D::Error::custom("edit path must name a file"));
        }
        let mode = raw.mode.as_deref().unwrap_or(match () {
            _ if raw.blocks.is_some() || raw.target.is_some() => "replace_blocks",
            _ if raw.insert_before.is_some() => "insert_before",
            _ if raw.insert_after.is_some() => "insert_after",
            _ if raw.symbol.is_some() => "replace_symbol_body",
            _ if raw.create.is_some() => "create_file",
            _ if raw.draft.is_some() => "fast_apply_draft",
            _ if raw.start_line.is_some() || raw.end_line.is_some() => "replace_lines",
            _ => "",
        });
        let invalid = |reason: &str| D::Error::custom(format!("edit '{path}' ({mode}): {reason}"));
        let has_bounds = raw.start_line.is_some() || raw.end_line.is_some();
        let flat_block = mode == "replace_blocks" && raw.blocks.is_none();
        if mode == "replace_blocks" && raw.blocks.is_some() && has_bounds {
            return Err(invalid(
                "cannot combine outer start_line/end_line with 'blocks'; put start_line and end_line inside the corresponding blocks[i] entry",
            ));
        }
        if mode == "replace_blocks" && raw.blocks.is_some() && raw.replace_all {
            return Err(invalid(
                "cannot combine outer replace_all with 'blocks'; set replace_all inside the corresponding blocks[i] entry",
            ));
        }
        if has_bounds && !flat_block && mode != "replace_lines" {
            return Err(invalid(&format!(
                "start_line/end_line cannot be used with mode='{mode}'; use line-range edits (without symbol/create) or move bounds into blocks[i]"
            )));
        }
        if raw.replace_all && !flat_block {
            return Err(invalid(&format!(
                "replace_all cannot be used with mode='{mode}'; use replace_all with target or inside blocks[i]"
            )));
        }
        if raw.rev.is_some()
            && !matches!(
                mode,
                "replace_lines" | "replace_blocks" | "replace_symbol_body"
            )
        {
            return Err(invalid(&format!(
                "rev cannot be used with mode='{mode}'; use rev with replace_lines, replace_blocks, or replace_symbol_body"
            )));
        }
        if raw.overwrite && !matches!(mode, "create_file" | "create") {
            return Err(invalid(&format!(
                "overwrite cannot be used with mode='{mode}'; use overwrite with create/create_file"
            )));
        }
        let edit = match mode {
            "replace_blocks" => {
                let blocks = match raw.blocks.take() {
                    Some(blocks) => blocks,
                    None => vec![TextBlock {
                        target: raw
                            .target
                            .take()
                            .ok_or_else(|| invalid("provide blocks or target"))?,
                        replacement: raw
                            .replacement
                            .take()
                            .ok_or_else(|| invalid("missing replacement"))?,
                        start_line: raw.start_line,
                        end_line: raw.end_line,
                        replace_all: raw.replace_all,
                    }],
                };
                if blocks.is_empty() {
                    return Err(invalid("blocks must contain at least one edit"));
                }
                for (index, block) in blocks.iter().enumerate() {
                    block
                        .validate()
                        .map_err(|reason| invalid(&format!("blocks[{index}] {reason}")))?;
                }
                FileEdit::ReplaceBlocks {
                    path,
                    blocks,
                    rev: raw.rev.take(),
                }
            }
            "replace_lines" => {
                let start_line = raw
                    .start_line
                    .ok_or_else(|| invalid("missing start_line"))?;
                let end_line = raw.end_line.ok_or_else(|| invalid("missing end_line"))?;
                if start_line == 0 || start_line > end_line {
                    return Err(invalid("expected 1 <= start_line <= end_line"));
                }
                let replacement = raw
                    .replacement
                    .take()
                    .ok_or_else(|| invalid("missing replacement"))?;
                FileEdit::ReplaceLines {
                    path,
                    start_line,
                    end_line,
                    replacement,
                    rev: raw.rev,
                }
            }
            "create_file" | "create" => {
                let create = raw
                    .create
                    .take()
                    .or_else(|| raw.replacement.take())
                    .ok_or_else(|| invalid("missing create"))?;
                FileEdit::CreateFile {
                    path,
                    create,
                    overwrite: raw.overwrite,
                }
            }
            "fast_apply_draft" | "fast_apply" | "draft" => {
                let draft = raw
                    .draft
                    .take()
                    .or_else(|| raw.replacement.take())
                    .ok_or_else(|| invalid("missing draft"))?;
                FileEdit::FastApplyDraft { path, draft }
            }
            "replace_symbol_body"
            | "insert_before_symbol"
            | "insert_before"
            | "insert_after_symbol"
            | "insert_after" => {
                let symbol = raw
                    .symbol
                    .take()
                    .filter(|name| !name.trim().is_empty())
                    .ok_or_else(|| invalid("missing symbol"))?;
                if mode == "replace_symbol_body" {
                    let replacement = raw
                        .replacement
                        .take()
                        .ok_or_else(|| invalid("missing replacement"))?;
                    FileEdit::ReplaceSymbolBody {
                        path,
                        symbol,
                        replacement,
                        rev: raw.rev.take(),
                    }
                } else {
                    let before = matches!(mode, "insert_before_symbol" | "insert_before");
                    let insert = raw
                        .insert
                        .take()
                        .or_else(|| {
                            if before {
                                raw.insert_before.take()
                            } else {
                                raw.insert_after.take()
                            }
                        })
                        .or_else(|| raw.replacement.take())
                        .ok_or_else(|| invalid("missing insert"))?;
                    if before {
                        FileEdit::InsertBeforeSymbol {
                            path,
                            symbol,
                            insert,
                        }
                    } else {
                        FileEdit::InsertAfterSymbol {
                            path,
                            symbol,
                            insert,
                        }
                    }
                }
            }
            _ => {
                return Err(invalid(
                    "expected target + replacement, blocks, symbol + replacement/insert_before/insert_after, create, draft or start_line + end_line + rev + replacement",
                ));
            }
        };
        for (field, present) in [
            ("symbol", raw.symbol.is_some()),
            ("target", raw.target.is_some()),
            ("blocks", raw.blocks.is_some()),
            ("create", raw.create.is_some()),
            ("draft", raw.draft.is_some()),
            ("replacement", raw.replacement.is_some()),
            ("insert", raw.insert.is_some()),
            ("insert_before", raw.insert_before.is_some()),
            ("insert_after", raw.insert_after.is_some()),
        ] {
            if present {
                return Err(D::Error::custom(format!(
                    "conflicting field '{field}' for {mode}, specify one edit per object"
                )));
            }
        }
        Ok(edit)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyScope {
    #[default]
    Affected,
    Full,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    pub edits: Vec<FileEdit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifyScope>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub best_effort: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditStatus {
    Committed,
    PartiallyCommitted,
    AbortedAst,
    AbortedConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    NotRequested,
    SkippedEditAborted,
    SkippedPartialCommit,
    Passed,
    Failed,
    UncoveredZeroTests,
    TaintedByConcurrentEdit,
    InfraError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstDiagnostic {
    pub path: String,
    pub grammar: GrammarId,
    pub baseline_errors: usize,
    pub new_errors: usize,
    pub line: usize,
    /// Nearby line in the unchanged file when staged edits shifted the error site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_line: Option<usize>,
    pub column: usize,
    pub kind: String,
    pub context_snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditedFileSummary {
    pub path: String,
    #[serde(default, skip_serializing_if = "is_default_encoding")]
    pub encoding: String,
    #[serde(default, skip_serializing_if = "is_default_line_ending")]
    pub line_ending: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub old_hash: String,
    pub new_hash: String,
    pub bytes_before: usize,
    pub bytes_after: usize,
    /// Post-edit 1-based line ranges modified in this file (e.g. `["L30-L68"]`),
    /// allowing the model to cite `#L30-L68` directly without re-reading the file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_ranges: Vec<String>,
    /// Post-edit symbols overlapping the modified lines (e.g. `["Coupon::evaluate (L30-L68)"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modified_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedFileEdit {
    pub path: String,
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ast_diagnostic: Option<AstDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    pub edit_status: EditStatus,
    pub verify_status: VerifyStatus,
    pub files: Vec<EditedFileSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_files: Vec<FailedFileEdit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ast_diagnostics: Vec<AstDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_report: Option<VerifyResponse>,
}

impl ApplyResponse {
    pub fn aborted(
        op_id: Option<String>,
        verify: bool,
        edit_status: EditStatus,
        error: String,
    ) -> Self {
        Self {
            op_id,
            edit_status,
            verify_status: if verify {
                VerifyStatus::SkippedEditAborted
            } else {
                VerifyStatus::NotRequested
            },
            files: vec![],
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: Some(error),
            verify_report: None,
        }
    }

    pub fn wrote_files(&self) -> bool {
        matches!(
            self.edit_status,
            EditStatus::Committed | EditStatus::PartiallyCommitted
        )
    }

    pub fn succeeded(&self) -> bool {
        self.edit_status == EditStatus::Committed
            && matches!(
                self.verify_status,
                VerifyStatus::NotRequested | VerifyStatus::Passed
            )
    }
}

/// Distinct external source files needed to qualify one function for automatic mutation.
pub const HIGH_IMPACT_CALLERS: usize = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerifyRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    pub scope: VerifyScope,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// Internal direct argv invocation used by `olem_exec`. Kept separate from shell commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// Workspace-relative working directory for the direct argv invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_workdir: Option<String>,
    /// Full blake3 hashes written by an immediately preceding `olem_apply` transaction,
    /// verified against the frozen snapshot to detect concurrent external edits (`tainted_by_concurrent_edit`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub expected_post_apply_hashes: BTreeMap<String, String>,
    /// Explicit true or false overrides automatic mutation selection, including across IPC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutate: Option<bool>,
    /// Full can also detect widely called functions in the frozen sources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<OlemMode>,
    /// Optional core directory prefixes that auto-trigger mutation testing when modified.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mutation_core_dirs: Vec<String>,
    /// Optional committed apply `op_id` associated with this verification so background daemon
    /// completion persists the final verify outcome even if the client times out waiting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    /// Client-captured toolchain environment variables (`PATH`, `CARGO_HOME`, `RUSTUP_HOME`, etc.)
    /// forwarded so a detached daemon always resolves the caller's active toolchain.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub client_env: BTreeMap<String, String>,
    /// Optional opt-in to allow external network access inside the verification sandbox (default: false).
    #[serde(skip_serializing_if = "is_false")]
    pub allow_network: bool,
    /// Opt in to repository-defined checks from `olem.verify.json` in the frozen snapshot.
    #[serde(skip_serializing_if = "is_false")]
    pub rules: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSource {
    DapSnapshot,
    FallbackBacktraceSlice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapVariable {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var_type: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<DapVariable>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapFrameView {
    pub function: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locals: Vec<DapVariable>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureDiagnosticSnapshot {
    pub diagnostic_source: DiagnosticSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_test: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<DapFrameView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_slice: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_total_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_rev: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redacted_fields: usize,
    pub serialized_bytes: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutantOutcome {
    Killed,
    Survived,
    Timeout,
    EquivalentCandidate,
    InfraError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantResult {
    pub id: String,
    pub path: String,
    pub line: usize,
    pub operator: String,
    pub outcome: MutantOutcome,
    pub diff: String,
    pub evidence: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationReport {
    pub triggered_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
    pub total_mutants: usize,
    pub killed: usize,
    pub survived: usize,
    pub timeout: usize,
    pub equivalent_candidates: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub infra_errors: usize,
    /// Non-equivalent, non-infra-failed mutants (`total_mutants - equivalent_candidates - infra_errors`).
    #[serde(default)]
    pub effective_samples: usize,
    /// Explicitly flagged when `effective_samples == 0` so zero-sample runs are never misread as 100% killed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_effective_samples: bool,
    /// `killed / effective_samples` when `effective_samples > 0` (`timeout` is reported separately and NEVER counted as `killed`).
    pub effective_kill_rate: Option<f64>,
    /// Standard Stryker/PIT mutation score `(killed + timeout) / effective_samples` when `effective_samples > 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_score: Option<f64>,
    pub isolated_replicas_used: usize,
    pub timeout_budget_ms: u64,
    pub duration_ms: u64,
    pub results: Vec<MutantResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarBackend {
    Vllm,
    Sglang,
    Mlx,
    MindIe,
    OpenAiCompatible,
}

impl SidecarBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vllm => "vllm",
            Self::Sglang => "sglang",
            Self::Mlx => "mlx",
            Self::MindIe => "mindie",
            Self::OpenAiCompatible => "openai_compatible",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vllm" => Self::Vllm,
            "sglang" => Self::Sglang,
            "mlx" | "mlx-lm" | "mlx_lm" => Self::Mlx,
            "mindie" | "mind_ie" => Self::MindIe,
            _ => Self::OpenAiCompatible,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellCheckResult {
    pub command: String,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedCoverage {
    /// Complete automatic workspace test plan ran with no uncovered targets.
    FullSuite,
    /// Automatic targeted/affected test plan ran (or live shared dependencies reduced isolation).
    AffectedTargets,
    /// Only caller-specified `commands` executed; automatic workspace test suite was not run.
    ExplicitCommands,
    /// Verification failed, aborted, or executed 0 test cases on a test command.
    #[default]
    Uncovered,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPhaseTimings {
    pub queue_wait_ms: u64,
    pub pre_scan_ms: u64,
    pub dep_check_ms: u64,
    #[serde(default)]
    pub dep_sync_ms: u64,
    /// Wall-clock duration of regular workspace snapshot sync (independent of `hash_ms`).
    pub snapshot_sync_ms: u64,
    /// Cumulative hashing CPU/thread time across snapshot workers (not subtracted from `snapshot_sync_ms`).
    pub hash_ms: u64,
    pub post_scan_ms: u64,
    pub command_ms: u64,
    pub log_process_ms: u64,
    pub scanned_files: usize,
    pub reused_files: usize,
    #[serde(default)]
    pub dep_scanned_files: usize,
    #[serde(default)]
    pub dep_reused_files: usize,
    pub rehashed_bytes: u64,
    /// Live resident set size (RSS) of this Olem process at verification end (excludes child test runners).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub self_current_rss_bytes: u64,
    /// Process-lifetime high-water RSS (`RUSAGE_SELF`) of this Olem process (historical self peak, excludes child processes).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub peak_rss_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyRuleStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyFileState {
    Present,
    Missing,
    NotFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingRequiredFile {
    /// Workspace-relative path. Only file metadata is checked.
    pub path: String,
    pub workspace: VerifyFileState,
    /// Local runs have no snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<VerifyFileState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ignored: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyRuleResult {
    pub name: String,
    pub kind: String,
    pub status: VerifyRuleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_files: Vec<MissingRequiredFile>,
    /// Commands after template expansion that were actually launched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_commands: Vec<String>,
    /// Test paths resolved in the rule's working directory from the frozen snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResponse {
    pub passed: bool,
    /// Raw command execution exit-0 status before zero-test coverage checks.
    #[serde(default)]
    pub commands_succeeded: bool,
    pub exit_code: i32,
    pub scope: VerifyScope,
    /// Actual scope verified by this run (distinguishes `explicit_commands` and `uncovered` from `full_suite`).
    #[serde(default)]
    pub verified_scope: VerifiedCoverage,
    pub toolchain: String,
    pub executed_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_test_count: Option<usize>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_tests_executed: bool,
    pub selection_rationale: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncovered_scope: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shell_checks: Vec<ShellCheckResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_results: Vec<VerifyRuleResult>,
    pub raw_bytes: usize,
    pub folded_bytes: usize,
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input_snapshot_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plan_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sandbox_backend: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tainted_by_concurrent_edit: bool,
    #[serde(default = "default_true")]
    pub workspace_cloned: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub write_fenced: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub network_isolated: bool,
    pub snapshot_isolated: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub queue_wait_ms: u64,
    pub duration_ms: u64,
    /// Failure diagnostic snapshot (DAP or fallback backtrace + static slice, <= 1.5 KB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_snapshot: Option<FailureDiagnosticSnapshot>,
    /// Mutation results or an explanation of why automatic sampling was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_report: Option<MutationReport>,
    /// Verification completed, but its log or terminal operation state could not be persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence_warning: Option<String>,
    /// Segmented local snapshot/execution phase timings and file/hash/memory counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_timings: Option<VerifyPhaseTimings>,
}

impl VerifyResponse {
    /// Prerequisites are checked only after the primary plan succeeds. A separate
    /// rule failure still needs its normal diagnostics and source locations.
    pub fn blocked_by_requirements(&self) -> bool {
        self.rule_results
            .iter()
            .any(|rule| !rule.missing_env.is_empty() || !rule.missing_files.is_empty())
            && !self
                .rule_results
                .iter()
                .any(|rule| rule.status == VerifyRuleStatus::Failed)
    }

    pub fn status(&self) -> VerifyStatus {
        if self.tainted_by_concurrent_edit {
            VerifyStatus::TaintedByConcurrentEdit
        } else if self.passed {
            VerifyStatus::Passed
        } else if self.zero_tests_executed {
            VerifyStatus::UncoveredZeroTests
        } else {
            VerifyStatus::Failed
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeIndexStats {
    pub worktree_id: String,
    pub base_commit: Option<String>,
    pub total_files: usize,
    pub cached_reused: usize,
    pub newly_parsed: usize,
    pub deleted_masked: usize,
    pub reuse_ratio: f64,
    #[serde(default)]
    pub ast_cache_rows: usize,
    #[serde(default)]
    pub ast_cache_bytes: usize,
    #[serde(default)]
    pub ast_gc_evicted: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
// These numeric codes are part of the persisted CSR format.
#[repr(u8)]
pub enum EdgeKind {
    Calls = 0,
    References = 1,
    ImplementsTrait = 2,
    Imports = 3,
    ReExports = 4,
    TypeRef = 5,
}

impl EdgeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Calls => "calls",
            Self::References => "references",
            Self::ImplementsTrait => "implements_trait",
            Self::Imports => "imports",
            Self::ReExports => "re_exports",
            Self::TypeRef => "type_ref",
        }
    }

    pub(crate) const BY_CODE: [Self; 6] = [
        Self::Calls,
        Self::References,
        Self::ImplementsTrait,
        Self::Imports,
        Self::ReExports,
        Self::TypeRef,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
// These numeric codes are part of the persisted CSR format.
#[repr(u8)]
pub enum EdgeSource {
    Scip = 0,
    RustAnalyzer = 1,
    TypeScriptCompiler = 2,
    SyntaxInferred = 3,
    DynamicCandidate = 4,
    GitCoChange = 5,
    SvnCoChange = 6,
}

impl EdgeSource {
    pub fn is_co_change(self) -> bool {
        matches!(self, Self::GitCoChange | Self::SvnCoChange)
    }

    pub fn is_exact(&self) -> bool {
        matches!(
            self,
            Self::Scip | Self::RustAnalyzer | Self::TypeScriptCompiler
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Scip => "scip",
            Self::RustAnalyzer => "rust_analyzer",
            Self::TypeScriptCompiler => "typescript_compiler",
            Self::SyntaxInferred => "syntax_inferred",
            Self::DynamicCandidate => "dynamic_candidate",
            Self::GitCoChange => "git_co_change",
            Self::SvnCoChange => "svn_co_change",
        }
    }

    pub(crate) const BY_CODE: [Self; 7] = [
        Self::Scip,
        Self::RustAnalyzer,
        Self::TypeScriptCompiler,
        Self::SyntaxInferred,
        Self::DynamicCandidate,
        Self::GitCoChange,
        Self::SvnCoChange,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticEdge {
    pub from_file: String,
    pub from_symbol: String,
    pub from_line: usize,
    pub to_file: String,
    pub to_symbol: String,
    pub to_line: usize,
    pub kind: EdgeKind,
    pub source: EdgeSource,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl SemanticEdge {
    /// Unbound calls retain the method name for reverse lookup, never a guessed destination.
    pub fn unresolved_reason(&self) -> Option<&str> {
        if self.kind != EdgeKind::References || !self.to_file.is_empty() {
            return None;
        }
        self.detail
            .strip_prefix("hop2|")
            .unwrap_or(&self.detail)
            .strip_prefix("unresolved:")
    }

    /// Each endpoint is a (file, symbol, line) tuple. Keep origin and destination
    /// together when building edges from either parsed source or stored records.
    pub fn new(
        (from_file, from_symbol, from_line): (impl Into<String>, impl Into<String>, usize),
        (to_file, to_symbol, to_line): (impl Into<String>, impl Into<String>, usize),
        kind: EdgeKind,
        source: EdgeSource,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            from_file: from_file.into(),
            from_symbol: from_symbol.into(),
            from_line,
            to_file: to_file.into(),
            to_symbol: to_symbol.into(),
            to_line,
            kind,
            source,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedSymbolSig {
    pub file: String,
    pub symbol: String,
    pub kind: String,
    pub signature: String,
    pub sig_hash: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticIndexSnapshot {
    /// Recovered syntax can supply evidence, but cannot establish absence
    /// or replace a complete stored revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_issue: Option<String>,
    pub worktree_id: String,
    pub lang: String,
    pub config_hash: String,
    pub tree_stamp: String,
    pub edges: Vec<SemanticEdge>,
    pub exports: Vec<ExportedSymbolSig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticDeltaUpdate {
    pub worktree_id: String,
    pub lang: String,
    pub config_hash: String,
    pub prev_tree_stamp: String,
    pub tree_stamp: String,
    pub dirty_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub edges: Vec<SemanticEdge>,
    pub exports: Vec<ExportedSymbolSig>,
}

#[inline]
pub fn symbol_tail_name(sym: &str) -> &str {
    let trimmed = sym.trim();
    trimmed
        .rsplit('.')
        .next()
        .unwrap_or(trimmed)
        .rsplit("::")
        .next()
        .unwrap_or(trimmed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SliceReason {
    Signature,
    Target,
    DataDep,
    ControlDep,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicedLine {
    pub line: usize,
    pub reason: SliceReason,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncertaintyNote {
    pub line: usize,
    pub symbol: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramSlice {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    pub target_line: usize,
    pub criterion_vars: Vec<String>,
    pub lines: Vec<SlicedLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertainties: Vec<UncertaintyNote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<usize>,
    pub duration_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoChangeMatch {
    pub source: EdgeSource,
    pub target_file: String,
    pub co_file: String,
    pub support: usize,
    pub total_target_commits: usize,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<CoChangeExample>,
}

/// A recent commit that touched both files of a co-change pair, with a few changed lines of the co-file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoChangeExample {
    pub commit: String,
    pub subject: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuggestedCheck {
    pub kind: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalFixHint {
    pub symbol: String,
    pub error_sig: String,
    pub hint: String,
    pub match_basis: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ImpactRequest {
    /// A Code Mode cochange lookup only needs the checkout's history.
    #[serde(skip_serializing_if = "is_false")]
    pub cochange_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<crate::ChangeScope>,
    /// Opt in to a bounded call-only traversal instead of the two-hop impact report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls: Option<CallQuery>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub var: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_hint: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub run_checks: bool,
}

/// Bounds of the test discovery pass. The call graph and file discovery can
/// each be incomplete independently of how many candidates the UI displays.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestSearch {
    pub max_caller_hops: usize,
    pub incomplete_files: usize,
    pub walk_failed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_search_terms: bool,
}

impl TestSearch {
    pub fn complete(&self, analysis: &CallAnalysis) -> bool {
        !self.no_search_terms
            && !self.walk_failed
            && self.incomplete_files == 0
            && analysis.scan_complete
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImpactResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<Box<crate::ChangeSnapshot>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<CallAnalysis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traversal: Option<CallTraversal>,
    /// Directed examples among resolved selectors, using only the reported edges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_paths: Vec<Vec<crate::CallStep>>,
    pub exact_edges: Vec<SemanticEdge>,
    pub inferred_edges: Vec<SemanticEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_candidates: Vec<SemanticEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub co_changes: Vec<CoChangeMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_changes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<ProgramSlice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caller_slices: Vec<FileSliceResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_search: Option<TestSearch>,
    /// Tests linked through resolved module imports outside the projected call graph.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_imports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_checks: Vec<SuggestedCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub historical_hints: Vec<HistoricalFixHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_report: Option<VerifyResponse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_lexical_hits: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lexical_audit_incomplete: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeModeStatus {
    Ok,
    TranspileError,
    RuntimeError,
    JsQuotaExceeded,
    ManagedQuotaExceeded,
    TimedOutCooperative,
    TimedOutKilled,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeModeRequest {
    /// Supplied by the MCP session, never taken from tool arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_revisions: Vec<crate::ChangeSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<usize>,
    /// Supplied by the host for direct call pages that need a continuation cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_envelope_cap: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coop_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_quota_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_quota_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeModeResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<crate::ChangeSnapshot>,
    pub status: CodeModeStatus,
    /// SDK diagnostics are independent of the value selected by the script.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub output: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    pub js_heap_peak_bytes: usize,
    pub managed_heap_peak_bytes: usize,
    pub rss_bytes: u64,
    pub duration_ms: u64,
    pub sdk_calls: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResponse {
    pub report: VerifyResponse,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Total response budget supplied by the MCP host, including the command header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_envelope_cap: Option<usize>,
    /// Client-captured toolchain environment variables forwarded so a detached daemon resolves
    /// the caller's active toolchain.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub client_env: BTreeMap<String, String>,
}

impl ExecRequest {
    const SHELL_INTERPRETERS: &[&str] = &[
        "ash",
        "ash.exe",
        "bash",
        "bash.exe",
        "cmd",
        "cmd.exe",
        "command.com",
        "csh",
        "csh.exe",
        "dash",
        "dash.exe",
        "elvish",
        "elvish.exe",
        "fish",
        "fish.exe",
        "ksh",
        "ksh.exe",
        "nu",
        "nu.exe",
        "nushell",
        "nushell.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "sh",
        "sh.exe",
        "tcsh",
        "tcsh.exe",
        "xonsh",
        "xonsh.exe",
        "zsh",
        "zsh.exe",
    ];

    pub fn validate(&self) -> Result<(), String> {
        if self.command.is_empty() {
            return Err("exec command argv must not be empty".into());
        }
        if self.command[0].trim().is_empty() {
            return Err("exec command program must not be empty".into());
        }
        if self.command.iter().any(|arg| arg.contains('\0')) {
            return Err("exec command argv must not contain NUL bytes".into());
        }
        if let Some(workdir) = self.workdir.as_deref() {
            if workdir.contains('\0') {
                return Err("exec workdir must not contain NUL bytes".into());
            }
            if workdir.trim().is_empty() {
                return Err("exec workdir must be a non-empty relative path".into());
            }
        }
        if self
            .worktree_root
            .as_ref()
            .is_some_and(|root| root.to_string_lossy().contains('\0'))
        {
            return Err("exec worktree_root must not contain NUL bytes".into());
        }
        let raw_program = self.command[0].trim();
        let program = raw_program
            .rsplit(['/', char::from(92)])
            .next()
            .unwrap_or(raw_program)
            .to_ascii_lowercase();
        if Self::SHELL_INTERPRETERS.contains(&program.as_str()) {
            return Err(format!(
                "exec refuses shell interpreter program '{}'; pass a concrete executable",
                self.command[0]
            ));
        }
        Ok(())
    }

    pub fn quoted_command(&self) -> String {
        self.command
            .iter()
            .map(|arg| crate::proc_exec::quote_shell_arg_for_platform(arg, cfg!(windows)))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn resolve_relative_workdir(&self, root: &Path) -> Result<Option<String>, String> {
        let Some(workdir) = self.workdir.as_deref() else {
            return Ok(None);
        };
        let trimmed = workdir.trim();
        let path = Path::new(trimmed);
        if path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, std::path::Component::Prefix(_)))
        {
            return Err("exec workdir must be relative to worktree_root".into());
        }
        let root = crate::normalize_canon_path(root);
        let target = crate::try_normalize_canon_path(&root.join(path))
            .map_err(|err| format!("exec workdir '{trimmed}' cannot be resolved: {err}"))?;
        if !target.starts_with(&root) {
            return Err(format!("exec workdir '{trimmed}' escapes worktree_root"));
        }
        if !target.is_dir() {
            return Err(format!("exec workdir '{trimmed}' is not a directory"));
        }
        let relative = target
            .strip_prefix(&root)
            .map_err(|_| format!("exec workdir '{trimmed}' escapes worktree_root"))?;
        let relative = if relative.as_os_str().is_empty() {
            ".".to_owned()
        } else {
            relative.to_string_lossy().into_owned()
        };
        Ok(Some(relative))
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    Status,
    Shutdown,
    AttachSession {
        session_id: String,
        worktree_root: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_pid: Option<u32>,
    },
    DetachSession {
        session_id: String,
    },
    ClearSessionReads {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        worktree_root: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        drop_spans: Vec<(String, usize, usize)>,
    },
    ExploreSession {
        session_id: String,
        request: ExploreRequest,
    },
    ExploreSessionAck {
        session_id: String,
        token: u64,
        /// For MCP attachments only, confirm the source lines kept by the
        /// enclosing tool's renderer. An empty list confirms no lines.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivered: Option<Vec<(String, usize, usize)>>,
    },
    IndexWorktree {
        worktree_root: PathBuf,
    },
    KvPut {
        key: String,
        value: String,
    },
    KvGet {
        key: String,
    },
    Explore(ExploreRequest),
    Apply(ApplyRequest),
    ApplyCommit(ApplyRequest),
    RecordOpVerify {
        op_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_attempt: Option<u64>,
        verify_status: VerifyStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_report: Option<VerifyResponse>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    GetOperation {
        op_id: String,
    },
    Verify(VerifyRequest),
    Impact(ImpactRequest),
    CodeMode(CodeModeRequest),
    Exec(ExecRequest),
}

pub const DAEMON_PROTOCOL_VERSION: u32 = 5;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonDiagnostics {
    pub heavy_permits_avail: usize,
    pub heavy_permits_max: usize,
    pub light_permits_avail: usize,
    pub light_permits_max: usize,
    pub code_mode_permits_avail: usize,
    pub code_mode_permits_max: usize,
    pub tx_lock_held: bool,
    pub active_explore_scans: usize,
    #[serde(default)]
    pub recent_flights: Vec<crate::FlightEntry>,
    #[serde(default)]
    pub process_disk_io: crate::DiskIoCounters,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong {
        pid: u32,
        repo_id: String,
        worktree_root: PathBuf,
        #[serde(default)]
        version: String,
        #[serde(default)]
        protocol_version: u32,
    },
    Status {
        pid: u32,
        repo_id: String,
        common_dir: PathBuf,
        db_path: PathBuf,
        active_sessions: usize,
        uptime_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diagnostics: Option<DaemonDiagnostics>,
    },
    SessionAck {
        active_sessions: usize,
    },
    ReadsCleared,
    WorktreeIndexed(WorktreeIndexStats),
    ShutdownAck,
    KvValue {
        value: Option<String>,
    },
    KvOk,
    Explore(ExploreResponse),
    Apply(ApplyResponse),
    ApplyCommitted {
        op_id: String,
        response: ApplyResponse,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        post_apply_hashes: BTreeMap<String, String>,
    },
    Operation {
        op_id: String,
        found: bool,
        in_progress: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response: Option<ApplyResponse>,
    },
    Verify(VerifyResponse),
    Exec(ExecResponse),
    Impact(Box<ImpactResponse>),
    CodeMode {
        result: CodeModeResponse,
    },
    Error {
        message: String,
    },
}

impl DaemonResponse {
    pub fn into_result(self) -> anyhow::Result<Self> {
        match self {
            Self::Error { message } => anyhow::bail!(message),
            response => Ok(response),
        }
    }

    /// Acknowledge a complete, decoded response on the stream that carried it.
    pub fn take_explore_ack(&mut self, request: &DaemonRequest) -> Option<DaemonRequest> {
        let (DaemonRequest::ExploreSession { session_id, .. }, Self::Explore(response)) =
            (request, self)
        else {
            return None;
        };
        Some(DaemonRequest::ExploreSessionAck {
            token: response.session_commit_token.take()?,
            session_id: session_id.clone(),
            delivered: None,
        })
    }
}

#[cfg(test)]
mod file_edit_inference_tests {
    use super::*;

    #[test]
    fn flat_line_edit_infers_replace_lines_and_target_keeps_block_semantics() {
        let e: FileEdit = serde_json::from_str(
            r#"{"path":"a.rs","start_line":3,"end_line":9,"rev":"abc123","replacement":"x\n"}"#,
        )
        .unwrap();
        assert!(matches!(
            e,
            FileEdit::ReplaceLines { start_line: 3, end_line: 9, ref rev, .. } if rev.as_deref() == Some("abc123")
        ));
        let explicit: FileEdit = serde_json::from_str(
            r#"{"mode":"replace_lines","path":"a.rs","start_line":1,"end_line":1,"replacement":""}"#,
        )
        .unwrap();
        assert!(matches!(explicit, FileEdit::ReplaceLines { rev: None, .. }));
        let hinted: FileEdit = serde_json::from_str(
            r#"{"path":"a.rs","target":"old","replacement":"new","start_line":3,"end_line":9}"#,
        )
        .unwrap();
        assert!(matches!(hinted, FileEdit::ReplaceBlocks { rev: None, .. }));

        // Single target + rev and batched blocks + rev both deserialize and round-trip cleanly
        let target_with_rev: FileEdit = serde_json::from_str(
            r#"{"path":"a.rs","target":"old","replacement":"new","rev":"bfe684"}"#,
        )
        .unwrap();
        assert!(matches!(
            target_with_rev,
            FileEdit::ReplaceBlocks { ref rev, .. } if rev.as_deref() == Some("bfe684")
        ));
        let rt_target: FileEdit =
            serde_json::from_str(&serde_json::to_string(&target_with_rev).unwrap()).unwrap();
        assert!(matches!(
            rt_target,
            FileEdit::ReplaceBlocks { ref rev, ref blocks, .. }
                if rev.as_deref() == Some("bfe684") && blocks.len() == 1
        ));

        let blocks_with_rev: FileEdit = serde_json::from_str(
            r#"{"path":"a.rs","rev":"451f7f","blocks":[{"target":"a","replacement":"b"},{"target":"c","replacement":"d","start_line":10,"end_line":20}]}"#,
        )
        .unwrap();
        let rt_blocks: FileEdit =
            serde_json::from_str(&serde_json::to_string(&blocks_with_rev).unwrap()).unwrap();
        assert!(matches!(
            rt_blocks,
            FileEdit::ReplaceBlocks { ref rev, ref blocks, .. }
                if rev.as_deref() == Some("451f7f") && blocks.len() == 2
        ));

        // Batched blocks combined with outer start_line/end_line gives dedicated conflict guidance
        let outer_bounds_err = serde_json::from_str::<FileEdit>(
            r#"{"path":"a.rs","start_line":1,"end_line":10,"blocks":[{"target":"x","replacement":"y"}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            outer_bounds_err.contains("blocks[i]"),
            "expected guidance to move bounds into blocks[i], got: {outer_bounds_err}"
        );
        for invalid in [
            r#"{"path":"a.rs","target":"x","replacement":"y","create":"z"}"#,
            r#"{"path":"a.rs","symbol":"f","insert_before":"x","insert_after":"y"}"#,
            r#"{"path":"a.rs","target":"x","replacement":"y","new_text":"z"}"#,
            r#"{"path":"a.rs","target":"x","replacement":"y","end_line":0}"#,
            r#"{"path":"a.rs","blocks":[{"target":"x","replacement":"y","start_line":7,"end_line":3}]}"#,
            r#"{"path":"a.rs","mode":"replace_lines","start_line":1,"end_line":1,"replacement":"x","target":"z"}"#,
        ] {
            assert!(
                serde_json::from_str::<FileEdit>(invalid).is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn clear_session_reads_drop_spans_serde_backcompat() {
        let legacy: DaemonRequest =
            serde_json::from_str(r#"{"op":"clear_session_reads","session_id":"s1"}"#).unwrap();
        match &legacy {
            DaemonRequest::ClearSessionReads {
                session_id,
                drop_spans,
                ..
            } => {
                assert_eq!(session_id.as_deref(), Some("s1"));
                assert!(drop_spans.is_empty());
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        let encoded_empty = serde_json::to_string(&legacy).unwrap();
        assert!(
            !encoded_empty.contains("drop_spans"),
            "empty drop_spans must be omitted on wire: {encoded_empty}"
        );

        let with_spans = DaemonRequest::ClearSessionReads {
            session_id: Some("s1".into()),
            worktree_root: None,
            drop_spans: vec![("src/lib.rs".into(), 10, 42)],
        };
        let rt: DaemonRequest =
            serde_json::from_str(&serde_json::to_string(&with_spans).unwrap()).unwrap();
        match rt {
            DaemonRequest::ClearSessionReads { drop_spans, .. } => {
                assert_eq!(drop_spans, vec![("src/lib.rs".to_string(), 10, 42)]);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn daemon_response_impact_box_preserves_wire_format_and_bounds_enum_size() {
        assert!(
            std::mem::size_of::<DaemonResponse>() <= 1120,
            "DaemonResponse grew unexpectedly to {} bytes",
            std::mem::size_of::<DaemonResponse>()
        );
        let resp = DaemonResponse::Impact(Box::new(ImpactResponse {
            signature_changes: vec!["fn foo()".into()],
            affected_tests: vec!["tests/it.rs".into()],
            duration_ms: 17,
            ..Default::default()
        }));
        let json = serde_json::to_string(&resp).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["status"], "impact");
        assert_eq!(val["duration_ms"], 17);
        assert_eq!(val["affected_tests"], serde_json::json!(["tests/it.rs"]));

        let parsed: DaemonResponse = serde_json::from_str(&json).unwrap();
        match parsed {
            DaemonResponse::Impact(inner) => {
                assert_eq!(inner.duration_ms, 17);
                assert_eq!(inner.signature_changes, vec!["fn foo()"]);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn verify_rules_opt_in_defaults_false_and_is_omitted_from_wire() {
        let legacy: VerifyRequest = serde_json::from_str(r#"{"scope":"full"}"#).unwrap();
        assert!(!legacy.rules);
        let encoded = serde_json::to_value(legacy).unwrap();
        assert!(encoded.get("rules").is_none());

        let enabled: VerifyRequest =
            serde_json::from_str(r#"{"scope":"full","rules":true}"#).unwrap();
        assert!(enabled.rules);
        assert_eq!(serde_json::to_value(enabled).unwrap()["rules"], true);
    }

    #[test]
    fn exec_request_rejects_empty_nul_and_shell_argv() {
        let empty = ExecRequest {
            worktree_root: None,
            command: vec![],
            workdir: None,
            ..Default::default()
        };
        assert!(empty.validate().unwrap_err().contains("must not be empty"));

        let blank_prog = ExecRequest {
            command: vec!["   ".into()],
            ..Default::default()
        };
        assert!(
            blank_prog
                .validate()
                .unwrap_err()
                .contains("program must not be empty")
        );

        let empty_arg = ExecRequest {
            command: vec!["printf".into(), "%s".into(), "".into()],
            ..Default::default()
        };
        empty_arg.validate().unwrap();

        let nul = ExecRequest {
            worktree_root: None,
            command: vec!["echo".into(), "bad\0arg".into()],
            workdir: None,
            ..Default::default()
        };
        assert!(nul.validate().unwrap_err().contains("NUL"));

        let shell = ExecRequest {
            worktree_root: None,
            command: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
            workdir: None,
            ..Default::default()
        };
        assert!(shell.validate().unwrap_err().contains("shell interpreter"));

        let metacharacters = ExecRequest {
            worktree_root: None,
            command: vec!["printf".into(), "$(touch escaped)".into(), "a;b".into()],
            workdir: None,
            ..Default::default()
        };
        let expected = if cfg!(windows) {
            r#"printf "$(touch escaped)" "a;b""#
        } else {
            "printf '$(touch escaped)' 'a;b'"
        };
        assert_eq!(metacharacters.quoted_command(), expected);
    }

    #[test]
    fn verify_request_direct_argv_fields_round_trip_without_shell_encoding() {
        let request = VerifyRequest {
            commands: vec!["printf '%s' literal".into()],
            argv: Some(vec!["printf".into(), "%s".into(), "literal;$(echo nope)".into()]),
            argv_workdir: Some("pkg".into()),
            ..Default::default()
        };
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["argv"][0], "printf");
        assert_eq!(value["argv_workdir"], "pkg");
        let decoded: VerifyRequest = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.argv, request.argv);
        assert_eq!(decoded.argv_workdir, request.argv_workdir);
    }

    #[test]
    fn exec_request_wire_round_trip_uses_exec_operation() {
        let request = DaemonRequest::Exec(ExecRequest {
            worktree_root: Some(PathBuf::from("/tmp/worktree")),
            command: vec!["printf".into(), "%s %s".into(), "hello world".into()],
            workdir: Some("sub dir".into()),
            host_envelope_cap: Some(DSH_TOTAL_INLINE_CAP_BYTES),
            client_env: BTreeMap::from([("PATH".into(), "/usr/bin".into())]),
        });
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["op"], "exec");
        let round_trip: DaemonRequest = serde_json::from_value(value).unwrap();
        match round_trip {
            DaemonRequest::Exec(request) => {
                assert_eq!(request.command[0], "printf");
                assert_eq!(request.workdir.as_deref(), Some("sub dir"));
                assert_eq!(request.host_envelope_cap, Some(DSH_TOTAL_INLINE_CAP_BYTES));
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }
}
