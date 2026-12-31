use anyhow::{Context, Result};
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, Lock, RwLock, SemanticEdge, SemanticIndexSnapshot,
};
use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use tree_sitter::Node;

use crate::search::{
    WalkedFileEntry, cached_file_blake3, collect_walk_files_cached,
    current_walk_invalidation_epoch, try_load_search_text,
};

const LANG_STAMP_MEMO_CAP: usize = 32;
const PARSED_FILE_CACHE_CAP: usize = 4096;

#[inline]
fn norm_rel_cow(s: &str) -> Cow<'_, str> {
    if s.contains('\\') {
        Cow::Owned(s.replace('\\', "/"))
    } else {
        Cow::Borrowed(s)
    }
}
const LANG_STAMP_FSWATCH_MIN_FILES: usize = 256;

static LANG_STAMP_TICK: AtomicU64 = AtomicU64::new(1);

fn next_stamp_tick() -> u64 {
    LANG_STAMP_TICK.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone)]
struct LangStampMemoEntry {
    walk_epoch: u64,
    watch_seq: u64,
    config_hash: String,
    tree_stamp: String,
    walked: Arc<Vec<WalkedFileEntry>>,
    last_access_tick: u64,
}

type StampMap = HashMap<(PathBuf, &'static str), LangStampMemoEntry>;
static LANG_STAMPS: LazyLock<Lock<StampMap>> = LazyLock::new(Lock::default);

pub(crate) fn empty_tree_stamp() -> String {
    blake3::hash(b"").to_hex().to_string()
}

#[derive(Clone, Copy)]
pub(crate) struct SyntaxLanguage {
    pub name: &'static str,
    pub version: &'static str,
    pub is_source: fn(&str) -> bool,
    pub is_config: fn(&str) -> bool,
}

/// Only a full worktree supplies enough evidence for uniqueness-based inference.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ResolutionScope {
    #[default]
    Worktree,
    Candidates,
}

pub(crate) type SyntaxResolver<T> =
    for<'a> fn(&Path, &'a [WalkedFileEntry], &'a [Arc<T>], ResolutionScope) -> Result<SyntaxGraph>;

impl SyntaxLanguage {
    pub fn stamps(self, root: &Path) -> (String, String) {
        crate::semantic_rust::run_on_semantic_pool(|| {
            get_or_compute_lang_stamps(root, self)
                .map(|(_, _, config, tree)| (config, tree))
                .unwrap_or_else(report_invalid_stamp)
        })
    }

    pub fn index<T: Send + Sync + 'static>(
        self,
        root: &Path,
        worktree_id: &str,
        cache: &SemanticParsedFileCache<T>,
        parse: fn(&str, &str) -> T,
        resolve: SyntaxResolver<T>,
    ) -> Result<SemanticIndexSnapshot> {
        crate::semantic_rust::run_on_semantic_pool(|| {
            let (root, walked, config_hash, tree_stamp) = get_or_compute_lang_stamps(root, self)?;
            let files = load_or_parse_sources(cache, &root, &walked, self.is_source, parse)?;
            let mut graph = if files.is_empty() {
                SyntaxGraph::default()
            } else {
                resolve(&root, &walked, &files, ResolutionScope::Worktree)?
            };
            graph.deduplicate();
            Ok(SemanticIndexSnapshot {
                parse_issue: graph.parse_issue,
                worktree_id: worktree_id.into(),
                lang: self.name.into(),
                config_hash,
                tree_stamp,
                edges: graph.edges,
                exports: graph.exports,
            })
        })
    }
}

// Worktree paths are relative. A parent above the root cannot refer to
// a same-named file inside the project.
pub(crate) fn join_source_path(dir: &str, path: &str) -> Option<String> {
    let dir = norm_rel_cow(dir);
    let path = norm_rel_cow(path);
    let mut parts = Vec::new();
    for input in [&*dir, &*path] {
        if input.starts_with('/')
            || Path::new(input)
                .components()
                .next()
                .is_some_and(|c| matches!(c, std::path::Component::Prefix(_)))
        {
            return None;
        }
        for part in input.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                name => parts.push(name),
            }
        }
    }
    Some(parts.join("/"))
}

pub(crate) fn relative_source_path(from: &str, path: &str) -> Option<String> {
    let from = norm_rel_cow(from);
    join_source_path(from.rsplit_once('/').map_or("", |(dir, _)| dir), path)
}

pub(crate) fn semantic_root(root: &Path) -> Result<PathBuf> {
    fs::canonicalize(root).with_context(|| format!("stage=semantic_walk root={}", root.display()))
}

fn get_or_compute_lang_stamps(
    root: &Path,
    language: SyntaxLanguage,
) -> Result<(PathBuf, Arc<Vec<WalkedFileEntry>>, String, String)> {
    let root = semantic_root(root)?;
    let epoch = current_walk_invalidation_epoch(&root);
    let key = (root.clone(), language.version);
    let saved = LANG_STAMPS
        .lock()
        .get_mut(&key)
        .filter(|entry| entry.walk_epoch == epoch)
        .map(|entry| {
            entry.last_access_tick = next_stamp_tick();
            entry.clone()
        });
    let cursor = saved.as_ref().map_or(0, |entry| entry.watch_seq);
    let changes = crate::fswatch::query_watch_delta(&root, cursor);
    if let Some(entry) = saved
        && matches!(&changes, crate::fswatch::WatchDelta::Events { events, .. } if events.is_empty())
    {
        return Ok((root, entry.walked, entry.config_hash, entry.tree_stamp));
    }

    let walked = collect_walk_files_cached(&root)?;
    // Only large indexes benefit from sharing stamps. The first walk may start
    // a watcher too late to cover a change during directory enumeration.
    let watch_seq = if walked.len() < LANG_STAMP_FSWATCH_MIN_FILES {
        None
    } else if let Some(seq) = changes.sequence() {
        Some(seq)
    } else {
        crate::fswatch::ensure_root_watcher(&root, None);
        None
    };
    let [(config_hash, tree_stamp)] = stamp_languages(&walked, [language])?;
    if let Some(watch_seq) = watch_seq
        && current_walk_invalidation_epoch(&root) == epoch
    {
        let mut guard = LANG_STAMPS.lock();
        guard.insert(
            key,
            LangStampMemoEntry {
                walk_epoch: epoch,
                watch_seq,
                config_hash: config_hash.clone(),
                tree_stamp: tree_stamp.clone(),
                walked: Arc::clone(&walked),
                last_access_tick: next_stamp_tick(),
            },
        );
        if guard.len() > LANG_STAMP_MEMO_CAP
            && let Some((victim, _)) = guard.iter().min_by_key(|(_, entry)| entry.last_access_tick)
        {
            let victim = victim.clone();
            guard.remove(&victim);
        }
    }
    Ok((root, walked, config_hash, tree_stamp))
}

// Compiler stamps and parser input are read separately. Never associate a
// successful parse with the digest of a different version of the file.
fn checked_compiler_source(path: &Path, hash: [u8; 32]) -> Result<Arc<str>> {
    if let Some(text) = try_load_search_text(path)?
        && blake3::hash(text.as_bytes()).as_bytes() == &hash
    {
        return Ok(text);
    }
    // BOMs and legacy encodings make the decoded text differ from the raw
    // digest. Hash and decode the same bytes, including large compiler inputs.
    let bytes = olem_proto::read_regular_file(path)?;
    anyhow::ensure!(
        blake3::hash(&bytes).as_bytes() == &hash,
        "file changed during semantic indexing"
    );
    Ok(match crate::search::decode_file_bytes_cow(&bytes) {
        Some(text) => Arc::from(text.as_ref()),
        None => Arc::from(olem_proto::DecodedFile::decode_text_owned(bytes)),
    })
}

struct CachedParsedFile<T> {
    blake3_hash: [u8; 32],
    parsed: Arc<T>,
    bytes: usize,
    last_access_tick: AtomicU64,
}

type FileMap<T> = HashMap<String, CachedParsedFile<T>>;

pub(crate) struct SemanticParsedFileCache<T> {
    entries: RwLock<HashMap<PathBuf, FileMap<T>>>,
    file_limit: usize,
    byte_limit: usize,
    retain_percent: usize,
}

impl<T> Default for SemanticParsedFileCache<T> {
    fn default() -> Self {
        Self {
            entries: RwLock::default(),
            file_limit: PARSED_FILE_CACHE_CAP,
            byte_limit: usize::MAX,
            retain_percent: 75,
        }
    }
}

impl<T: Send + Sync> SemanticParsedFileCache<T> {
    pub fn compiler(retain_percent: usize) -> Self {
        Self {
            entries: RwLock::default(),
            file_limit: 131_072,
            byte_limit: 128 * 1024 * 1024,
            retain_percent,
        }
    }

    #[cfg(test)]
    pub(crate) fn cached(&self, root: &Path, rel: &str) -> Arc<T> {
        Arc::clone(&self.entries.read()[&root.canonicalize().unwrap()][rel].parsed)
    }

    pub fn parse(
        &self,
        root: &Path,
        walked: &[WalkedFileEntry],
        is_source: impl Fn(&str) -> bool + Sync,
        hashes: Option<&HashMap<String, [u8; 32]>>,
        valid: impl Fn(&T, &WalkedFileEntry) -> bool + Sync,
        parse: impl Fn(&WalkedFileEntry, &str, [u8; 32]) -> (T, usize) + Sync,
    ) -> Result<Vec<(String, Arc<T>)>> {
        let io_bucket = olem_proto::current_disk_io_bucket();
        let items: Vec<_> = walked
            .par_iter()
            .filter(|file| is_source(&file.rel_path))
            .map(|file| -> Result<_> {
                let _guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                let rel = &file.rel_path;
                let path = &file.abs_path;
                let hash = match hashes {
                    Some(digests) => digests[rel],
                    None => cached_file_blake3(path, true)?,
                };
                if let Some(hit) = self
                    .entries
                    .read()
                    .get(root)
                    .and_then(|files| files.get(rel))
                    && hit.blake3_hash == hash
                    && valid(&hit.parsed, file)
                {
                    hit.last_access_tick
                        .store(next_stamp_tick(), Ordering::Relaxed);
                    return Ok(Some((rel.clone(), Arc::clone(&hit.parsed), None)));
                }
                let context = || format!("stage=semantic_read path={}", path.display());
                let text = if hashes.is_some() {
                    checked_compiler_source(path, hash).with_context(context)?
                } else if let Some(text) = try_load_search_text(path).with_context(context)? {
                    text
                } else {
                    return Ok(None);
                };
                let (data, bytes) = parse(file, &text, hash);
                Ok(Some((rel.clone(), Arc::new(data), Some((hash, bytes)))))
            })
            .collect::<Result<_>>()?;

        if items.iter().flatten().any(|(_, _, fresh)| fresh.is_some()) {
            let mut guard = self.entries.write();
            let files = guard.entry(root.to_owned()).or_default();
            for (rel, parsed, fresh) in items.iter().flatten() {
                if let Some((hash, bytes)) = fresh {
                    files.insert(
                        rel.clone(),
                        CachedParsedFile {
                            blake3_hash: *hash,
                            parsed: Arc::clone(parsed),
                            bytes: *bytes,
                            last_access_tick: AtomicU64::new(next_stamp_tick()),
                        },
                    );
                }
            }
            self.trim(&mut guard);
        }
        Ok(items
            .into_iter()
            .flatten()
            .map(|(rel, value, _)| (rel, value))
            .collect())
    }

    fn trim(&self, roots: &mut HashMap<PathBuf, FileMap<T>>) {
        let mut count: usize = roots.values().map(HashMap::len).sum();
        let mut bytes: usize = roots
            .values()
            .flat_map(|m| m.values())
            .map(|file| file.bytes)
            .sum();
        if count <= self.file_limit && bytes <= self.byte_limit {
            return;
        }
        // Ticks are unique. Select an eviction boundary without copying every path.
        let mut ages: Vec<_> = roots
            .values()
            .flat_map(|m| m.values())
            .map(|f| (f.last_access_tick.load(Ordering::Relaxed), f.bytes))
            .collect();
        ages.sort_unstable_by_key(|&(tick, _)| tick);
        let mut cutoff = 0;
        for (tick, size) in ages {
            if count <= self.file_limit * self.retain_percent / 100
                && bytes <= self.byte_limit.saturating_mul(self.retain_percent) / 100
            {
                break;
            }
            count -= 1;
            bytes -= size;
            cutoff = tick;
        }
        roots.retain(|_, files| {
            files.retain(|_, f| f.last_access_tick.load(Ordering::Relaxed) > cutoff);
            !files.is_empty()
        });
    }
}

fn load_or_parse_sources<T: Send + Sync>(
    cache: &SemanticParsedFileCache<T>,
    canon_root: &Path,
    walked: &[WalkedFileEntry],
    is_source: impl Fn(&str) -> bool + Sync,
    parse: impl Fn(&str, &str) -> T + Sync,
) -> Result<Vec<Arc<T>>> {
    let files = cache.parse(
        canon_root,
        walked,
        is_source,
        None,
        |_, _| true,
        |entry, text, _| (parse(&entry.rel_path, text), 0),
    )?;
    Ok(files.into_iter().map(|(_, file)| file).collect())
}

pub(crate) fn normalize_sig(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
        if out.len() >= max_bytes {
            break;
        }
    }
    out
}

// 同一次分析内复用成员查找结果，包括查不到的成员。通配导入和联合类型
// 可能让一次调用查询多个类，因此缓存大小以调用点数量为限。
pub(crate) fn cached_lookup<K: Copy + Eq + std::hash::Hash, V: Copy>(
    sites: usize,
    find: impl Fn(K) -> V,
) -> impl FnMut(K) -> V {
    let mut cache = HashMap::new();
    move |key| {
        if cache.len() < sites {
            *cache.entry(key).or_insert_with(|| find(key))
        } else {
            cache.get(&key).copied().unwrap_or_else(|| find(key))
        }
    }
}

/// Prefer direct members, then visit the nearest parents in declaration order.
/// A cycle in an incomplete source tree must not prevent other branches from resolving.
pub(crate) fn find_in_hierarchy<'a, T>(
    start: &str,
    parents: impl Fn(&str) -> Option<&'a [String]>,
    find: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    if let Some(value) = find(start) {
        return Some(value);
    }
    let mut queue = std::collections::VecDeque::from_iter(parents(start)?.iter());
    let mut seen = HashSet::from([start]);
    while let Some(name) = queue.pop_front() {
        if !seen.insert(name.as_str()) {
            continue;
        }
        if let Some(value) = find(name) {
            return Some(value);
        }
        if let Some(bases) = parents(name) {
            queue.extend(bases);
        }
    }
    None
}

// PHP 闭包和 Rust 宏参数可读取外层变量。每层只保存首次改写前的值，
// 这样读取变量时无需逐层查找，离开作用域时也只需恢复本层的改动。
pub(crate) struct LocalBindings<T> {
    values: HashMap<String, T>,
    saved: Option<HashMap<String, Option<T>>>,
}

impl<T> Default for LocalBindings<T> {
    fn default() -> Self {
        Self {
            values: HashMap::new(),
            saved: None,
        }
    }
}

impl<T> LocalBindings<T> {
    pub fn nested(&mut self, visit: impl FnOnce(&mut Self)) {
        let parent = self.saved.replace(HashMap::new());
        visit(self);
        let changes = std::mem::replace(&mut self.saved, parent).unwrap();
        for (name, old) in changes {
            if let Some(value) = old {
                self.values.insert(name, value);
            } else {
                self.values.remove(&name);
            }
        }
    }

    pub fn get(&self, name: &str) -> Option<&T> {
        self.values.get(name)
    }

    pub fn bind(&mut self, name: &str, value: Option<T>) {
        let old = match value {
            Some(value) => self.values.insert(name.into(), value),
            None => self.values.remove(name),
        };
        if let Some(saved) = &mut self.saved {
            saved.entry(name.into()).or_insert(old);
        }
    }
}

// Only parameters and locals vary by method. Nested blocks may shadow both.
pub(crate) struct MethodBindings<'a, T> {
    fields: &'a HashMap<String, T>,
    scopes: Vec<(u32, HashMap<String, T>)>,
}

impl<T: Clone> MethodBindings<'_, T> {
    pub fn locals(&mut self) -> &mut HashMap<String, T> {
        &mut self.scopes.last_mut().unwrap().1
    }

    pub fn receiver_type(&self, receiver: &str) -> Option<T> {
        if let Some(field) = receiver
            .strip_prefix("this.")
            .or_else(|| receiver.strip_prefix("this->"))
        {
            return self.fields.get(field.trim()).cloned();
        }
        self.scopes
            .iter()
            .rev()
            .find_map(|(_, types)| types.get(receiver))
            .or_else(|| self.fields.get(receiver))
            .cloned()
    }
}

pub(crate) fn walk_method_body<T>(
    body: Node<'_>,
    fields: &HashMap<String, T>,
    params: HashMap<String, T>,
    mut visit: impl FnMut(Node<'_>, &mut MethodBindings<'_, T>),
) {
    let mut bindings = MethodBindings {
        fields,
        scopes: vec![(0, params)],
    };
    crate::outline::walk_preorder(body, |node, depth| {
        if !node.is_named() {
            return false;
        }
        if depth != 0 {
            while bindings
                .scopes
                .last()
                .is_some_and(|(level, _)| *level >= depth)
            {
                bindings.scopes.pop();
            }
            match node.kind() {
                "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "class_specifier"
                | "struct_specifier"
                | "function_definition"
                | "constructor_definition"
                | "class_definition" => return false,
                "block"
                | "class_body"
                | "method_declaration"
                | "body"
                | "compound_statement"
                | "for_statement"
                | "enhanced_for_statement"
                | "for_range_loop"
                | "if_statement"
                | "catch_clause" => {
                    bindings.scopes.push((depth, HashMap::new()));
                }
                _ => {}
            }
        }
        visit(node, &mut bindings);
        true
    });
}

pub(crate) fn selector_parts(node: Node<'_>, source: &str) -> Vec<String> {
    call_selector(node, source).0
}

/// The suffix of `factory().pay` alone cannot establish a direct call to `pay`.
pub(crate) fn call_selector(mut node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    let mut parts = Vec::new();
    let mut complete = false;
    for _ in 0..6 {
        let (name, base) = match node.kind() {
            "identifier" | "field_identifier" | "package_identifier" => {
                complete = true;
                (Some(node), None)
            }
            "selector_expression" => (
                node.child_by_field_name("field"),
                node.child_by_field_name("operand"),
            ),
            "attribute" => (
                node.child_by_field_name("attribute"),
                node.child_by_field_name("object"),
            ),
            "parenthesized_expression" => (None, node.named_child(0)),
            _ => break,
        };
        if let Some(name) = name
            .map(|n| source[n.byte_range()].trim())
            .filter(|s| !s.is_empty())
        {
            parts.push(name.into());
        }
        let Some(next) = base else { break };
        node = next;
    }
    parts.reverse();
    (parts, complete)
}

pub(crate) fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source[node.byte_range()].trim()
}

/// A recovered tree still contains useful definitions. Its absence of a
/// caller is not evidence that the caller does not exist.
pub(crate) fn recover_tree(
    rel: &str,
    grammar: olem_proto::GrammarId,
    source: &str,
    issue: &mut Option<String>,
) -> Option<tree_sitter::Tree> {
    let Some(tree) = crate::parse_candidate_tree(grammar, source) else {
        *issue = Some(format!(
            "stage=semantic_parse Tree-sitter failed to parse {rel}"
        ));
        return None;
    };
    if tree.root_node().has_error() {
        *issue = Some(tree_sitter_error_context(rel, tree.root_node()));
    }
    Some(tree)
}

fn tree_sitter_error_context(rel: &str, root: Node<'_>) -> String {
    fn first_error(root: Node<'_>) -> Option<Node<'_>> {
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            if node.is_error() || node.is_missing() {
                return Some(node);
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return None;
                }
            }
        }
    }

    // This diagnostic can reach the daemon log. Report the grammar and
    // location only, even when the error token contains ordinary source.
    let node = first_error(root).unwrap_or(root);
    let at = node.start_position();
    let mut message = format!(
        "stage=semantic_parse Tree-sitter syntax error in {rel} at line {}, byte column {}",
        at.row + 1,
        at.column + 1,
    );
    if node.is_missing() {
        message.push_str(", missing ");
        message.push_str(node.kind());
    }
    message
}

pub(crate) fn field<'a>(node: Node<'_>, name: &str, source: &'a str) -> Option<&'a str> {
    node.child_by_field_name(name)
        .map(|n| text(n, source))
        .filter(|s| !s.is_empty())
}

pub(crate) fn first_line_header(node: Node<'_>, source: &str) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let before_brace = slice.split('{').next().unwrap_or(slice);
    let first = before_brace.lines().next().unwrap_or("").trim();
    normalize_sig(first, 180)
}

#[derive(Default)]
pub(crate) struct SyntaxGraph {
    pub parse_issue: Option<String>,
    scope: ResolutionScope,
    pub edges: Vec<SemanticEdge>,
    exports: Vec<ExportedSymbolSig>,
}

impl SyntaxGraph {
    pub fn new(scope: ResolutionScope) -> Self {
        Self {
            scope,
            ..Self::default()
        }
    }

    pub fn export(&mut self, file: &str, symbol: &str, kind: &str, signature: &str, line: usize) {
        if self.scope == ResolutionScope::Candidates {
            return;
        }
        let signature = normalize_sig(signature, 180);
        self.exports.push(ExportedSymbolSig {
            file: file.into(),
            symbol: symbol.into(),
            kind: kind.into(),
            sig_hash: blake3::hash(signature.as_bytes()).to_hex().to_string(),
            signature,
            line,
        });
    }

    pub fn link(
        &mut self,
        from: (&str, &str, usize),
        to: (&str, &str, usize),
        kind: EdgeKind,
        source: EdgeSource,
        detail: String,
    ) {
        if self.scope == ResolutionScope::Candidates
            && (kind != EdgeKind::Calls || source != EdgeSource::SyntaxInferred || from.0 == to.0)
        {
            return;
        }
        self.edges
            .push(SemanticEdge::new(from, to, kind, source, detail));
    }

    fn deduplicate(&mut self) {
        fn key(edge: &SemanticEdge) -> (&str, usize, &str, &str, &str, &str) {
            (
                &edge.from_file,
                edge.from_line,
                &edge.from_symbol,
                &edge.to_file,
                &edge.to_symbol,
                edge.kind.as_str(),
            )
        }
        self.exports
            .sort_by(|a, b| (&a.file, a.line, &a.symbol).cmp(&(&b.file, b.line, &b.symbol)));
        self.exports
            .dedup_by(|a, b| a.file == b.file && a.line == b.line && a.symbol == b.symbol);
        // Only competing sites need this lookup. Distinct overloads declared
        // on different lines can both be invoked from the same source line.
        let destination = |edge: &SemanticEdge| {
            let declaration = (edge.kind == EdgeKind::Calls)
                .then(|| {
                    self.exports
                        .binary_search_by(|def| {
                            (&def.file, def.line, &def.symbol).cmp(&(
                                &edge.to_file,
                                edge.to_line,
                                &edge.to_symbol,
                            ))
                        })
                        .ok()
                })
                .flatten();
            (edge.source, declaration)
        };
        // Keep the first evidence from each source in discovery order, even
        // when records for the same source are interleaved within a group.
        self.edges.sort_by(|a, b| key(a).cmp(&key(b)));
        let mut sources = HashSet::new();
        self.edges.dedup_by(|current, previous| {
            if key(current) != key(previous) {
                sources.clear();
                return false;
            }
            sources.insert(destination(previous));
            !sources.insert(destination(current))
        });
    }
}

// Rust and TypeScript also need per-file hashes for incremental indexing.
// Keep their persisted stamp framing independent of the syntax-only analyzers.
pub(crate) fn analyzer_config(version: &str) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher
        .update(b"analyzer:")
        .update(version.as_bytes())
        .update(b"\n");
    hasher
}

// Published tuple-returning APIs cannot carry an I/O error. An invalid pair
// never matches a saved digest, including the digest of a genuinely empty tree.
pub(crate) fn report_invalid_stamp(error: anyhow::Error) -> (String, String) {
    olem_proto::log_daemon_event("warn", "semantic_stamp_failed", &format!("{error:#}"));
    (String::new(), String::new())
}

pub(crate) fn read_config(path: &Path) -> Result<String> {
    fs::read_to_string(path)
        .with_context(|| format!("stage=semantic_config path={}", path.display()))
}

pub(crate) fn optional_file(path: &Path) -> Result<bool> {
    match fs::metadata(path) {
        Ok(meta) => Ok(meta.is_file()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => {
            Err(err).with_context(|| format!("stage=semantic_stat path={}", path.display()))
        }
    }
}

pub(crate) struct CompilerStamps<'src> {
    pub config_hash: String,
    pub tree_stamp: String,
    walk: &'src [WalkedFileEntry],
    hashes: Vec<(usize, [u8; 32])>,
    /// Project configuration before adding graph-only SCIP inputs.
    pub syntax_config: blake3::Hash,
}

impl CompilerStamps<'_> {
    pub(crate) fn into_stamps(self) -> (String, String) {
        (self.config_hash, self.tree_stamp)
    }

    pub(crate) fn file_hashes(&self) -> HashMap<String, [u8; 32]> {
        self.hashes
            .iter()
            .map(|&(i, hash)| (self.walk[i].rel_path.clone(), hash))
            .collect()
    }
}

pub(crate) fn compiler_stamps<'a, 'src, P: AsRef<Path>>(
    scip: Option<blake3::Hash>,
    mut config: blake3::Hasher,
    config_files: impl IntoIterator<Item = (&'a str, P)>,
    walk: &'src [WalkedFileEntry],
    sources: &[usize],
    reuse: impl Fn(&str) -> Option<[u8; 32]> + Sync,
) -> Result<CompilerStamps<'src>> {
    fn record(hasher: &mut blake3::Hasher, path: &str, hash: &[u8; 32]) {
        hasher
            .update(path.as_bytes())
            .update(b"\0")
            .update(hash)
            .update(b"\n");
    }
    for (rel, path) in config_files {
        record(&mut config, rel, &cached_file_blake3(path.as_ref(), false)?);
    }
    let syntax_config = config.finalize();
    let graph_config = if let Some(digest) = scip {
        config.update(b"scip:").update(digest.as_bytes()).finalize()
    } else {
        syntax_config
    };

    let io_bucket = olem_proto::current_disk_io_bucket();
    let hashes = sources
        .par_iter()
        .map(|&i| {
            let file = &walk[i];
            if let Some(hash) = reuse(&file.rel_path) {
                return Ok((i, hash));
            }
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            cached_file_blake3(&file.abs_path, true).map(|hash| (i, hash))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut tree = blake3::Hasher::new();
    for &(i, ref hash) in &hashes {
        record(&mut tree, &walk[i].rel_path, hash);
    }
    Ok(CompilerStamps {
        walk,
        config_hash: graph_config.to_hex().to_string(),
        tree_stamp: tree.finalize().to_hex().to_string(),
        hashes,
        syntax_config,
    })
}

/// Per-request digests from the stamp scan. Keep indices into the existing
/// sorted walk instead of copying paths or retaining another source cache.
#[derive(Default)]
pub struct SourceVersions {
    pub(crate) lang: &'static str,
    version: (String, String),
    walk: Arc<Vec<WalkedFileEntry>>,
    files: Vec<(usize, [u8; 32])>,
}

impl SourceVersions {
    pub(crate) fn matches(&self, snapshot: &SemanticIndexSnapshot) -> bool {
        snapshot.lang == self.lang
            && snapshot.parse_issue.is_none()
            && snapshot.config_hash == self.version.0
            && snapshot.tree_stamp == self.version.1
            && !self.files.is_empty()
    }

    pub(crate) fn contains(&self, path: &str, text: &str) -> bool {
        self.files
            .binary_search_by(|&(i, _)| self.walk[i].rel_path.as_str().cmp(path))
            .is_ok_and(|idx| blake3::hash(text.as_bytes()).as_bytes() == &self.files[idx].1)
    }
}

pub struct AllSemanticStamps {
    pub rust: (String, String),
    pub source_versions: [SourceVersions; 2],
    pub ts: (String, String),
    pub go: (String, String),
    pub java: (String, String),
    pub python: (String, String),
    pub cpp: (String, String),
    pub gdscript: (String, String),
    pub php: (String, String),
    pub scip: (String, String),
    pub freshness: crate::IndexFreshness,
}

// Sort once by normalized path. Each language consumes exactly the same file
// stream whether a single index or the whole worktree was requested.
fn stamp_languages<const N: usize>(
    walked: &[WalkedFileEntry],
    languages: [SyntaxLanguage; N],
) -> Result<[(String, String); N]> {
    let io_bucket = olem_proto::current_disk_io_bucket();
    let mut files: Vec<_> = walked
        .par_iter()
        .filter_map(|entry| {
            let path = norm_rel_cow(&entry.rel_path);
            let roles = languages.map(|lang| ((lang.is_config)(&path), (lang.is_source)(&path)));
            if !roles.iter().any(|&(cfg, src)| cfg || src) {
                return None;
            }
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            let source = roles.iter().any(|&(_, source)| source);
            Some(cached_file_blake3(&entry.abs_path, source).map(|hash| (path, hash, roles)))
        })
        .collect::<Result<_>>()?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(std::array::from_fn(|i| {
        let mut cfg = blake3::Hasher::new();
        cfg.update(languages[i].version.as_bytes()).update(b"\0");
        let mut tree = blake3::Hasher::new();
        for (path, hash, roles) in &files {
            let (is_config, is_source) = roles[i];
            for (applies, hasher) in [(is_config, &mut cfg), (is_source, &mut tree)] {
                if applies {
                    hasher
                        .update(path.as_bytes())
                        .update(b"=")
                        .update(hash)
                        .update(b"\0");
                }
            }
        }
        (
            cfg.finalize().to_hex().to_string(),
            tree.finalize().to_hex().to_string(),
        )
    }))
}

impl AllSemanticStamps {
    /// Reads all input digests before any stored index can be replaced.
    pub fn load(root: &Path) -> Result<Self> {
        crate::semantic_rust::run_on_semantic_pool(|| {
            let canon_root = semantic_root(root)?;
            let walked = collect_walk_files_cached(&canon_root)?;
            let overlay = crate::scip_wire::ScipOverlay::load(&canon_root, "all")?;
            let rust = crate::semantic_rust::rust_stamps_from_walk(&walked, &overlay, |_| None)?;
            let (ts, _) = crate::semantic_ts::ts_stamps_from_walk(&canon_root, &walked, &overlay)?;
            let sources = |lang, stamps: CompilerStamps<'_>| SourceVersions {
                lang,
                version: (stamps.config_hash, stamps.tree_stamp),
                walk: Arc::clone(&walked),
                files: stamps.hashes,
            };
            let source_versions = [sources("rust", rust), sources("typescript", ts)];

            let [go, java, python, cpp, gdscript, php] = stamp_languages(
                &walked,
                [
                    crate::semantic_go::LANGUAGE,
                    crate::semantic_java::LANGUAGE,
                    crate::semantic_python::LANGUAGE,
                    crate::semantic_cpp::LANGUAGE,
                    crate::semantic_gdscript::LANGUAGE,
                    crate::semantic_php::LANGUAGE,
                ],
            )?;
            Ok(Self {
                rust: source_versions[0].version.clone(),
                ts: source_versions[1].version.clone(),
                source_versions,
                go,
                java,
                python,
                cpp,
                gdscript,
                php,
                scip: overlay.stamps(),
                freshness: overlay.freshness(&canon_root),
            })
        })
    }
}

/// Best-effort inspection. A failed language returns two empty strings.
/// Use AllSemanticStamps::load before updating an index.
pub fn compute_all_semantic_stamps(root: &Path) -> AllSemanticStamps {
    AllSemanticStamps::load(root).unwrap_or_else(|error| {
        olem_proto::log_daemon_event("warn", "semantic_batch_failed", &format!("{error:#}"));
        AllSemanticStamps {
            rust: crate::compute_rust_stamps(root),
            source_versions: Default::default(),
            ts: crate::compute_ts_stamps(root),
            go: crate::compute_go_stamps(root),
            java: crate::compute_java_stamps(root),
            python: crate::compute_python_stamps(root),
            cpp: crate::compute_cpp_stamps(root),
            gdscript: crate::compute_gdscript_stamps(root),
            php: crate::compute_php_stamps(root),
            scip: crate::compute_scip_stamps(root),
            freshness: crate::IndexFreshness::default(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_project::write_file;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn repeated_lookups_reuse_misses_and_still_resolve_after_the_cache_fills() {
        let visits = std::cell::Cell::new(0);
        let mut lookup = cached_lookup(2, |name| {
            visits.set(visits.get() + 1);
            (name != "missing").then_some(name)
        });
        for _ in 0..4 {
            assert_eq!(lookup("missing"), None);
            assert_eq!(lookup("first"), Some("first"));
        }
        assert_eq!(visits.get(), 2);
        assert_eq!(lookup("second"), Some("second"));
        assert_eq!(lookup("first"), Some("first"));
        assert_eq!(visits.get(), 3);
    }

    #[test]
    fn nested_bindings_restore_the_first_value_even_after_repeated_writes() {
        let mut locals = LocalBindings::default();
        locals.bind("x", Some(1));
        locals.nested(|outer| {
            outer.bind("x", Some(2));
            outer.bind("y", Some(3));
            outer.nested(|inner| {
                inner.bind("x", None);
                assert_eq!(inner.get("x"), None);
                inner.bind("x", Some(4));
                inner.bind("y", None);
            });
            assert_eq!(outer.get("x"), Some(&2));
            assert_eq!(outer.get("y"), Some(&3));
            outer.bind("x", None);
        });
        assert_eq!(locals.get("x"), Some(&1));
        assert_eq!(locals.get("y"), None);
    }

    #[test]
    fn index_after_stamp_probe_includes_files_written_in_between() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("a.py"), "def first(): pass\n");
        let before = crate::compute_python_stamps(root);
        write_file(root.join("b.py"), "def later(): pass\n");
        let index = crate::index_python_worktree(root, "handoff").unwrap();
        assert!(index.exports.iter().any(|e| e.symbol == "later"));
        let after = crate::compute_python_stamps(root);
        assert_ne!(before, after);
        assert_eq!((index.config_hash, index.tree_stamp), after);
    }

    #[test]
    fn imports_outside_the_root_cannot_match_same_named_workspace_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("src")).unwrap();
        write_file(root.join("lib.php"), "<?php function go() {}");
        write_file(
            root.join("src/use.php"),
            "<?php require '../../lib.php';\nrequire '../lib.php';",
        );
        write_file(root.join("lib.ts"), "export function go() {}");
        write_file(
            root.join("src/use.ts"),
            "import {go as wrong} from '../../lib';\nimport {go} from '../lib';",
        );
        for graph in [
            crate::index_php_worktree(root, "paths").unwrap(),
            crate::index_typescript_worktree(root, "paths").unwrap(),
        ] {
            let origins: Vec<_> = graph
                .edges
                .iter()
                .filter(|e| e.kind == EdgeKind::Imports)
                .map(|e| e.from_line)
                .collect();
            assert_eq!(origins, [2], "{}", graph.lang);
        }
    }

    #[test]
    fn batch_stamps_consult_tsconfig_only_for_js_or_ts_sources() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("lib.rs"), "pub fn run() {}\n");
        write_file(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":42}}"#,
        );
        let stamps = AllSemanticStamps::load(root).unwrap();
        assert_eq!(stamps.ts.1, empty_tree_stamp());
        assert_eq!(stamps.rust, crate::compute_rust_stamps(root));
        write_file(root.join("main.js"), "export function run() {}\n");
        crate::invalidate_walk_cache_for_root(root);
        let error = AllSemanticStamps::load(root).err().unwrap();
        assert!(format!("{error:#}").contains("field=paths"), "{error:#}");
    }

    #[test]
    fn unreadable_configs_cannot_be_published_as_absent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        type Indexer = fn(&Path, &str) -> Result<SemanticIndexSnapshot>;
        let fixtures: [(_, _, _, Indexer); 4] = [
            (
                "go.mod",
                "main.go",
                "package sample\n",
                crate::index_go_worktree,
            ),
            (
                "composer.json",
                "main.php",
                "<?php function go() {}",
                crate::index_php_worktree,
            ),
            (
                "project.godot",
                "main.gd",
                "func go(): pass",
                crate::index_gdscript_worktree,
            ),
            (
                "tsconfig.json",
                "main.ts",
                "function go() {}",
                crate::index_typescript_worktree,
            ),
        ];
        for (config, path, text, index) in fixtures {
            fs::write(root.join(path), text).unwrap();
            fs::write(root.join(config), [0xff, 0x80]).unwrap();
            crate::invalidate_walk_cache_for_root(root);
            let error = index(root, "bad-config").unwrap_err();
            assert!(format!("{error:#}").contains(config), "{error:#}");
        }
    }

    #[test]
    fn inherited_methods_beyond_five_levels_and_cyclic_inputs_terminate() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("Deep.java"),
            r#"class Base { void ping() {} }
class A extends Base {}
class B extends A {}
class C extends B {}
class D extends C {}
class E extends D {}
class Leaf extends E { void run() { ping(); } }
class Broken extends Cycle { void unused() { missing(); } }
class Cycle extends Broken {}
"#,
        )
        .unwrap();
        let graph = crate::index_java_worktree(root, "deep").unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|edge| edge.kind == EdgeKind::Calls)
            .map(|edge| (edge.from_symbol.as_str(), edge.to_symbol.as_str()))
            .collect();
        assert_eq!(calls, [("Leaf::run", "Base::ping")]);
    }

    #[test]
    fn qualified_fields_do_not_resolve_to_shadowing_parameters() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Example.java"),
            r#"class Member { void run(){} }
class Parameter { void run(){} }
class Example {
    Member slot;
    void example(Parameter slot) {
        this.slot.run();
        slot.run();
    }
    void branch(Parameter param) {
        { Parameter slot = param; slot.run(); }
        slot.run();
    }
}
"#,
        );
        write_file(
            root.join("Example.cpp"),
            r#"struct Member { void run(){} };
struct Parameter { void run(){} };
struct Example {
    Member slot;
    void example(Parameter slot) {
        this->slot.run();
        slot.run();
    }
    void branch(Parameter param) {
        { Parameter slot = param; slot.run(); }
        slot.run();
    }
};
"#,
        );
        for graph in [
            crate::index_java_worktree(root, "shadow").unwrap(),
            crate::index_cpp_worktree(root, "shadow").unwrap(),
        ] {
            let calls = graph
                .edges
                .iter()
                .filter(|edge| edge.kind == EdgeKind::Calls)
                .map(|edge| (edge.from_line, edge.to_symbol.as_str()))
                .collect::<Vec<_>>();
            assert_eq!(
                calls,
                [
                    (6, "Member::run"),
                    (7, "Parameter::run"),
                    (10, "Parameter::run"),
                    (11, "Member::run")
                ],
                "{}",
                graph.lang
            );
        }
    }

    #[test]
    fn cpp_grouped_fields_resolve_inside_and_outside_the_class() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("grouped.cpp"),
            r#"struct Worker { void run() {} };
struct Team {
    Worker one, two, *three = &one;
    void inline_run() { two.run(); }
    void external_run();
};
void Team::external_run() { three->run(); }
struct Child : Team {
    void invoke() { this->two.run(); inline_run(); }
};
"#,
        );
        let graph = crate::index_cpp_worktree(dir.path(), "grouped").unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| (e.from_symbol.as_str(), e.to_symbol.as_str()))
            .collect();
        for edge in [
            ("Team::inline_run", "Worker::run"),
            ("Team::external_run", "Worker::run"),
            ("Child::invoke", "Worker::run"),
            ("Child::invoke", "Team::inline_run"),
        ] {
            assert!(calls.contains(&edge), "missing {edge:?} in {calls:?}");
        }
    }

    #[test]
    fn java_anonymous_methods_and_local_aliases_keep_their_own_calls() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path().join("Example.java"),
            r#"class Field { void invoke() {} }
class Other { void invoke() {} }
class Example {
    Field first, second;
    void outer(Other other) {
        Runnable action = new Runnable() {
            public void run() { first.invoke(); }
        };
        { var first = other; first.invoke(); }
        first.invoke();
    }
}
"#,
        );
        let graph = crate::index_java_worktree(dir.path(), "anonymous").unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| {
                (
                    e.from_line,
                    e.from_symbol.rsplit("::").next().unwrap(),
                    e.to_symbol.as_str(),
                )
            })
            .collect();
        assert_eq!(
            calls,
            [
                (7, "run", "Field::invoke"),
                (9, "outer", "Other::invoke"),
                (10, "outer", "Field::invoke")
            ]
        );
    }

    #[test]
    fn missing_sources_cannot_be_published_as_a_complete_index() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let missing = root.join("gone");
        for result in [
            crate::index_rust_worktree(&missing, "missing"),
            crate::index_typescript_worktree(&missing, "missing"),
            crate::index_go_worktree(&missing, "missing"),
        ] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("stage=semantic_walk")
            );
        }
        let path = root.join("vanished.go");
        fs::write(&path, "package main").unwrap();
        let walked = collect_walk_files_cached(&root).unwrap();
        fs::remove_file(path).unwrap();
        let cache = SemanticParsedFileCache::default();
        let err = load_or_parse_sources(&cache, &root, &walked, |_| true, |_, _| ()).unwrap_err();
        assert!(err.to_string().contains("vanished.go"));
        assert!(cache.entries.read().is_empty());
    }

    #[test]
    fn interleaved_sources_keep_the_first_detail_per_edge_and_source() {
        let mut graph = SyntaxGraph::default();
        for (line, source) in [
            (8, EdgeSource::SyntaxInferred),
            (9, EdgeSource::DynamicCandidate),
            (10, EdgeSource::SyntaxInferred),
        ] {
            graph.link(
                ("a.py", "run", 2),
                ("b.py", "invoke", line),
                EdgeKind::Calls,
                source,
                format!("line {line}"),
            );
        }
        graph.export("a.py", "run", "function", "run(x)", 2);
        graph.export("a.py", "run", "function", "run(y)", 2);
        graph.deduplicate();
        let details: Vec<_> = graph
            .edges
            .iter()
            .map(|edge| edge.detail.as_str())
            .collect();
        assert_eq!(details, ["line 8", "line 9"]);
        assert_eq!(graph.exports.len(), 1);
        assert_eq!(graph.exports[0].signature, "run(x)");
    }

    #[test]
    fn compiler_stamps_and_parser_read_a_small_utf8_source_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = WalkedFileEntry {
            abs_path: dir.path().join("a.rs"),
            rel_path: "a.rs".into(),
            grammar: olem_proto::GrammarId::Rust,
        };
        let source = "pub fn example() { println!(\"你好\"); }\r\n";
        fs::write(&file.abs_path, source).unwrap();
        let io = Arc::new(olem_proto::DiskIoBucket::default());
        let _guard = olem_proto::attach_disk_io_bucket(Some(io.clone()));
        let stamps = compiler_stamps(
            None,
            blake3::Hasher::new(),
            std::iter::empty::<(&str, &Path)>(),
            std::slice::from_ref(&file),
            &[0],
            |_| None,
        )
        .unwrap();
        let hash = stamps.hashes[0].1;
        assert_eq!(hash, *blake3::hash(source.as_bytes()).as_bytes());
        assert_eq!(
            checked_compiler_source(&file.abs_path, hash)
                .unwrap()
                .as_ref(),
            source
        );
        assert_eq!(io.snapshot().read_files, 1);
        assert_eq!(io.snapshot().read_bytes, source.len() as u64);
        fs::write(&file.abs_path, "pub fn changed() {}").unwrap();
        assert!(checked_compiler_source(&file.abs_path, hash).is_err());
    }

    #[test]
    fn compiler_source_binds_parser_input_to_the_expected_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.rs");
        for raw in [
            b"fn f() {}\r\n".as_slice(),
            b"\xef\xbb\xbffn f() {}\r\n",
            b"\xff\xfen\0a\0m\0e\0",
        ] {
            fs::write(&path, raw).unwrap();
            let hash = *blake3::hash(raw).as_bytes();
            let text = checked_compiler_source(&path, hash).unwrap();
            assert_eq!(
                text.as_ref(),
                crate::search::decode_file_bytes_cow(raw).unwrap()
            );
            fs::write(&path, "fn updated() {}").unwrap();
            assert!(
                checked_compiler_source(&path, hash)
                    .unwrap_err()
                    .to_string()
                    .contains("file changed")
            );
        }
    }

    #[test]
    fn parsed_file_cache_skips_unchanged_files_and_reparses_only_modified() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::write(root.join("a.go"), "package main\nfunc A() {}\n").unwrap();
        fs::write(root.join("b.go"), "package main\nfunc B() {}\n").unwrap();

        let cache: SemanticParsedFileCache<(String, usize)> = SemanticParsedFileCache::default();
        let parses = AtomicUsize::new(0);

        let walked1 = collect_walk_files_cached(&root).unwrap();
        let r1 = load_or_parse_sources(
            &cache,
            &root,
            &walked1,
            |r| r.ends_with(".go"),
            |rel, src| {
                parses.fetch_add(1, Ordering::Relaxed);
                (rel.to_string(), src.len())
            },
        )
        .unwrap();
        assert_eq!(r1.len(), 2);
        assert_eq!(parses.load(Ordering::Relaxed), 2);

        // Warm run with 0 file edits -> 0 parses!
        let r2 = load_or_parse_sources(
            &cache,
            &root,
            &walked1,
            |r| r.ends_with(".go"),
            |rel, src| {
                parses.fetch_add(1, Ordering::Relaxed);
                (rel.to_string(), src.len())
            },
        )
        .unwrap();
        assert_eq!(r2.len(), 2);
        assert_eq!(
            parses.load(Ordering::Relaxed),
            2,
            "warm run must perform 0 re-parses"
        );

        // Modify only b.go -> exactly 1 re-parse!
        fs::write(root.join("b.go"), "package main\nfunc B() { println(1) }\n").unwrap();
        crate::search::invalidate_walk_cache_for_root(&root);
        let walked3 = collect_walk_files_cached(&root).unwrap();
        let r3 = load_or_parse_sources(
            &cache,
            &root,
            &walked3,
            |r| r.ends_with(".go"),
            |rel, src| {
                parses.fetch_add(1, Ordering::Relaxed);
                (rel.to_string(), src.len())
            },
        )
        .unwrap();
        assert_eq!(r3.len(), 2);
        assert_eq!(
            parses.load(Ordering::Relaxed),
            3,
            "only modified file may re-parse"
        );
    }
}
