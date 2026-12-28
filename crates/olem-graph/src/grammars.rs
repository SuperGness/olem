use ast_grep_core::language::Language;
use ast_grep_core::matcher::PatternBuilder;
use ast_grep_core::meta_var::MetaVariable;
use ast_grep_core::source::{Doc, Edit, SgNode};
use ast_grep_core::tree_sitter::{LanguageExt, StrDoc, TSLanguage};
use ast_grep_core::{Pattern, PatternError, Position};
use olem_proto::GrammarId;
use std::borrow::Cow;
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::OnceLock;
use tree_sitter::{Parser, Tree};

/// Returns the optional directory searched for externally installed Tree-sitter dynamic libraries.
pub fn dynamic_grammar_dir() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("OLEM_GRAMMAR_DIR")
        && !d.trim().is_empty()
    {
        return Some(PathBuf::from(d));
    }
    Some(olem_proto::user_home_dir()?.join(".cache/olem/grammars"))
}

#[cfg(unix)]
fn dynamic_grammar_spec(grammar: GrammarId) -> Option<(&'static [&'static str], &'static str)> {
    match grammar {
        GrammarId::CSharp => Some((
            &["tree-sitter-c_sharp", "tree-sitter-csharp"],
            "tree_sitter_c_sharp",
        )),
        GrammarId::Kotlin => Some((&["tree-sitter-kotlin"], "tree_sitter_kotlin")),
        GrammarId::Swift => Some((&["tree-sitter-swift"], "tree_sitter_swift")),
        GrammarId::Ruby => Some((&["tree-sitter-ruby"], "tree_sitter_ruby")),
        _ => None,
    }
}

#[cfg(unix)]
fn try_load_dynamic_ts_language(grammar: GrammarId) -> Option<TSLanguage> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    let (lib_names, sym_name) = dynamic_grammar_spec(grammar)?;
    let dir = dynamic_grammar_dir()?;
    if !dir.is_dir() {
        return None;
    }
    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    let sym_c = CString::new(sym_name).ok()?;

    let last_dlerror = || -> String {
        // SAFETY: `dlerror()` returns a valid NUL-terminated string or null.
        let p = unsafe { libc::dlerror() };
        if p.is_null() {
            "unknown dlerror".to_string()
        } else {
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        }
    };

    for base in lib_names {
        let cand = dir.join(format!("{base}.{ext}"));
        if !cand.is_file() {
            continue;
        }
        let Ok(path_c) = CString::new(cand.as_os_str().as_bytes()) else {
            olem_proto::log_daemon_event(
                "warn",
                "dynamic_grammar_load",
                &format!("path contains NUL byte: {}", cand.display()),
            );
            continue;
        };
        // SAFETY: `path_c` and `sym_c` are valid NUL-terminated C strings; handle intentionally stays
        // resident for process lifetime so returned `TSLanguage` pointers remain valid.
        unsafe {
            let handle = libc::dlopen(path_c.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
            if handle.is_null() {
                olem_proto::log_daemon_event(
                    "warn",
                    "dynamic_grammar_load",
                    &format!("dlopen failed for {}: {}", cand.display(), last_dlerror()),
                );
                continue;
            }
            let sym = libc::dlsym(handle, sym_c.as_ptr());
            if sym.is_null() {
                olem_proto::log_daemon_event(
                    "warn",
                    "dynamic_grammar_load",
                    &format!(
                        "dlsym({sym_name}) failed for {}: {}",
                        cand.display(),
                        last_dlerror()
                    ),
                );
                libc::dlclose(handle);
                continue;
            }
            let ctor: extern "C" fn() -> *const tree_sitter::ffi::TSLanguage =
                std::mem::transmute(sym);
            let raw = ctor();
            if raw.is_null() {
                olem_proto::log_daemon_event(
                    "warn",
                    "dynamic_grammar_load",
                    &format!("constructor {sym_name} returned null in {}", cand.display()),
                );
                libc::dlclose(handle);
                continue;
            }
            let lang = TSLanguage::from_raw(raw);
            let abi = lang.abi_version();
            if (tree_sitter::MIN_COMPATIBLE_LANGUAGE_VERSION..=tree_sitter::LANGUAGE_VERSION)
                .contains(&abi)
            {
                return Some(lang);
            }
            olem_proto::log_daemon_event(
                "warn",
                "dynamic_grammar_load",
                &format!(
                    "ABI mismatch in {}: got {abi}, supported {}..={}",
                    cand.display(),
                    tree_sitter::MIN_COMPATIBLE_LANGUAGE_VERSION,
                    tree_sitter::LANGUAGE_VERSION
                ),
            );
            // Drop `lang` BEFORE unmapping the library so `ts_language_delete` never runs on unmapped code.
            drop(lang);
            libc::dlclose(handle);
        }
    }
    None
}

#[cfg(not(unix))]
fn try_load_dynamic_ts_language(_grammar: GrammarId) -> Option<TSLanguage> {
    None
}

const DYNAMIC_GRAMMARS: [GrammarId; 4] = [
    GrammarId::CSharp,
    GrammarId::Kotlin,
    GrammarId::Swift,
    GrammarId::Ruby,
];

fn dynamic_slot(grammar: GrammarId) -> Option<usize> {
    DYNAMIC_GRAMMARS.iter().position(|&id| id == grammar)
}

/// Returns the tree-sitter Language for a GrammarId, if supported (built-in or dynamically loaded).
pub fn ts_language(grammar: GrammarId) -> Option<TSLanguage> {
    let lang: TSLanguage = match grammar {
        GrammarId::Rust => tree_sitter_rust::LANGUAGE.into(),
        GrammarId::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        GrammarId::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        GrammarId::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        GrammarId::Python => tree_sitter_python::LANGUAGE.into(),
        GrammarId::Go => tree_sitter_go::LANGUAGE.into(),
        GrammarId::Java => tree_sitter_java::LANGUAGE.into(),
        GrammarId::C => tree_sitter_c::LANGUAGE.into(),
        GrammarId::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        GrammarId::Bash => tree_sitter_bash::LANGUAGE.into(),
        GrammarId::Gdscript => tree_sitter_gdscript::LANGUAGE.into(),
        GrammarId::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        _ => {
            static DYNAMIC: [OnceLock<Option<TSLanguage>>; DYNAMIC_GRAMMARS.len()] =
                [const { OnceLock::new() }; DYNAMIC_GRAMMARS.len()];
            return DYNAMIC[dynamic_slot(grammar)?]
                .get_or_init(|| try_load_dynamic_ts_language(grammar))
                .clone();
        }
    };
    Some(lang)
}

pub(crate) const BUILTIN_GRAMMARS: [GrammarId; 12] = [
    GrammarId::Rust,
    GrammarId::TypeScript,
    GrammarId::Tsx,
    GrammarId::JavaScript,
    GrammarId::Python,
    GrammarId::Go,
    GrammarId::Java,
    GrammarId::C,
    GrammarId::Cpp,
    GrammarId::Bash,
    GrammarId::Gdscript,
    GrammarId::Php,
];

pub(crate) fn builtin_slot(grammar: GrammarId) -> Option<usize> {
    BUILTIN_GRAMMARS.iter().position(|&id| id == grammar)
}

const GRAMMAR_POOL_SLOTS: usize = BUILTIN_GRAMMARS.len() + DYNAMIC_GRAMMARS.len();

thread_local! {
    static TLS_PARSER_POOL: RefCell<[Option<Parser>; GRAMMAR_POOL_SLOTS]> =
        RefCell::new(std::array::from_fn(|_| None));
}

/// Parses source text with the selected tree-sitter grammar, reusing a direct-indexed
/// thread-local `Parser` slot per `GrammarId` (avoiding `Parser::new()`, `set_language()`,
/// and `HashMap` hashing on every parse, with re-entrancy fallback).
pub fn parse_tree(grammar: GrammarId, source: &str) -> Option<Tree> {
    parse_tree_incremental(grammar, source, None)
}

/// Reuse an edited tree only after its InputEdits have been applied by the caller.
pub fn parse_tree_incremental(
    grammar: GrammarId,
    source: &str,
    previous: Option<&Tree>,
) -> Option<Tree> {
    let slot = builtin_slot(grammar)
        .or_else(|| dynamic_slot(grammar).map(|i| BUILTIN_GRAMMARS.len() + i))?;
    TLS_PARSER_POOL.with(|cell| {
        let mut pool = cell.try_borrow_mut().ok();
        let mut temporary = None;
        let slot = match &mut pool {
            Some(pool) => &mut pool[slot],
            None => &mut temporary,
        };
        let parser = match slot {
            Some(parser) => parser,
            None => {
                let lang = ts_language(grammar)?;
                let mut parser = Parser::new();
                parser.set_language(&lang).ok()?;
                slot.insert(parser)
            }
        };
        let tree = parser.parse(source, previous);
        if tree.is_none() {
            parser.reset();
        }
        tree
    })
}

/// Wrapper implementing `ast-grep-core` `Language` + `LanguageExt` for all built-in Olem grammars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstLang(pub GrammarId);

impl AstLang {
    pub fn from_grammar(grammar: GrammarId) -> Option<Self> {
        ts_language(grammar).map(|_| Self(grammar))
    }

    // A user identifier may begin with the very character ast-grep uses
    // internally for '$'. Keep that spelling literal without changing the
    // tree-sitter language or the treatment of actual metavariables.
    pub(crate) fn query_pattern(self, query: &str) -> Result<Pattern, String> {
        use ast_grep_core::matcher::PatternNode;
        let marker = self.expando_char();
        if marker == '$' || !query.contains(marker) {
            return Pattern::try_new(query, self).map_err(|e| e.to_string());
        }
        // Locate whole identifiers in the original syntax. Rewriting part
        // of a character literal would change how the grammar tokenizes it.
        let src = if self.0 == GrammarId::Php && !query.trim_start().starts_with("<?") {
            Cow::Owned(format!("<?php {query}"))
        } else {
            Cow::Borrowed(query)
        };
        let tree = parse_tree(self.0, &src).ok_or("failed to parse AST pattern")?;
        let mut from = src.len() - query.len();
        let mut encoded = String::new();
        const PREFIX: &str = "olemLiteral";
        crate::outline::walk_preorder(tree.root_node(), |node, _| {
            if node.child_count() != 0 {
                return true;
            }
            let word = &src[node.byte_range()];
            let start = node.start_byte();
            if word.starts_with(PREFIX)
                || (word.starts_with(marker)
                    && !(marker == '_' && src[..start].ends_with('$'))
                    && extract_expando_meta_var(word, marker).is_some())
            {
                encoded.push_str(&src[from..start]);
                encoded.push_str(PREFIX);
                from = start;
            }
            false
        });
        if encoded.is_empty() {
            return Pattern::try_new(query, self).map_err(|e| e.to_string());
        }
        encoded.push_str(&src[from..]);
        let mut pattern =
            Pattern::try_new(&encoded, self).map_err(|e| e.to_string().replace(PREFIX, ""))?;
        let mut nodes = vec![&mut pattern.node];
        while let Some(node) = nodes.pop() {
            match node {
                PatternNode::Terminal { text, .. } if text.starts_with(PREFIX) => {
                    text.drain(..PREFIX.len());
                }
                PatternNode::Internal { children, .. } => nodes.extend(children),
                _ => {}
            }
        }
        Ok(pattern)
    }
}

fn is_php_superglobal(ident: &str) -> bool {
    matches!(
        ident,
        "_GET"
            | "_POST"
            | "_SERVER"
            | "_REQUEST"
            | "_SESSION"
            | "_COOKIE"
            | "_FILES"
            | "_ENV"
            | "GLOBALS"
    )
}

fn identifier_separator(c: char) -> bool {
    !c.is_ascii_alphanumeric() && c != '_'
}

fn php_prev_word(prefix: &str) -> Option<&str> {
    prefix
        .trim_end()
        .rsplit(identifier_separator)
        .next()
        .filter(|word| !word.is_empty())
}

fn meta_identifier(text: &str) -> Option<&str> {
    if text.starts_with(|c: char| c.is_ascii_uppercase() || c == '_') {
        text.split(identifier_separator).next()
    } else {
        None
    }
}

/// Context-aware PHP metavariable preprocessor:
/// - Preserves literal PHP variables (`$this`, `$user`, `$_POST`) untouched.
/// - Rewrites `$METAVAR` / `$$$METAVAR` to `µ`-prefixed identifiers, keeping a leading `$`
///   (`$µ...`) only in PHP grammar slots that require a `variable_name` (`->`, `?->`, LHS `=`,
///   `++`/`--`, formal parameters, `use (...)`, `catch (... $E)`, `foreach (... as ...)`).
/// - Synthesizes minimal statement/member terminators (`µµµBODY;` / `use µµµBODY;`) so
///   `{ $$$BODY }` parses cleanly in both function and class bodies.
fn preprocess_php_pattern(query: &str, expando: char) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ParenCtx {
        Normal,
        Params,
        Catch,
        Foreach { after_as: bool },
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BraceCtx {
        Block,
        TypeBody,
    }

    let bytes = query.as_bytes();
    let mut out = String::with_capacity(query.len() + 16);
    let mut paren_stack: Vec<ParenCtx> = Vec::new();
    let mut brace_stack: Vec<BraceCtx> = Vec::new();
    let mut pending_type_header = false;
    let mut quote = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(end) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
            } else if b == end {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' => quote = Some(b),
                b'(' => {
                    let prev = php_prev_word(&query[..i]);
                    let ctx = if matches!(prev, Some("fn" | "function" | "use")) {
                        ParenCtx::Params
                    } else if prev == Some("catch") {
                        ParenCtx::Catch
                    } else if prev == Some("foreach") {
                        ParenCtx::Foreach { after_as: false }
                    } else if let Some(w) = prev {
                        // `function foo(...)`, `function &foo(...)`, or `function $NAME(...)`
                        let before_w = query[..i].trim_end();
                        let before_w = before_w[..before_w.len() - w.len()]
                            .trim_end()
                            .trim_end_matches(['&', '$'])
                            .trim_end();
                        if php_prev_word(before_w) == Some("function") {
                            ParenCtx::Params
                        } else {
                            ParenCtx::Normal
                        }
                    } else {
                        ParenCtx::Normal
                    };
                    paren_stack.push(ctx);
                }
                b')' => {
                    paren_stack.pop();
                }
                b'{' => {
                    let ctx = if pending_type_header {
                        pending_type_header = false;
                        BraceCtx::TypeBody
                    } else {
                        BraceCtx::Block
                    };
                    brace_stack.push(ctx);
                }
                b'}' => {
                    brace_stack.pop();
                }
                b';' => {
                    pending_type_header = false;
                }
                b'$' => {
                    let start = i;
                    i += bytes[i..].iter().take_while(|&&b| b == b'$').count();
                    let dollars = i - start;
                    let ident = match (dollars, meta_identifier(&query[i..])) {
                        (1 | 3, Some(name))
                            if !name.bytes().any(|b| b.is_ascii_lowercase())
                                && (dollars != 1 || !is_php_superglobal(name)) =>
                        {
                            name
                        }
                        (3, None) => "",
                        _ => {
                            out.push_str(&query[start..i]);
                            continue;
                        }
                    };
                    i += ident.len();
                    let after = query[i..].trim_start_matches([' ', '\t', '\r', '\n']);
                    let named = !ident.is_empty();
                    let needs_variable = match paren_stack.last() {
                        Some(ParenCtx::Params | ParenCtx::Foreach { after_as: true }) => true,
                        Some(ParenCtx::Catch) if named && after.starts_with([')', ',']) => true,
                        _ => {
                            named
                                && ((after.starts_with('=')
                                    && !after.starts_with("==")
                                    && !after.starts_with("=>"))
                                    || [
                                        "->", "?->", "++", "--", "+=", "-=", ".=", "*=", "/=",
                                        "%=", "??=", "&=", "|=", "^=", "<<=", ">>=", "**=",
                                    ]
                                    .iter()
                                    .any(|op| after.starts_with(op)))
                        }
                    };
                    let statement = dollars == 3
                        && !needs_variable
                        && !after.starts_with([';', ',', ')', ']'])
                        && (after.starts_with('}')
                            || query[..start].trim_end().ends_with(['{', ';']));
                    if statement && brace_stack.last() == Some(&BraceCtx::TypeBody) {
                        out.push_str("use ");
                    } else if needs_variable {
                        out.push('$');
                    }
                    out.extend(std::iter::repeat_n(expando, dollars));
                    out.push_str(ident);
                    if statement {
                        out.push(';');
                    }
                    continue;
                }
                _ if b.is_ascii_alphabetic() || b == b'_' => {
                    let start = i;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    let word = &query[start..i];
                    if matches!(word, "class" | "interface" | "trait" | "enum") {
                        pending_type_header = true;
                    } else if word == "as"
                        && let Some(ParenCtx::Foreach { after_as }) = paren_stack.last_mut()
                    {
                        *after_as = true;
                    }
                    out.push_str(word);
                    continue;
                }
                _ => {}
            }
        }
        let ch = query[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

#[derive(Clone)]
struct PhpPatternDoc {
    inner: StrDoc<AstLang>,
    target_path: Vec<u32>,
}

// PatternBuilder expects a document with one child. Expose just the
// selected statement, expression or class member below that synthetic root.
#[derive(Clone, Copy)]
struct PhpPatternNode<'a> {
    node: tree_sitter::Node<'a>,
    root: bool,
}

impl<'a> PhpPatternNode<'a> {
    fn real(node: tree_sitter::Node<'a>) -> Self {
        Self { node, root: false }
    }
}

impl<'r> SgNode<'r> for PhpPatternNode<'r> {
    fn parent(&self) -> Option<Self> {
        if self.root {
            None
        } else {
            self.node.parent().map(Self::real)
        }
    }

    fn children(&self) -> impl ExactSizeIterator<Item = Self> {
        let mut children = SgNode::children(&self.node);
        let only = self.root.then_some(self.node);
        let len = if self.root { 1 } else { children.len() };
        (0..len).map(move |_| Self::real(only.unwrap_or_else(|| children.next().unwrap())))
    }

    fn kind(&self) -> Cow<'_, str> {
        Cow::Borrowed(if self.root {
            "__olem_php_pattern_root"
        } else {
            self.node.kind()
        })
    }
    fn kind_id(&self) -> u16 {
        self.node.kind_id()
    }
    fn node_id(&self) -> usize {
        if self.root {
            usize::MAX
        } else {
            self.node.id()
        }
    }
    fn range(&self) -> std::ops::Range<usize> {
        self.node.byte_range()
    }
    fn start_pos(&self) -> Position {
        self.node.start_pos()
    }
    fn end_pos(&self) -> Position {
        self.node.end_pos()
    }
    fn is_named(&self) -> bool {
        self.root || self.node.is_named()
    }
    fn is_named_leaf(&self) -> bool {
        !self.root && self.node.is_named() && self.node.named_child_count() == 0
    }
    fn is_leaf(&self) -> bool {
        !self.root && self.node.child_count() == 0
    }
    fn is_extra(&self) -> bool {
        !self.root && self.node.is_extra()
    }
    fn field(&self, name: &str) -> Option<Self> {
        self.node.field(name).filter(|_| !self.root).map(Self::real)
    }
    fn field_children(&self, field_id: Option<u16>) -> impl Iterator<Item = Self> {
        self.node
            .field_children(field_id.filter(|_| !self.root))
            .map(Self::real)
    }
    fn child_by_field_id(&self, id: u16) -> Option<Self> {
        self.node
            .child_by_field_id(id)
            .filter(|_| !self.root)
            .map(Self::real)
    }
}

impl Doc for PhpPatternDoc {
    type Source = String;
    type Lang = AstLang;
    type Node<'r> = PhpPatternNode<'r>;

    fn get_lang(&self) -> &Self::Lang {
        &self.inner.lang
    }

    fn get_source(&self) -> &Self::Source {
        &self.inner.src
    }

    fn do_edit(&mut self, edit: &Edit<Self::Source>) -> Result<(), String> {
        self.inner.do_edit(edit)
    }

    fn root_node(&self) -> Self::Node<'_> {
        let mut node = self.inner.tree.root_node();
        for &idx in &self.target_path {
            node = node.child(idx).expect("path belongs to this PHP pattern");
        }
        PhpPatternNode { node, root: true }
    }

    fn get_node_text<'a>(&'a self, node: &Self::Node<'a>) -> Cow<'a, str> {
        self.inner.get_node_text(&node.node)
    }
}

enum PhpSnippet {
    Statement,
    Expression,
    Member,
}

fn parse_php_snippet(src: String, kind: PhpSnippet) -> Option<PhpPatternDoc> {
    fn single<T>(mut nodes: impl Iterator<Item = T>) -> Option<T> {
        let first = nodes.next()?;
        nodes.next().is_none().then_some(first)
    }

    let tree = parse_tree(GrammarId::Php, &src)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let (index, statement) = single(
        SgNode::children(&root)
            .enumerate()
            .filter(|(_, n)| n.is_named() && !matches!(n.kind(), "php_tag" | "?>" | "comment")),
    )?;
    let mut target_path = vec![index as u32];
    match kind {
        PhpSnippet::Expression if statement.kind() == "expression_statement" => {
            // Match the call also when it is nested inside another expression.
            if let Some(i) = SgNode::children(&statement).position(|n| n.is_named()) {
                target_path.push(i as u32);
            }
        }
        PhpSnippet::Member => {
            let (i, body) = SgNode::children(&statement)
                .enumerate()
                .find(|(_, n)| n.kind() == "declaration_list")?;
            let (j, _) = single(
                SgNode::children(&body)
                    .enumerate()
                    .filter(|(_, n)| n.is_named()),
            )?;
            target_path.extend([i as u32, j as u32]);
        }
        _ => {}
    }
    Some(PhpPatternDoc {
        inner: StrDoc {
            src,
            lang: AstLang(GrammarId::Php),
            tree,
        },
        target_path,
    })
}

fn build_php_pattern_doc(src: &str) -> Result<PhpPatternDoc, String> {
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return Err("empty PHP AST pattern".to_string());
    }
    let has_tag = trimmed.starts_with("<?");
    let direct = if has_tag {
        src.to_owned()
    } else {
        format!("<?php {src}")
    };
    if let Some(doc) = parse_php_snippet(direct, PhpSnippet::Statement) {
        return Ok(doc);
    }
    if !has_tag {
        if !trimmed.ends_with(';')
            && let Some(doc) = parse_php_snippet(format!("<?php {src};"), PhpSnippet::Expression)
        {
            return Ok(doc);
        }
        if let Some(doc) = parse_php_snippet(
            format!("<?php class __OlemPat {{ {src} }}"),
            PhpSnippet::Member,
        ) {
            return Ok(doc);
        }
    }
    Err(format!("failed to parse PHP AST pattern `{src}`"))
}

fn extract_expando_meta_var(src: &str, meta_char: char) -> Option<MetaVariable> {
    let mut chars = src.chars();
    let mut count = 0usize;
    while chars.clone().next() == Some(meta_char) && count < 3 {
        chars.next();
        count += 1;
    }
    if count == 0 {
        return None;
    }
    let rest = chars.as_str();
    if count == 3 && rest.is_empty() {
        return Some(MetaVariable::Multiple);
    }
    if meta_identifier(rest)? != rest || rest.bytes().any(|b| b.is_ascii_lowercase()) {
        return None;
    }
    if count == 3 {
        return Some(MetaVariable::MultiCapture(rest.to_string()));
    }
    let named = count == 1;
    if rest.starts_with('_') {
        Some(MetaVariable::Dropped(named))
    } else {
        Some(MetaVariable::Capture(rest.to_string(), named))
    }
}

impl Language for AstLang {
    fn pre_process_pattern<'q>(&self, query: &'q str) -> Cow<'q, str> {
        // A trailing colon in a Python header creates an empty block. Searching
        // just the header should accept any body, including a one-line suite.
        let python = self.0 == GrammarId::Python;
        let query = if python
            && let Some(head) = query.trim().strip_suffix(':')
            && !head.contains('\n')
            && (matches!(head.split_whitespace().next(), Some("class" | "def"))
                || head.starts_with("async def "))
        {
            head.trim_end()
        } else {
            query
        };
        let expando = self.expando_char();
        if expando == '$' || !query.contains('$') {
            return Cow::Borrowed(query);
        }
        if self.0 == GrammarId::Php {
            return Cow::Owned(preprocess_php_pattern(query, expando));
        }
        // Replace `$IDENT` / `$$$IDENT` metavariables with expando char so non-JS parsers accept them.
        let literals = if python && query.contains(['\'', '"', '#']) {
            parse_tree(self.0, query)
        } else {
            None
        };
        let mut out = String::with_capacity(query.len());
        let mut remaining = query;
        while let Some((before, suffix)) = remaining.split_once('$') {
            out.push_str(before);
            remaining = suffix.trim_start_matches('$');
            let dollars = 1 + suffix.len() - remaining.len();
            let start = query.len() - suffix.len() - 1;
            let literal = literals.as_ref().is_some_and(|tree| {
                tree.root_node()
                    .named_descendant_for_byte_range(start, start + dollars)
                    .is_some_and(|node| {
                        matches!(node.kind(), "string_content" | "string" | "comment")
                    })
            });
            let anonymous = python
                && dollars == 3
                && remaining.chars().next().is_none_or(identifier_separator)
                && !query[..start].ends_with(|c| !identifier_separator(c));
            let named = matches!(dollars, 1 | 3)
                && meta_identifier(remaining).is_some_and(|name| {
                    self.0 != GrammarId::Gdscript
                        || (!name.bytes().any(|b| b.is_ascii_lowercase())
                            && !remaining[name.len()..].starts_with('/'))
                });
            out.extend(std::iter::repeat_n(
                if !literal && (anonymous || named) {
                    expando
                } else {
                    '$'
                },
                dollars,
            ));
        }
        out.push_str(remaining);
        Cow::Owned(out)
    }

    fn expando_char(&self) -> char {
        match self.0 {
            GrammarId::JavaScript | GrammarId::TypeScript | GrammarId::Tsx | GrammarId::Java => '$',
            // tree-sitter-gdscript restricts identifiers to ASCII `[a-zA-Z_][a-zA-Z0-9_]*`
            GrammarId::Gdscript => '_',
            // Valid identifier character across Rust, Python, Go, C, C++, Bash
            _ => 'µ',
        }
    }

    fn extract_meta_var(&self, source: &str) -> Option<MetaVariable> {
        let expando = self.expando_char();
        if let Some(mv) = extract_expando_meta_var(source, expando) {
            return Some(mv);
        }
        if self.0 == GrammarId::Php {
            // `$µVAR` / `$µµµARGS` (PHP variable_name / simple_parameter slots)
            if let Some(rest) = source.strip_prefix('$')
                && rest.starts_with(expando)
                && let Some(mv) = extract_expando_meta_var(rest, expando)
            {
                return Some(mv);
            }
            // Synthesized `{ µµµBODY; }` expression_statement or `class X { use µµµBODY; }`
            if let Some(inner) = source.strip_suffix(';') {
                let inner = inner.strip_prefix("use ").unwrap_or(inner);
                if let Some(mv @ (MetaVariable::MultiCapture(_) | MetaVariable::Multiple)) =
                    extract_expando_meta_var(inner, expando)
                {
                    return Some(mv);
                }
            }
        }
        None
    }

    fn kind_to_id(&self, kind: &str) -> u16 {
        self.get_ts_language().id_for_node_kind(kind, true)
    }

    fn field_to_id(&self, field: &str) -> Option<u16> {
        self.get_ts_language()
            .field_id_for_name(field)
            .map(|f| f.get())
    }

    fn build_pattern(&self, builder: &PatternBuilder) -> Result<Pattern, PatternError> {
        let lang = *self;
        if lang.0 == GrammarId::Php {
            return builder.build(build_php_pattern_doc);
        }
        builder.build(|src| {
            let tree =
                parse_tree(lang.0, src).ok_or_else(|| "failed to parse AST pattern".to_string())?;
            Ok(StrDoc {
                src: src.to_string(),
                lang,
                tree,
            })
        })
    }
}

impl LanguageExt for AstLang {
    fn get_ts_language(&self) -> TSLanguage {
        ts_language(self.0).expect("AstLang only constructed for supported grammars")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn php_pattern_keeps_escaped_unicode_and_non_ascii_function_names() {
        let lang = AstLang(GrammarId::Php);
        let pattern = r#"收费('\中文', "\€", $X)"#;
        assert_eq!(
            lang.pre_process_pattern(pattern),
            r#"收费('\中文', "\€", µX)"#
        );
    }

    fn fresh_parse_sexp(grammar: GrammarId, src: &str) -> String {
        let lang = ts_language(grammar).unwrap();
        let mut p = Parser::new();
        p.set_language(&lang).unwrap();
        p.parse(src, None).unwrap().root_node().to_sexp()
    }

    #[test]
    fn pooled_parse_tree_matches_fresh_parser_across_all_grammars_and_after_errors() {
        let cases = [
            (
                GrammarId::Rust,
                "fn broken( { {",
                "pub fn add(a: i32, b: i32) -> i32 { a + b }",
            ),
            (
                GrammarId::TypeScript,
                "function ( {",
                "export function greet(s: string): string { return s; }",
            ),
            (
                GrammarId::Tsx,
                "const x = <div",
                "export const App = () => <span>ok</span>;",
            ),
            (
                GrammarId::JavaScript,
                "function ( {",
                "export function run(x) { return x + 1; }",
            ),
            (
                GrammarId::Python,
                "def broken(:",
                "def calc(x):\n    return x * 2\n",
            ),
            (
                GrammarId::Go,
                "package main\nfunc (",
                "package main\nfunc Add(a int) int { return a }\n",
            ),
            (
                GrammarId::Java,
                "class {",
                "class Box { int get() { return 1; } }",
            ),
            (
                GrammarId::C,
                "int f( {",
                "int add(int a, int b) { return a + b; }",
            ),
            (
                GrammarId::Cpp,
                "namespace {",
                "namespace demo { int f(int x) { return x; } }",
            ),
            (GrammarId::Bash, "if [[", "run_task() {\n  echo ok\n}\n"),
            (
                GrammarId::Gdscript,
                "func broken(:",
                "extends Node\nfunc move(delta: float) -> void:\n\tposition.x += delta\n",
            ),
            (
                GrammarId::Php,
                "<?php function broken( {",
                "<?php\nnamespace App;\nclass Box { public function get(): int { return 1; } }\n",
            ),
        ];
        for (grammar, broken_src, valid_src) in cases {
            let _ = parse_tree(grammar, broken_src).unwrap();
            let pooled = parse_tree(grammar, valid_src)
                .unwrap()
                .root_node()
                .to_sexp();
            let fresh = fresh_parse_sexp(grammar, valid_src);
            assert_eq!(
                pooled, fresh,
                "sexp mismatch after error recovery for {grammar:?}"
            );
        }
    }

    #[test]
    fn gdscript_ast_grep_patterns_and_get_node_paths_coexist() {
        use ast_grep_core::AstGrep;

        let lang = AstLang::from_grammar(GrammarId::Gdscript).expect("gdscript AstLang");
        let src = r#"@tool
class_name Player
extends CharacterBody2D

signal health_changed(new_hp: int)
enum State { IDLE, RUN }
const Bullet = preload("res://bullet.tscn")
@export var speed: float = 300.0

func _init(p_name: String = "Hero") -> void:
	pass

func update_ui(hp: int) -> void:
	$Sprite2D.visible = true
	$UI/HealthBar.value = hp
"#;
        let doc = AstGrep::new(src, lang);

        let fn_pat = Pattern::try_new("func $NAME($$$ARGS) -> $RET:\n\t$$$BODY", lang).unwrap();
        assert!(
            doc.root().find(&fn_pat).is_some(),
            "should match typed GDScript func definition"
        );

        let call_ready_pat = Pattern::try_new("func _init($$$ARGS) -> void:\n\t$$$BODY", lang)
            .expect("_init literal underscore identifier must not collide with _ expando");
        assert!(
            doc.root().find(&call_ready_pat).is_some(),
            "should match _init constructor without treating _init as metavar"
        );

        let sprite_pat = Pattern::try_new("$Sprite2D.visible = $VAL", lang)
            .expect("$Sprite2D get_node + $VAL metavar should compile");
        assert!(
            doc.root().find(&sprite_pat).is_some(),
            "should match $Sprite2D.visible = true"
        );

        let path_pat = Pattern::try_new("$UI/HealthBar.value = $HP", lang)
            .expect("$UI/HealthBar node path + $HP metavar should compile");
        assert!(
            doc.root().find(&path_pat).is_some(),
            "should match $UI/HealthBar.value = hp"
        );
    }

    #[test]
    fn php_ast_grep_patterns_and_variables_coexist() {
        use ast_grep_core::AstGrep;

        let lang = AstLang::from_grammar(GrammarId::Php).expect("php AstLang");
        let src = r#"<?php
declare(strict_types=1);

namespace App\Http;

use App\Models\User;

class UserController extends BaseController
{
    public function store(User $user, int $retry = 1): bool
    {
        $id = $_POST['id'];
        $fresh = new User($id);
        $this->save($fresh);
        return $this->repo->save($user);
    }
}

function format_user(string $name): string
{
    return trim($name);
}
"#;
        let doc = AstGrep::new(src, lang);

        let method_pat = Pattern::try_new("public function $NAME($$$ARGS): bool { $$$BODY }", lang)
            .expect("PHP class method pattern should compile");
        assert!(
            doc.root().find(&method_pat).is_some(),
            "should match PHP public method declaration"
        );

        let fn_pat = Pattern::try_new("function $NAME($$$ARGS): string { $$$BODY }", lang)
            .expect("PHP function pattern should compile");
        assert!(
            doc.root().find(&fn_pat).is_some(),
            "should match PHP free function definition"
        );

        let obj_call_pat = Pattern::try_new("$OBJ->save($ARG)", lang)
            .expect("PHP $OBJ->save($ARG) pattern should compile");
        let obj_matches: Vec<_> = doc.root().find_all(&obj_call_pat).collect();
        assert_eq!(
            obj_matches.len(),
            2,
            "should match both `$this->save($fresh)` and `$this->repo->save($user)`"
        );

        let this_call_pat = Pattern::try_new("$this->save($ARG)", lang)
            .expect("PHP literal $this->save($ARG) pattern should compile");
        let this_matches: Vec<_> = doc.root().find_all(&this_call_pat).collect();
        assert_eq!(
            this_matches.len(),
            1,
            "literal `$this` must not act as metavar and only match `$this->save($fresh)`"
        );

        let superglobal_pat = Pattern::try_new("$_POST[$KEY]", lang)
            .expect("PHP superglobal $_POST[$KEY] pattern should compile");
        assert!(
            doc.root().find(&superglobal_pat).is_some(),
            "should preserve literal $_POST while capturing $KEY"
        );

        let new_pat = Pattern::try_new("new $CLS($$$ARGS)", lang)
            .expect("PHP new $CLS($$$ARGS) pattern should compile");
        assert!(
            doc.root().find(&new_pat).is_some(),
            "should match `new User($id)`"
        );

        let cls_pat = Pattern::try_new("class $NAME extends $BASE { $$$BODY }", lang)
            .expect("PHP class declaration with $$$BODY should compile");
        assert!(
            doc.root().find(&cls_pat).is_some(),
            "should match PHP class declaration"
        );

        let assign_pat =
            Pattern::try_new("$VAR = $VAL;", lang).expect("PHP assignment pattern should compile");
        assert!(
            doc.root().find(&assign_pat).is_some(),
            "should match PHP assignment statements"
        );
    }
}
