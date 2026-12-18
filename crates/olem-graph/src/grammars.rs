use ast_grep_core::language::Language;
use ast_grep_core::matcher::PatternBuilder;
use ast_grep_core::meta_var::MetaVariable;
use ast_grep_core::source::{Doc, Edit, SgNode};
use ast_grep_core::tree_sitter::{LanguageExt, StrDoc, TSLanguage};
use ast_grep_core::{Pattern, PatternError, Position};
use olem_proto::{GrammarId, Lock};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::num::NonZeroU16;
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
    if let Some(home) = olem_proto::user_home_dir() {
        return Some(home.join(".cache").join("olem").join("grammars"));
    }
    None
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
    use std::ffi::CString;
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

    for base in lib_names {
        let cand = dir.join(format!("{base}.{ext}"));
        if !cand.is_file() {
            continue;
        }
        let Ok(path_c) = CString::new(cand.to_string_lossy().as_bytes()) else {
            continue;
        };
        // SAFETY: `path_c` and `sym_c` are valid NUL-terminated C strings; handle intentionally stays
        // resident for process lifetime so returned `TSLanguage` pointers remain valid.
        unsafe {
            let handle = libc::dlopen(path_c.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
            if handle.is_null() {
                continue;
            }
            let sym = libc::dlsym(handle, sym_c.as_ptr());
            if sym.is_null() {
                libc::dlclose(handle);
                continue;
            }
            let ctor: extern "C" fn() -> *const tree_sitter::ffi::TSLanguage =
                std::mem::transmute(sym);
            let raw = ctor();
            if raw.is_null() {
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
            libc::dlclose(handle);
        }
    }
    None
}

#[cfg(not(unix))]
fn try_load_dynamic_ts_language(_grammar: GrammarId) -> Option<TSLanguage> {
    None
}

fn cached_dynamic_language(grammar: GrammarId) -> Option<TSLanguage> {
    static CACHE: OnceLock<Lock<HashMap<GrammarId, Option<TSLanguage>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Lock::new(HashMap::new()));
    if let Some(cached) = cache.lock().get(&grammar) {
        return cached.clone();
    }
    let loaded = try_load_dynamic_ts_language(grammar);
    cache.lock().insert(grammar, loaded.clone());
    loaded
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
        GrammarId::CSharp
        | GrammarId::Kotlin
        | GrammarId::Swift
        | GrammarId::Ruby => return cached_dynamic_language(grammar),
        GrammarId::Vue
        | GrammarId::Svelte
        | GrammarId::Markdown
        | GrammarId::Json
        | GrammarId::Yaml
        | GrammarId::Toml
        | GrammarId::Sql
        | GrammarId::PlainText => return None,
    };
    Some(lang)
}

fn grammar_pool_slot(grammar: GrammarId) -> Option<usize> {
    match grammar {
        GrammarId::Rust => Some(0),
        GrammarId::TypeScript => Some(1),
        GrammarId::Tsx => Some(2),
        GrammarId::JavaScript => Some(3),
        GrammarId::Python => Some(4),
        GrammarId::Go => Some(5),
        GrammarId::Java => Some(6),
        GrammarId::C => Some(7),
        GrammarId::Cpp => Some(8),
        GrammarId::Bash => Some(9),
        GrammarId::CSharp => Some(10),
        GrammarId::Kotlin => Some(11),
        GrammarId::Swift => Some(12),
        GrammarId::Ruby => Some(13),
        GrammarId::Php => Some(14),
        GrammarId::Gdscript => Some(15),
        GrammarId::Vue
        | GrammarId::Svelte
        | GrammarId::Markdown
        | GrammarId::Json
        | GrammarId::Yaml
        | GrammarId::Toml
        | GrammarId::Sql
        | GrammarId::PlainText => None,
    }
}

const GRAMMAR_POOL_SLOTS: usize = 16;

thread_local! {
    static TLS_PARSER_POOL: RefCell<[Option<Parser>; GRAMMAR_POOL_SLOTS]> =
        RefCell::new(std::array::from_fn(|_| None));
}

/// Parses source text with the selected tree-sitter grammar, reusing a direct-indexed
/// thread-local `Parser` slot per `GrammarId` (avoiding `Parser::new()`, `set_language()`,
/// and `HashMap` hashing on every parse, with re-entrancy fallback).
pub fn parse_tree(grammar: GrammarId, source: &str) -> Option<Tree> {
    let slot = grammar_pool_slot(grammar)?;
    TLS_PARSER_POOL.with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            if let Some(parser) = pool[slot].as_mut() {
                let tree = parser.parse(source, None);
                if tree.is_none() {
                    parser.reset();
                }
                return tree;
            }
            let lang = ts_language(grammar)?;
            let mut parser = Parser::new();
            parser.set_language(&lang).ok()?;
            let tree = parser.parse(source, None);
            if tree.is_none() {
                parser.reset();
            }
            pool[slot] = Some(parser);
            return tree;
        }
        let lang = ts_language(grammar)?;
        let mut parser = Parser::new();
        parser.set_language(&lang).ok()?;
        parser.parse(source, None)
    })
}

/// Wrapper implementing `ast-grep-core` `Language` + `LanguageExt` for all built-in Olem grammars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstLang(pub GrammarId);

impl AstLang {
    pub fn from_grammar(grammar: GrammarId) -> Option<Self> {
        ts_language(grammar).map(|_| Self(grammar))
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

fn php_next_non_ws_slice(s: &str) -> &str {
    s.trim_start_matches([' ', '\t', '\r', '\n'])
}

fn php_prev_word(prefix: &str) -> Option<&str> {
    let trimmed = prefix.trim_end();
    let end = trimmed.len();
    let start = trimmed
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |idx| idx + 1);
    (start < end).then(|| &trimmed[start..end])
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
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push_str(&query[i..i + 2]);
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            let ch = query[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push_str(&query[i..i + 2]);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            let ch = query[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        match b {
            b'\'' => {
                in_single = true;
                out.push('\'');
                i += 1;
                continue;
            }
            b'"' => {
                in_double = true;
                out.push('"');
                i += 1;
                continue;
            }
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
                out.push('(');
                i += 1;
                continue;
            }
            b')' => {
                paren_stack.pop();
                out.push(')');
                i += 1;
                continue;
            }
            b'{' => {
                let ctx = if pending_type_header {
                    pending_type_header = false;
                    BraceCtx::TypeBody
                } else {
                    BraceCtx::Block
                };
                brace_stack.push(ctx);
                out.push('{');
                i += 1;
                continue;
            }
            b'}' => {
                brace_stack.pop();
                out.push('}');
                i += 1;
                continue;
            }
            b';' => {
                pending_type_header = false;
                out.push(';');
                i += 1;
                continue;
            }
            b'$' => {
                let start = i;
                while i < bytes.len() && bytes[i] == b'$' {
                    i += 1;
                }
                let dollars = i - start;
                let ident_start = i;
                if i < bytes.len() && (bytes[i].is_ascii_uppercase() || bytes[i] == b'_') {
                    let mut end = i + 1;
                    let mut all_meta_chars = true;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        if bytes[end].is_ascii_lowercase() {
                            all_meta_chars = false;
                        }
                        end += 1;
                    }
                    let ident = &query[ident_start..end];
                    let is_meta = (dollars == 1 || dollars == 3)
                        && all_meta_chars
                        && !(dollars == 1 && is_php_superglobal(ident));
                    if is_meta {
                        let after = php_next_non_ws_slice(&query[end..]);
                        let next_requires_var = after.starts_with("->")
                            || after.starts_with("?->")
                            || after.starts_with("++")
                            || after.starts_with("--")
                            || (after.starts_with('=')
                                && !after.starts_with("==")
                                && !after.starts_with("=>"))
                            || [
                                "+=", "-=", ".=", "*=", "/=", "%=", "??=", "&=", "|=", "^=",
                                "<<=", ">>=", "**=",
                            ]
                            .iter()
                            .any(|op| after.starts_with(op));
                        let paren_requires_var = match paren_stack.last().copied() {
                            Some(ParenCtx::Params) => true,
                            Some(ParenCtx::Foreach { after_as: true }) => true,
                            Some(ParenCtx::Catch) => {
                                after.starts_with(')') || after.starts_with(',')
                            }
                            _ => false,
                        };
                        let needs_dollar = next_requires_var || paren_requires_var;
                        let in_stmt_brace = dollars == 3
                            && !needs_dollar
                            && !after.starts_with(';')
                            && !after.starts_with(',')
                            && !after.starts_with(')')
                            && !after.starts_with(']')
                            && (after.starts_with('}')
                                || matches!(
                                    query[..start].trim_end().as_bytes().last(),
                                    Some(b'{' | b';')
                                ));
                        let in_type_body = in_stmt_brace
                            && brace_stack.last().copied() == Some(BraceCtx::TypeBody);
                        if in_type_body {
                            out.push_str("use ");
                        } else if needs_dollar {
                            out.push('$');
                        }
                        for _ in 0..dollars {
                            out.push(expando);
                        }
                        out.push_str(ident);
                        if in_stmt_brace {
                            out.push(';');
                        }
                        i = end;
                        continue;
                    }
                } else if dollars == 3 {
                    // Bare `$$$` multi-wildcard
                    let after = php_next_non_ws_slice(&query[i..]);
                    let paren_requires_var = matches!(
                        paren_stack.last().copied(),
                        Some(ParenCtx::Params) | Some(ParenCtx::Foreach { after_as: true })
                    );
                    let in_stmt_brace = !paren_requires_var
                        && !after.starts_with(';')
                        && !after.starts_with(',')
                        && !after.starts_with(')')
                        && !after.starts_with(']')
                        && (after.starts_with('}')
                            || matches!(
                                query[..start].trim_end().as_bytes().last(),
                                Some(b'{' | b';')
                            ));
                    let in_type_body = in_stmt_brace
                        && brace_stack.last().copied() == Some(BraceCtx::TypeBody);
                    if in_type_body {
                        out.push_str("use ");
                    } else if paren_requires_var {
                        out.push('$');
                    }
                    for _ in 0..3 {
                        out.push(expando);
                    }
                    if in_stmt_brace {
                        out.push(';');
                    }
                    continue;
                }
                for _ in 0..dollars {
                    out.push('$');
                }
                continue;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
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
            _ => {
                let ch = query[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    out
}

#[derive(Clone)]
struct PhpPatternDoc {
    inner: StrDoc<AstLang>,
    target_path: Vec<u32>,
}

#[derive(Clone, Copy)]
enum PhpPatternNode<'r> {
    SyntheticRoot(tree_sitter::Node<'r>),
    Real(tree_sitter::Node<'r>),
}

impl<'r> PhpPatternNode<'r> {
    #[inline]
    fn raw(&self) -> tree_sitter::Node<'r> {
        match *self {
            Self::SyntheticRoot(n) | Self::Real(n) => n,
        }
    }
}

impl<'r> SgNode<'r> for PhpPatternNode<'r> {
    fn parent(&self) -> Option<Self> {
        match *self {
            Self::SyntheticRoot(_) => None,
            Self::Real(n) => n.parent().map(Self::Real),
        }
    }

    fn children(&self) -> impl ExactSizeIterator<Item = Self> {
        let items: Vec<Self> = match *self {
            Self::SyntheticRoot(target) => vec![Self::Real(target)],
            Self::Real(n) => {
                let mut cursor = n.walk();
                n.children(&mut cursor).map(Self::Real).collect()
            }
        };
        items.into_iter()
    }

    fn kind(&self) -> Cow<'_, str> {
        match *self {
            Self::SyntheticRoot(_) => Cow::Borrowed("__olem_php_pattern_root"),
            Self::Real(n) => Cow::Borrowed(n.kind()),
        }
    }

    fn kind_id(&self) -> u16 {
        self.raw().kind_id()
    }

    fn node_id(&self) -> usize {
        match *self {
            Self::SyntheticRoot(_) => usize::MAX,
            Self::Real(n) => n.id(),
        }
    }

    fn range(&self) -> std::ops::Range<usize> {
        self.raw().byte_range()
    }

    fn start_pos(&self) -> Position {
        let p = self.raw().start_position();
        Position::new(p.row, p.column, self.raw().start_byte())
    }

    fn end_pos(&self) -> Position {
        let p = self.raw().end_position();
        Position::new(p.row, p.column, self.raw().end_byte())
    }

    fn is_named(&self) -> bool {
        match *self {
            Self::SyntheticRoot(_) => true,
            Self::Real(n) => n.is_named(),
        }
    }

    fn is_named_leaf(&self) -> bool {
        match *self {
            Self::SyntheticRoot(_) => false,
            Self::Real(n) => n.is_named() && n.named_child_count() == 0,
        }
    }

    fn is_leaf(&self) -> bool {
        match *self {
            Self::SyntheticRoot(_) => false,
            Self::Real(n) => n.child_count() == 0,
        }
    }

    fn is_missing(&self) -> bool {
        match *self {
            Self::SyntheticRoot(_) => false,
            Self::Real(n) => n.is_missing(),
        }
    }

    fn is_error(&self) -> bool {
        match *self {
            Self::SyntheticRoot(_) => false,
            Self::Real(n) => n.is_error(),
        }
    }

    fn is_extra(&self) -> bool {
        match *self {
            Self::SyntheticRoot(_) => false,
            Self::Real(n) => n.is_extra(),
        }
    }

    fn field(&self, name: &str) -> Option<Self> {
        match *self {
            Self::SyntheticRoot(_) => None,
            Self::Real(n) => n.child_by_field_name(name).map(Self::Real),
        }
    }

    fn field_children(&self, field_id: Option<u16>) -> impl Iterator<Item = Self> {
        let items: Vec<Self> = match (*self, field_id.and_then(NonZeroU16::new)) {
            (Self::Real(n), Some(fid)) => {
                let mut cursor = n.walk();
                n.children_by_field_id(fid, &mut cursor)
                    .map(Self::Real)
                    .collect()
            }
            _ => Vec::new(),
        };
        items.into_iter()
    }

    fn child_by_field_id(&self, field_id: u16) -> Option<Self> {
        match *self {
            Self::SyntheticRoot(_) => None,
            Self::Real(n) => n.child_by_field_id(field_id).map(Self::Real),
        }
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
        let mut cur = self.inner.tree.root_node();
        for &idx in &self.target_path {
            let Some(next) = cur.child(idx) else {
                break;
            };
            cur = next;
        }
        PhpPatternNode::SyntheticRoot(cur)
    }

    fn get_node_text<'a>(&'a self, node: &Self::Node<'a>) -> Cow<'a, str> {
        Cow::Borrowed(
            node.raw()
                .utf8_text(self.inner.src.as_bytes())
                .unwrap_or(""),
        )
    }
}

fn find_single_non_tag_child(root: tree_sitter::Node<'_>) -> Option<(u32, tree_sitter::Node<'_>)> {
    let mut found = None;
    for idx in 0..root.child_count() {
        let ch = root.child(idx)?;
        if matches!(ch.kind(), "php_tag" | "?>" | "comment") || !ch.is_named() {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some((idx, ch));
    }
    found
}

fn build_php_pattern_doc(lang: AstLang, src: &str) -> Result<PhpPatternDoc, String> {
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return Err("empty PHP AST pattern".to_string());
    }
    let has_tag = trimmed.starts_with("<?");

    // 1. Direct parse (prepending `<?php ` if user omitted opening tag).
    let direct_src = if has_tag {
        src.to_string()
    } else {
        format!("<?php {src}")
    };
    if let Some(tree) = parse_tree(GrammarId::Php, &direct_src) {
        let root = tree.root_node();
        if !root.has_error()
            && let Some((idx, _)) = find_single_non_tag_child(root)
        {
            return Ok(PhpPatternDoc {
                inner: StrDoc {
                    src: direct_src,
                    lang,
                    tree,
                },
                target_path: vec![idx],
            });
        }
    }

    if !has_tag {
        // 2. Expression snippet without trailing `;` (e.g. `$OBJ->save($ARG)` or `new $CLS($$$ARGS)`):
        // parse as `<?php {src};` and unwrap `expression_statement` to its inner expression so it
        // matches both standalone statements and nested sub-expressions.
        if !trimmed.ends_with(';') {
            let expr_src = format!("<?php {src};");
            if let Some(tree) = parse_tree(GrammarId::Php, &expr_src) {
                let root = tree.root_node();
                if !root.has_error()
                    && let Some((idx, stmt)) = find_single_non_tag_child(root)
                {
                    let mut path = vec![idx];
                    if stmt.kind() == "expression_statement" {
                        for cidx in 0..stmt.child_count() {
                            if let Some(ch) = stmt.child(cidx)
                                && ch.is_named()
                            {
                                path.push(cidx);
                                break;
                            }
                        }
                    }
                    return Ok(PhpPatternDoc {
                        inner: StrDoc {
                            src: expr_src,
                            lang,
                            tree,
                        },
                        target_path: path,
                    });
                }
            }
        }

        // 3. Class/trait/interface member snippet (e.g. `public function $NAME($$$ARGS) { $$$BODY }`).
        let member_src = format!("<?php class __OlemPat {{ {src} }}");
        if let Some(tree) = parse_tree(GrammarId::Php, &member_src) {
            let root = tree.root_node();
            if !root.has_error()
                && let Some((cls_idx, cls)) = find_single_non_tag_child(root)
                && cls.kind() == "class_declaration"
            {
                for b_idx in 0..cls.child_count() {
                    if let Some(body) = cls.child(b_idx)
                        && body.kind() == "declaration_list"
                    {
                        let mut member = None;
                        for m_idx in 0..body.child_count() {
                            if let Some(m) = body.child(m_idx)
                                && m.is_named()
                            {
                                if member.is_some() {
                                    member = None;
                                    break;
                                }
                                member = Some(m_idx);
                            }
                        }
                        if let Some(m_idx) = member {
                            return Ok(PhpPatternDoc {
                                inner: StrDoc {
                                    src: member_src,
                                    lang,
                                    tree,
                                },
                                target_path: vec![cls_idx, b_idx, m_idx],
                            });
                        }
                    }
                }
            }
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
    if count == 3 {
        if rest.is_empty() {
            return Some(MetaVariable::Multiple);
        }
        if rest.starts_with(|c: char| matches!(c, 'A'..='Z' | '_'))
            && rest
                .chars()
                .all(|c| matches!(c, 'A'..='Z' | '0'..='9' | '_'))
        {
            return Some(MetaVariable::MultiCapture(rest.to_string()));
        }
        return None;
    }
    let named = count == 1;
    if !rest.starts_with(|c: char| matches!(c, 'A'..='Z' | '_'))
        || !rest
            .chars()
            .all(|c| matches!(c, 'A'..='Z' | '0'..='9' | '_'))
    {
        return None;
    }
    if rest.starts_with('_') {
        Some(MetaVariable::Dropped(named))
    } else {
        Some(MetaVariable::Capture(rest.to_string(), named))
    }
}

impl Language for AstLang {
    fn pre_process_pattern<'q>(&self, query: &'q str) -> Cow<'q, str> {
        let expando = self.expando_char();
        if expando == '$' || !query.contains('$') {
            return Cow::Borrowed(query);
        }
        if self.0 == GrammarId::Php {
            return Cow::Owned(preprocess_php_pattern(query, expando));
        }
        // Replace `$IDENT` / `$$$IDENT` metavariables with expando char so non-JS parsers accept them.
        let mut out = String::with_capacity(query.len());
        let chars: Vec<char> = query.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '$' {
                // Count consecutive '$' (1 for single metavar, 3 for multi-metavar $$$)
                let start = i;
                while i < chars.len() && chars[i] == '$' {
                    i += 1;
                }
                let dollars = i - start;
                let followed_by_var = if self.0 == GrammarId::Gdscript {
                    if i < chars.len() && (chars[i].is_ascii_uppercase() || chars[i] == '_') {
                        let mut end = i + 1;
                        let mut all_meta_chars = true;
                        while end < chars.len()
                            && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                        {
                            if chars[end].is_ascii_lowercase() {
                                all_meta_chars = false;
                            }
                            end += 1;
                        }
                        all_meta_chars && chars.get(end) != Some(&'/')
                    } else {
                        false
                    }
                } else {
                    i < chars.len() && (chars[i].is_ascii_uppercase() || chars[i] == '_')
                };
                if followed_by_var && (dollars == 1 || dollars == 3) {
                    for _ in 0..dollars {
                        out.push(expando);
                    }
                } else {
                    for _ in 0..dollars {
                        out.push('$');
                    }
                }
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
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
            return builder.build(|src| build_php_pattern_doc(lang, src));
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

        let assign_pat = Pattern::try_new("$VAR = $VAL;", lang)
            .expect("PHP assignment pattern should compile");
        assert!(
            doc.root().find(&assign_pat).is_some(),
            "should match PHP assignment statements"
        );
    }
}
