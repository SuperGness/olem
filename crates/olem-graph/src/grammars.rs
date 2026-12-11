use ast_grep_core::language::Language;
use ast_grep_core::matcher::PatternBuilder;
use ast_grep_core::tree_sitter::{LanguageExt, StrDoc, TSLanguage};
use ast_grep_core::{Pattern, PatternError};
use olem_proto::{GrammarId, Lock};
use std::borrow::Cow;
use std::collections::HashMap;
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
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return Some(PathBuf::from(home).join(".cache").join("olem").join("grammars"));
    }
    None
}

fn dynamic_grammar_spec(grammar: GrammarId) -> Option<(&'static [&'static str], &'static str)> {
    match grammar {
        GrammarId::CSharp => Some((&["tree-sitter-c_sharp", "tree-sitter-csharp"], "tree_sitter_c_sharp")),
        GrammarId::Kotlin => Some((&["tree-sitter-kotlin"], "tree_sitter_kotlin")),
        GrammarId::Swift => Some((&["tree-sitter-swift"], "tree_sitter_swift")),
        GrammarId::Ruby => Some((&["tree-sitter-ruby"], "tree_sitter_ruby")),
        GrammarId::Php => Some((&["tree-sitter-php"], "tree_sitter_php")),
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
    let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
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
        GrammarId::CSharp
        | GrammarId::Kotlin
        | GrammarId::Swift
        | GrammarId::Ruby
        | GrammarId::Php => return cached_dynamic_language(grammar),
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

/// Parses source text with the selected tree-sitter grammar.
pub fn parse_tree(grammar: GrammarId, source: &str) -> Option<Tree> {
    let lang = ts_language(grammar)?;
    let mut parser = Parser::new();
    parser.set_language(&lang).ok()?;
    parser.parse(source, None)
}

/// Wrapper implementing `ast-grep-core` `Language` + `LanguageExt` for all 10 Olem grammars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstLang(pub GrammarId);

impl AstLang {
    pub fn from_grammar(grammar: GrammarId) -> Option<Self> {
        ts_language(grammar).map(|_| Self(grammar))
    }
}

impl Language for AstLang {
    fn pre_process_pattern<'q>(&self, query: &'q str) -> Cow<'q, str> {
        let expando = self.expando_char();
        if expando == '$' || !query.contains('$') {
            return Cow::Borrowed(query);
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
                let followed_by_var =
                    i < chars.len() && (chars[i].is_ascii_uppercase() || chars[i] == '_');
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
            // Valid identifier character across Rust, Python, Go, C, C++, Bash
            _ => 'µ',
        }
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
        builder.build(|src| StrDoc::try_new(src, *self))
    }
}

impl LanguageExt for AstLang {
    fn get_ts_language(&self) -> TSLanguage {
        ts_language(self.0).expect("AstLang only constructed for supported grammars")
    }
}
