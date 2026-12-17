use ast_grep_core::language::Language;
use ast_grep_core::matcher::PatternBuilder;
use ast_grep_core::tree_sitter::{LanguageExt, StrDoc, TSLanguage};
use ast_grep_core::{Pattern, PatternError};
use olem_proto::{GrammarId, Lock};
use std::borrow::Cow;
use std::cell::RefCell;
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
}
