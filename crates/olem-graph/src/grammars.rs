use ast_grep_core::language::Language;
use ast_grep_core::matcher::PatternBuilder;
use ast_grep_core::tree_sitter::{LanguageExt, StrDoc, TSLanguage};
use ast_grep_core::{Pattern, PatternError};
use olem_proto::GrammarId;
use std::borrow::Cow;
use tree_sitter::{Parser, Tree};

/// Returns the tree-sitter Language for a GrammarId, if supported.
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
        GrammarId::PlainText => return None,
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
