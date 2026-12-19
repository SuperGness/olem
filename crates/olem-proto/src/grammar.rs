use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrammarId {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Go,
    Java,
    C,
    Cpp,
    Bash,
    Gdscript,
    Vue,
    Svelte,
    CSharp,
    Kotlin,
    Swift,
    Ruby,
    Php,
    Markdown,
    Json,
    Yaml,
    Toml,
    Sql,
    PlainText,
}

impl GrammarId {
    /// Returns true for primary executable/schema code grammars prioritized in the L0 repo map.
    pub fn is_primary_code(&self) -> bool {
        !matches!(
            self,
            Self::Markdown | Self::Json | Self::Yaml | Self::Toml | Self::PlainText
        )
    }

    pub fn from_path(path: &Path) -> Self {
        path.extension()
            .and_then(|ext| ext.to_str())
            .and_then(|ext| Self::lookup(ext, true))
            .unwrap_or(Self::PlainText)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::lookup(name, false)
    }

    fn lookup(name: &str, extension: bool) -> Option<Self> {
        let mut buf = [0; 16];
        let key = buf.get_mut(..name.len())?;
        key.copy_from_slice(name.as_bytes());
        key.make_ascii_lowercase();
        // Keep extension-only forms and API aliases distinct, e.g. .h and c++.
        Some(match (&*key, extension) {
            (b"rs", _) | (b"rust", false) => Self::Rust,
            (b"ts", _) | (b"mts" | b"cts", true) | (b"typescript", false) => Self::TypeScript,
            (b"tsx", _) => Self::Tsx,
            (b"js" | b"jsx", _) | (b"mjs" | b"cjs", true) | (b"javascript", false) => {
                Self::JavaScript
            }
            (b"py", _) | (b"pyi", true) | (b"python", false) => Self::Python,
            (b"go", _) | (b"golang", false) => Self::Go,
            (b"java", _) => Self::Java,
            (b"c", _) | (b"h", true) => Self::C,
            (b"cpp" | b"cxx", _) | (b"cc" | b"hpp" | b"hh" | b"hxx", true) | (b"c++", false) => {
                Self::Cpp
            }
            (b"bash" | b"sh", _) | (b"zsh", true) | (b"shell", false) => Self::Bash,
            (b"gd", _) | (b"gdscript" | b"godot", false) => Self::Gdscript,
            (b"vue", _) => Self::Vue,
            (b"svelte", _) => Self::Svelte,
            (b"cs", _) | (b"csharp" | b"c#" | b"c_sharp", false) => Self::CSharp,
            (b"kt", _) | (b"kts", true) | (b"kotlin", false) => Self::Kotlin,
            (b"swift", _) => Self::Swift,
            (b"rb", _) | (b"ruby", false) => Self::Ruby,
            (b"php" | b"phtml", _) => Self::Php,
            (b"md" | b"mdx", _) | (b"markdown", false) => Self::Markdown,
            (b"json" | b"jsonc", _) => Self::Json,
            (b"yaml" | b"yml", _) => Self::Yaml,
            (b"toml", _) => Self::Toml,
            (b"sql", _) => Self::Sql,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Java => "java",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Bash => "bash",
            Self::Gdscript => "gdscript",
            Self::Vue => "vue",
            Self::Svelte => "svelte",
            Self::CSharp => "csharp",
            Self::Kotlin => "kotlin",
            Self::Swift => "swift",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::Markdown => "markdown",
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Toml => "toml",
            Self::Sql => "sql",
            Self::PlainText => "plain_text",
        }
    }
}
