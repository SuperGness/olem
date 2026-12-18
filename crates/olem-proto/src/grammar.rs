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
        matches!(
            self,
            Self::Rust
                | Self::TypeScript
                | Self::Tsx
                | Self::JavaScript
                | Self::Python
                | Self::Go
                | Self::Java
                | Self::C
                | Self::Cpp
                | Self::Bash
                | Self::Gdscript
                | Self::Vue
                | Self::Svelte
                | Self::CSharp
                | Self::Kotlin
                | Self::Swift
                | Self::Ruby
                | Self::Php
                | Self::Sql
        )
    }

    pub fn from_path(path: &Path) -> Self {
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            return Self::PlainText;
        };
        if ext.len() > 8 {
            return Self::PlainText;
        }
        let mut buf = [0u8; 8];
        buf[..ext.len()].copy_from_slice(ext.as_bytes());
        buf[..ext.len()].make_ascii_lowercase();
        match &buf[..ext.len()] {
            b"rs" => Self::Rust,
            b"ts" | b"mts" | b"cts" => Self::TypeScript,
            b"tsx" => Self::Tsx,
            b"js" | b"jsx" | b"mjs" | b"cjs" => Self::JavaScript,
            b"py" | b"pyi" => Self::Python,
            b"go" => Self::Go,
            b"java" => Self::Java,
            b"c" | b"h" => Self::C,
            b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" | b"hxx" => Self::Cpp,
            b"sh" | b"bash" | b"zsh" => Self::Bash,
            b"gd" => Self::Gdscript,
            b"vue" => Self::Vue,
            b"svelte" => Self::Svelte,
            b"cs" => Self::CSharp,
            b"kt" | b"kts" => Self::Kotlin,
            b"swift" => Self::Swift,
            b"rb" => Self::Ruby,
            b"php" | b"phtml" => Self::Php,
            b"md" | b"mdx" => Self::Markdown,
            b"json" | b"jsonc" => Self::Json,
            b"yml" | b"yaml" => Self::Yaml,
            b"toml" => Self::Toml,
            b"sql" => Self::Sql,
            _ => Self::PlainText,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 16 {
            return None;
        }
        let mut buf = [0u8; 16];
        buf[..name.len()].copy_from_slice(name.as_bytes());
        buf[..name.len()].make_ascii_lowercase();
        match &buf[..name.len()] {
            b"rust" | b"rs" => Some(Self::Rust),
            b"typescript" | b"ts" => Some(Self::TypeScript),
            b"tsx" => Some(Self::Tsx),
            b"javascript" | b"js" | b"jsx" => Some(Self::JavaScript),
            b"python" | b"py" => Some(Self::Python),
            b"go" | b"golang" => Some(Self::Go),
            b"java" => Some(Self::Java),
            b"c" => Some(Self::C),
            b"cpp" | b"c++" | b"cxx" => Some(Self::Cpp),
            b"bash" | b"sh" | b"shell" => Some(Self::Bash),
            b"gdscript" | b"gd" | b"godot" => Some(Self::Gdscript),
            b"vue" => Some(Self::Vue),
            b"svelte" => Some(Self::Svelte),
            b"csharp" | b"c#" | b"c_sharp" | b"cs" => Some(Self::CSharp),
            b"kotlin" | b"kt" => Some(Self::Kotlin),
            b"swift" => Some(Self::Swift),
            b"ruby" | b"rb" => Some(Self::Ruby),
            b"php" | b"phtml" => Some(Self::Php),
            b"markdown" | b"md" | b"mdx" => Some(Self::Markdown),
            b"json" | b"jsonc" => Some(Self::Json),
            b"yaml" | b"yml" => Some(Self::Yaml),
            b"toml" => Some(Self::Toml),
            b"sql" => Some(Self::Sql),
            _ => None,
        }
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
