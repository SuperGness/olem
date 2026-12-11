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
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase());
        match ext.as_deref() {
            Some("rs") => Self::Rust,
            Some("ts" | "mts" | "cts") => Self::TypeScript,
            Some("tsx") => Self::Tsx,
            Some("js" | "jsx" | "mjs" | "cjs") => Self::JavaScript,
            Some("py" | "pyi") => Self::Python,
            Some("go") => Self::Go,
            Some("java") => Self::Java,
            Some("c" | "h") => Self::C,
            Some("cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx") => Self::Cpp,
            Some("sh" | "bash" | "zsh") => Self::Bash,
            Some("vue") => Self::Vue,
            Some("svelte") => Self::Svelte,
            Some("cs") => Self::CSharp,
            Some("kt" | "kts") => Self::Kotlin,
            Some("swift") => Self::Swift,
            Some("rb") => Self::Ruby,
            Some("php") => Self::Php,
            Some("md" | "mdx") => Self::Markdown,
            Some("json" | "jsonc") => Self::Json,
            Some("yml" | "yaml") => Self::Yaml,
            Some("toml") => Self::Toml,
            Some("sql") => Self::Sql,
            _ => Self::PlainText,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "typescript" | "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "javascript" | "js" | "jsx" => Some(Self::JavaScript),
            "python" | "py" => Some(Self::Python),
            "go" | "golang" => Some(Self::Go),
            "java" => Some(Self::Java),
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" => Some(Self::Cpp),
            "bash" | "sh" | "shell" => Some(Self::Bash),
            "vue" => Some(Self::Vue),
            "svelte" => Some(Self::Svelte),
            "csharp" | "c#" | "c_sharp" | "cs" => Some(Self::CSharp),
            "kotlin" | "kt" => Some(Self::Kotlin),
            "swift" => Some(Self::Swift),
            "ruby" | "rb" => Some(Self::Ruby),
            "php" => Some(Self::Php),
            "markdown" | "md" | "mdx" => Some(Self::Markdown),
            "json" | "jsonc" => Some(Self::Json),
            "yaml" | "yml" => Some(Self::Yaml),
            "toml" => Some(Self::Toml),
            "sql" => Some(Self::Sql),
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
