//! Read Pi's MCP routing settings without loading extensions or changing other tools.
use super::ConfigFile;
use anyhow::{Context, Result};
use globset::GlobBuilder;
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub enum McpIssue {
    Adapter,
    BuiltinDisabled,
}

impl McpIssue {
    pub fn advice(&self) -> &'static str {
        match self {
            Self::Adapter => {
                "Detected pi-mcp-adapter. It may expose session-registered Olem tools only through the mcp proxy despite exposure=\"direct\". For direct tools, disable the adapter and enable Built-in MCP in `pi config` (`pi config --local` for one project), then start a new session."
            }
            Self::BuiltinDisabled => {
                "Pi's built-in MCP is disabled (-builtin:mcp). Without a replacement extension, Olem tools are unavailable. Enable Built-in MCP in `pi config` and start a new session."
            }
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Settings {
    extensions: Vec<String>,
    packages: Vec<Package>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Package {
    Source(String),
    Filtered {
        source: String,
        extensions: Option<Vec<String>>,
        autoload: Option<bool>,
    },
}

fn is_adapter(source: &str) -> bool {
    if let Some(npm) = source.strip_prefix("npm:") {
        return npm.split('@').next() == Some("pi-mcp-adapter");
    }
    let path = source.replace('\\', "/");
    let path = path.trim_end_matches('/');
    let dir = path
        .strip_suffix("/index.ts")
        .or_else(|| path.strip_suffix("/index.js"))
        .unwrap_or(path);
    let name = dir.rsplit('/').next().unwrap().split('@').next().unwrap();
    matches!(
        name,
        "pi-mcp-adapter" | "pi-mcp-adapter.git" | "pi-mcp-adapter.ts" | "pi-mcp-adapter.js"
    )
}

// Pi 的包过滤器先选择文件，再依次应用 !glob、+path、-path。
// 项目对内置扩展的覆盖和 autoload=false 的包过滤器按书写顺序生效。
fn selected<'a>(
    file: &str,
    entries: impl Iterator<Item = &'a str>,
    initial: bool,
    delta: bool,
) -> Result<bool> {
    #[cfg(windows)]
    let normalized_file = file.replace('\\', "/");
    #[cfg(windows)]
    let file = normalized_file
        .strip_prefix("./")
        .unwrap_or(&normalized_file);
    let mut enabled = initial;
    let mut priority = 0;
    for entry in entries {
        let (rank, pattern, include) = match entry.as_bytes().first() {
            Some(b'-') => (4, &entry[1..], false),
            Some(b'+') => (3, &entry[1..], true),
            Some(b'!') => (2, &entry[1..], false),
            _ => (1, entry, true),
        };
        #[cfg(windows)]
        let normalized_pattern = pattern.replace('\\', "/");
        #[cfg(windows)]
        let pattern = normalized_pattern.as_str();
        let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
        let matched = if rank >= 3 {
            pattern == file
        } else {
            let glob = GlobBuilder::new(pattern)
                .literal_separator(true)
                .build()?
                .compile_matcher();
            glob.is_match(file)
                || file
                    .rsplit_once('/')
                    .is_some_and(|(_, name)| glob.is_match(name))
        };
        if matched && (delta || rank >= priority) {
            enabled = include;
            priority = rank;
        }
    }
    Ok(enabled)
}

fn overrides(entries: &[String]) -> impl Iterator<Item = &str> {
    entries
        .iter()
        .map(String::as_str)
        .filter(|path| path.starts_with(['!', '+', '-']))
}

fn local_adapter(dir: &Path, entries: &[String]) -> Result<bool> {
    let paths = entries
        .iter()
        .map(String::as_str)
        .filter(|path| !path.starts_with(['!', '+', '-']) && is_adapter(path));
    // Pi also loads extensions dropped in its extensions directory without a settings entry.
    let discovered = [
        "extensions/pi-mcp-adapter.ts",
        "extensions/pi-mcp-adapter.js",
        "extensions/pi-mcp-adapter/index.ts",
        "extensions/pi-mcp-adapter/index.js",
    ]
    .into_iter()
    .filter(|path| dir.join(path).is_file());
    for path in paths.chain(discovered) {
        let path = path.strip_prefix("./").unwrap_or(path);
        if selected(path, overrides(entries), true, false)? {
            return Ok(true);
        }
    }
    Ok(false)
}

// A static mcp.json server takes precedence over the registration from olem.ts.
// The adapter honors direct exposure for that static configuration.
pub fn mcp_issue(
    agent_dir: &Path,
    project_dir: Option<&Path>,
    session_server: bool,
) -> Result<Option<McpIssue>> {
    let mut builtin = true;
    let mut package = false;
    let mut extension = false;
    for (dir, project) in
        std::iter::once((agent_dir, false)).chain(project_dir.map(|dir| (dir, true)))
    {
        let file = ConfigFile::read(dir.join("settings.json"))?;
        let settings: Settings = match file.text()? {
            Some(text) => serde_json::from_str(text.trim_start_matches('\u{feff}'))
                .with_context(|| format!("invalid Pi settings in {}", file.path.display()))?,
            None => Settings::default(),
        };
        builtin = selected(
            "builtin:mcp",
            overrides(&settings.extensions),
            builtin,
            project,
        )
        .with_context(|| format!("invalid extensions filter in {}", file.path.display()))?;
        extension |= local_adapter(dir, &settings.extensions)
            .with_context(|| format!("invalid extensions filter in {}", file.path.display()))?;
        for entry in settings.packages {
            match entry {
                Package::Source(source) if is_adapter(&source) => package = true,
                Package::Filtered {
                    source,
                    extensions,
                    autoload,
                } if is_adapter(&source) => {
                    let delta = autoload == Some(false);
                    let Some(filters) = extensions else {
                        if !delta {
                            package = true;
                        }
                        continue;
                    };
                    let initial = if delta {
                        package
                    } else {
                        !filters.is_empty()
                            && filters.iter().all(|p| p.starts_with(['!', '+', '-']))
                    };
                    package = selected(
                        "index.ts",
                        filters.iter().map(String::as_str),
                        initial,
                        delta,
                    )
                    .with_context(|| {
                        format!("invalid pi-mcp-adapter filter in {}", file.path.display())
                    })?;
                }
                _ => {}
            }
        }
    }
    Ok(if package || extension {
        session_server.then_some(McpIssue::Adapter)
    } else {
        (!builtin).then_some(McpIssue::BuiltinDisabled)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn local_extensions_respect_pi_filters_and_static_servers() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let adapter = dir.join("extensions/pi-mcp-adapter");
        fs::create_dir_all(&adapter)?;
        fs::write(adapter.join("index.ts"), "")?;
        let check = || mcp_issue(dir, None, true);
        assert_eq!(check()?, Some(McpIssue::Adapter));
        assert_eq!(mcp_issue(dir, None, false)?, None);
        let settings = dir.join("settings.json");
        fs::write(
            &settings,
            r#"{"extensions":["!extensions/**","-builtin:mcp"]}"#,
        )?;
        assert_eq!(check()?, Some(McpIssue::BuiltinDisabled));
        fs::write(
            &settings,
            r#"{"extensions":["!**/*.ts","+extensions/pi-mcp-adapter/index.ts"]}"#,
        )?;
        assert_eq!(check()?, Some(McpIssue::Adapter));
        fs::write(
            &settings,
            r#"{"extensions":["-extensions/pi-mcp-adapter/index.ts","./plugins/pi-mcp-adapter.js","-plugins/pi-mcp-adapter.js"],"packages":["npm:pi-mcp-adapter-extra","npm:pi-hashline"]}"#,
        )?;
        assert_eq!(check()?, None);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn local_adapter_filters_accept_windows_path_separators() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        fs::write(
            tmp.path().join("settings.json"),
            r#"{"extensions":[".\\extensions\\pi-mcp-adapter.ts","-extensions/pi-mcp-adapter.ts"]}"#,
        )?;
        assert_eq!(mcp_issue(tmp.path(), None, true)?, None);
        Ok(())
    }

    #[test]
    fn package_filters_follow_global_and_project_order() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let project = dir.join("project");
        fs::create_dir(&project)?;
        let check = || mcp_issue(dir, Some(&project), true);
        fs::write(
            dir.join("settings.json"),
            r#"{"extensions":["-builtin:mcp","+builtin:mcp"],"packages":[{"source":"npm:pi-mcp-adapter","extensions":["*.ts","!index.*"]}]}"#,
        )?;
        assert_eq!(check()?, Some(McpIssue::BuiltinDisabled));
        fs::write(
            project.join("settings.json"),
            r#"{"extensions":["-builtin:mcp","+builtin:mcp"],"packages":[{"source":"npm:pi-mcp-adapter","autoload":false,"extensions":["-index.ts","+index.ts"]}]}"#,
        )?;
        assert_eq!(check()?, Some(McpIssue::Adapter));
        fs::write(
            project.join("settings.json"),
            r#"{"extensions":["+builtin:mcp"],"packages":[{"source":"npm:pi-mcp-adapter","extensions":[]}]}"#,
        )?;
        assert_eq!(check()?, None);
        Ok(())
    }
}
