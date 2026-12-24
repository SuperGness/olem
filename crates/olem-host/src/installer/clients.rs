//! One global configuration per product, regardless of how many editors use it.

use super::{GlobalHostPaths, mcp_config::ConfigFormat};
use anyhow::{Result, ensure};
use std::path::{Path, PathBuf};

mod detection;
pub use detection::{Installations, find_cli};
#[cfg(test)]
mod tests;

pub const PRODUCTS: [&str; 3] = ["codebuddy", "kimi", "qoder"];

#[derive(Clone, Debug)]
pub struct ClientSpec {
    pub product: &'static str,
    pub name: &'static str,
    pub installations: Installations,
    pub mcp: Option<PathBuf>,
    pub format: ConfigFormat,
    pub hooks: Option<PathBuf>,
    pub skill: Option<PathBuf>,
    pub note: Option<String>,
}

impl ClientSpec {
    pub fn detected(&self) -> bool {
        let installed = &self.installations;
        installed.application.is_some()
            || installed.cli.is_some()
            || !installed.vscode_manifests.is_empty()
            || !installed.jetbrains_jars.is_empty()
    }
}

pub fn catalog(paths: &GlobalHostPaths) -> Result<Vec<ClientSpec>> {
    // An explicitly isolated home must not inherit the user's KIMI_CODE_HOME.
    if olem_proto::user_home_dir().as_ref() != Some(&paths.home_dir) {
        return catalog_with(&paths.home_dir, &|_| None);
    }
    catalog_with(&paths.home_dir, &|key| {
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

fn catalog_with(home: &Path, env: &dyn Fn(&str) -> Option<PathBuf>) -> Result<Vec<ClientSpec>> {
    ensure!(home.is_absolute(), "请提供用户主目录的绝对路径");
    let installed = detection::probe(home, env)?;
    let cb = home.join(".codebuddy");
    let kimi = env("KIMI_CODE_HOME").unwrap_or_else(|| home.join(".kimi-code"));
    let kimi = kimi.is_absolute().then_some(kimi);
    let qoder = home.join(".qoder");
    let skill = |dir: &Path| dir.join("skills/olem/SKILL.md");
    Ok(vec![
        ClientSpec {
            product: "codebuddy",
            name: "CodeBuddy",
            installations: installed.codebuddy,
            mcp: Some(cb.join("mcp.json")),
            format: ConfigFormat::Jsonc,
            hooks: Some(cb.join("settings.json")),
            skill: Some(skill(&cb)),
            note: None,
        },
        ClientSpec {
            product: "kimi",
            name: "Kimi Code",
            installations: installed.kimi,
            mcp: kimi.as_ref().map(|dir| dir.join("mcp.json")),
            format: ConfigFormat::Json,
            hooks: kimi.as_ref().map(|dir| dir.join("config.toml")),
            skill: kimi.as_deref().map(skill),
            note: kimi
                .is_none()
                .then(|| "请将 KIMI_CODE_HOME 设为绝对路径。".into()),
        },
        ClientSpec {
            product: "qoder",
            name: "Qoder",
            installations: installed.qoder,
            mcp: Some(qoder.join("settings.json")),
            format: ConfigFormat::Json,
            hooks: Some(qoder.join("settings.json")),
            skill: Some(skill(&qoder)),
            note: None,
        },
    ])
}
