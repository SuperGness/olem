//! Installation detection shared by the updater, host setup and desktop.
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOrigin {
    Standalone,
    Homebrew,
    Npm,
    Npx,
    CargoDevBuild,
}

impl InstallOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Homebrew => "homebrew",
            Self::Npm => "npm",
            Self::Npx => "npx",
            Self::CargoDevBuild => "cargo_dev_build",
        }
    }

    pub fn upgrade_hint(self) -> Option<&'static str> {
        match self {
            Self::Standalone => None,
            Self::Homebrew => Some("brew upgrade olem && olem setup --yes"),
            Self::Npm => Some("npm install -g @olemer/cli@latest && olem setup --yes"),
            Self::Npx => Some("npx -y @olemer/cli@latest setup"),
            Self::CargoDevBuild => Some("cargo build --release -p olem-cli"),
        }
    }
}

/// Classifies how the target `olem` binary was installed by checking both raw and canonical paths.
pub fn classify_install_origin(raw_path: &Path, canonical_path: &Path) -> InstallOrigin {
    let check_one = |p: &Path| -> Option<InstallOrigin> {
        let norm = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if norm.contains("/cellar/") || norm.contains("/homebrew/") || norm.contains("/linuxbrew/")
        {
            return Some(InstallOrigin::Homebrew);
        }
        if norm.contains("/_npx/") || norm.contains("/npx-") || norm.contains("/npm-cache/") {
            return Some(InstallOrigin::Npx);
        }
        if norm.contains("/node_modules/") || norm.contains("/@olemer/") {
            return Some(InstallOrigin::Npm);
        }
        if norm.contains("/target/debug/") || norm.contains("/target/release/") {
            return Some(InstallOrigin::CargoDevBuild);
        }
        None
    };

    check_one(canonical_path)
        .or_else(|| check_one(raw_path))
        .unwrap_or(InstallOrigin::Standalone)
}

pub fn is_ephemeral_exec_path(exe: &Path) -> bool {
    let norm = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    [
        "_npx",
        "/npx-",
        "/npm-cache/",
        "/appdata/local/temp/",
        "/dlx/",
        "/bunx-",
    ]
    .iter()
    .any(|p| norm.contains(p))
        || norm.starts_with("/tmp/")
        || norm.starts_with("/private/tmp/")
}
