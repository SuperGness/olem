use super::super::find_executable_in_path_in_var;
use anyhow::{Context, Result};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// 只记录本机安装位置。查询版本由桌面端在刷新时执行，配置预览不启动宿主。
#[derive(Clone, Debug, Default)]
pub struct Installations {
    pub application: Option<PathBuf>,
    pub cli: Option<PathBuf>,
    pub vscode_manifests: Vec<PathBuf>,
    pub jetbrains_jars: Vec<PathBuf>,
}

#[derive(Default)]
pub(super) struct Detected {
    pub codebuddy: Installations,
    pub kimi: Installations,
    pub qoder: Installations,
}

// IDE launchers can have the same command name as the standalone CLI.
fn is_cli(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !path
            .metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
        {
            return false;
        }
    }
    let Ok(real) = path.canonicalize() else {
        return false;
    };
    !real.ancestors().skip(1).take(2).any(|dir| {
        dir.ends_with("Contents/Resources/app/bin")
            || dir.join("resources/app/product.json").is_file()
    })
}

fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let read = match fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        other => other.with_context(|| format!("无法读取插件目录 {}", dir.display()))?,
    };
    read.map(|entry| Ok(entry?.path())).collect()
}

pub fn find_cli(product: &str, search: &std::ffi::OsStr) -> Option<PathBuf> {
    let names: &[&str] = match product {
        "kimi" => &["kimi"],
        "qoder" => &["qodercli", "qoder"],
        _ => return None,
    };
    names
        .iter()
        .find_map(|name| find_executable_in_path_in_var(search, name, is_cli))
}

fn vscode_extension(name: &str, id: &str) -> bool {
    name == id
        || name
            .strip_prefix(id)
            .and_then(|s| s.strip_prefix('-'))
            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
}

pub(super) fn probe(home: &Path, env: &dyn Fn(&str) -> Option<PathBuf>) -> Result<Detected> {
    let mut found = Detected::default();
    let mut dirs = vec![
        home.join(".local/bin"),
        home.join(".npm-global/bin"),
        home.join(".volta/bin"),
    ];
    if let Some(path) = env("PATH") {
        dirs.extend(std::env::split_paths(&path).filter(|dir| dir.is_absolute()));
    }
    #[cfg(target_os = "macos")]
    let jetbrains = {
        let mut apps = vec![home.join("Applications")];
        if env("HOME").as_deref() == Some(home) {
            apps.push(PathBuf::from("/Applications"));
            dirs.extend([
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
            ]);
        }
        for dir in apps {
            for (name, product) in [
                ("CodeBuddy", &mut found.codebuddy),
                ("Qoder", &mut found.qoder),
            ] {
                let bundle = dir.join(format!("{name}.app"));
                if product.application.is_none() && bundle.join("Contents/Info.plist").is_file() {
                    product.application = Some(bundle);
                }
            }
        }
        home.join("Library/Application Support/JetBrains")
    };
    #[cfg(windows)]
    let jetbrains = {
        let local = env("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData/Local"));
        let roaming = env("APPDATA").unwrap_or_else(|| home.join("AppData/Roaming"));
        dirs.extend([roaming.join("npm"), home.join("scoop/shims")]);
        for dir in [
            Some(local.join("Programs")),
            env("ProgramFiles"),
            env("ProgramFiles(x86)"),
        ]
        .into_iter()
        .flatten()
        .filter(|dir| dir.is_absolute())
        {
            for (name, product) in [
                ("CodeBuddy", &mut found.codebuddy),
                ("Qoder", &mut found.qoder),
            ] {
                let exe = dir.join(name).join(format!("{name}.exe"));
                if product.application.is_none() && exe.is_file() {
                    product.application = Some(exe);
                }
            }
        }
        roaming.join("JetBrains")
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let jetbrains = env("XDG_DATA_HOME")
        .filter(|dir| dir.is_absolute())
        .unwrap_or_else(|| home.join(".local/share"))
        .join("JetBrains");

    let search = std::env::join_paths(dirs).context("无法组合客户端命令的搜索路径")?;
    found.kimi.cli = find_cli("kimi", &search);
    found.qoder.cli = find_cli("qoder", &search);

    for root in [".vscode/extensions", ".vscode-insiders/extensions"] {
        for dir in entries(&home.join(root))? {
            let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let name = name.to_ascii_lowercase();
            let product = if vscode_extension(&name, "tencent-cloud.coding-copilot") {
                &mut found.codebuddy
            } else if vscode_extension(&name, "moonshot-ai.kimi-code") {
                &mut found.kimi
            } else {
                continue;
            };
            let manifest = dir.join("package.json");
            if manifest.is_file() {
                product.vscode_manifests.push(manifest);
            }
        }
    }
    for ide in entries(&jetbrains)?.into_iter().filter(|dir| dir.is_dir()) {
        let lib = ide.join("plugins/coding-copilot-jetbrains/lib");
        found.codebuddy.jetbrains_jars.extend(
            entries(&lib)?
                .into_iter()
                .filter(|jar| jar.extension().is_some_and(|ext| ext == "jar") && jar.is_file()),
        );
    }
    Ok(found)
}
