//! Windows 宿主的安装目录。只查询官方安装程序登记的位置，不启动应用。

use std::path::{Path, PathBuf};

struct Application {
    names: &'static [&'static str],
    products: &'static [&'static str],
}

fn application_spec(id: &str) -> Option<Application> {
    Some(match id {
        "agy" => Application {
            names: &["Antigravity", "Antigravity IDE"],
            products: &[
                "121a0be4-63bd-531e-acf8-fc3924c7e984",
                "{AA73B3E3-C6C8-45C8-B1DC-4AE56C751432}_is1",
                "{057BEF68-E891-4AD8-871C-3C9893C9F8A7}_is1",
            ],
        },
        "dsh" => Application {
            names: &["DeepSeek Harness"],
            products: &["1bf39983-50d0-5fe0-9ef4-cece76f67c5e"],
        },
        "codebuddy" => Application {
            // 新版沿用旧版的卸载项，中国版的标识以两个右花括号结尾。
            names: &[
                "CodeBuddy",
                "CodeBuddy CN",
                "WorkBuddy Code",
                "WorkBuddy Code CN",
            ],
            products: &[
                "{CC6B787D-37A0-49E8-AE24-8559A032BE0C}_is1",
                "{76543210-DCBA-9876-5432-10FEDCBA9876}}_is1",
                "{D77B7E06-80BA-4137-BCF4-654B95CCEBC5}_is1",
                "{98765432-FEDC-BA98-7654-3210FEDCBA98}}_is1",
            ],
        },
        "qoder" => Application {
            names: &["Qoder", "Qoder CN", "Qoder IDE", "Qoder CN IDE"],
            products: &[
                "14d8c5cd-3d3a-5fb8-8746-849118a754ce",
                "f160a86b-5726-553b-9fff-d78743c4373f",
                "{943D6004-554E-4B49-A1D5-52F999A1B3C9}_is1",
                "{1E3C56D8-2ED2-406D-ABCF-423258E2D1AB}_is1",
                "{5D8EA147-6C69-472E-B958-C37C7EFE95A2}_is1",
                "{BC6ADD90-08CA-4DB6-BA20-880304768E9F}_is1",
            ],
        },
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hive {
    User,
    Machine,
}

#[cfg(windows)]
fn registry_path_from_units(units: &[u16]) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    PathBuf::from(OsString::from_wide(&units[..end]))
}

#[cfg(windows)]
fn registry_path(hive: Hive, key: &str, value: &str) -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    };

    let hive = match hive {
        Hive::User => HKEY_CURRENT_USER,
        Hive::Machine => HKEY_LOCAL_MACHINE,
    };
    let key: Vec<u16> = key.encode_utf16().chain([0]).collect();
    let value: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let mut path = vec![0u16; 32_768];
    let mut bytes = size_of_val(path.as_slice()) as u32;
    // 两个参数均以空字符结尾，缓冲区大小按字节传入。系统会展开 REG_EXPAND_SZ。
    let status = unsafe {
        RegGetValueW(
            hive,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            path.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    (status == ERROR_SUCCESS).then(|| registry_path_from_units(&path[..bytes as usize / 2]))
}

impl Application {
    fn find(
        &self,
        roots: &[PathBuf],
        mut location: impl FnMut(Hive, &str) -> Option<PathBuf>,
    ) -> Option<PathBuf> {
        for hive in [Hive::User, Hive::Machine] {
            for id in self.products {
                // Inno Setup 写入卸载项，electron-builder 在 Software 下单独登记安装目录。
                let key = if id.ends_with("_is1") {
                    format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{id}")
                } else {
                    format!(r"Software\{id}")
                };
                if let Some(dir) = location(hive, &key).filter(|dir| dir.is_absolute())
                    && let Some(exe) = self
                        .names
                        .iter()
                        .map(|name| dir.join(format!("{name}.exe")))
                        .find(|exe| exe.is_file())
                {
                    return Some(exe);
                }
            }
        }
        roots
            .iter()
            .flat_map(|dir| {
                self.names
                    .iter()
                    .map(move |name| dir.join(name).join(format!("{name}.exe")))
            })
            .find(|exe| exe.is_file())
    }
}

#[cfg(windows)]
fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|value| PathBuf::from(value.trim_matches('"')))
        .filter(|dir| dir.is_absolute())
}

#[cfg(windows)]
pub fn application(home: &Path, id: &str) -> Option<PathBuf> {
    let app = application_spec(id)?;
    // 隔离的主目录只检查自己的文件，不读取当前用户的安装记录。
    if olem_proto::user_home_dir().as_deref() != Some(home) {
        return app.find(&[home.join("AppData/Local/Programs")], |_, _| None);
    }
    let local = env_path("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData/Local"));
    let mut roots = vec![local.join("Programs")];
    roots.extend(
        ["ProgramFiles", "ProgramFiles(x86)"]
            .into_iter()
            .filter_map(env_path),
    );
    app.find(&roots, |hive, key| {
        registry_path(hive, key, "InstallLocation")
    })
}

fn install_dirs(home: &Path, id: &str, env: &dyn Fn(&str) -> Option<PathBuf>) -> Vec<PathBuf> {
    let local = || env("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData/Local"));
    let mut dirs = Vec::new();
    match id {
        "agy" => dirs.push(local().join("agy/bin")),
        "codex" => {
            dirs.extend(env("CODEX_INSTALL_DIR"));
            dirs.push(local().join("Programs/OpenAI/Codex/bin"));
            let data = env("CODEX_HOME").unwrap_or_else(|| home.join(".codex"));
            dirs.push(data.join("packages/standalone/current/bin"));
        }
        "pi" => {
            dirs.extend(env("PI_MANAGED_BIN_DIR"));
            dirs.extend(env("PI_NPM_INSTALL_PREFIX"));
            if let Some(root) = env("PI_MANAGED_INSTALL_ROOT")
                && let Some(agent) = root.parent()
            {
                dirs.push(agent.join("bin"));
            }
            let agent = env("PI_CODING_AGENT_DIR").unwrap_or_else(|| home.join(".pi/agent"));
            dirs.push(agent.join("bin"));
        }
        "kimi" => {
            let root = env("KIMI_INSTALL_DIR").unwrap_or_else(|| home.join(".kimi-code"));
            dirs.push(root.join("bin"));
        }
        _ => {}
    }
    dirs.extend(env("NPM_CONFIG_PREFIX"));
    let roaming = env("APPDATA").unwrap_or_else(|| home.join("AppData/Roaming"));
    dirs.push(roaming.join("npm"));
    dirs.push(home.join(".local/bin"));
    dirs.push(home.join("scoop/shims"));
    dirs.retain(|dir| dir.is_absolute());
    dirs
}

#[cfg(windows)]
pub fn command_dirs(home: &Path, id: &str) -> Vec<PathBuf> {
    if olem_proto::user_home_dir().as_deref() != Some(home) {
        return install_dirs(home, id, &|_| None);
    }
    let mut dirs = install_dirs(home, id, &env_path);
    // 已经打开的终端和桌面端不会自动继承安装程序刚更新的 PATH。
    for (hive, key) in [
        (Hive::User, "Environment"),
        (
            Hive::Machine,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
    ] {
        if let Some(path) = registry_path(hive, key, "Path") {
            dirs.extend(std::env::split_paths(&path).filter(|dir| dir.is_absolute()));
        }
    }
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(windows)]
    #[test]
    fn registry_paths_stop_at_the_first_nul() {
        let mut units = "C:\\Program Files\\Olem".encode_utf16().collect::<Vec<_>>();
        units.extend([
            0, 'i' as u16, 'g' as u16, 'n' as u16, 'o' as u16, 'r' as u16, 'e' as u16,
        ]);
        assert_eq!(
            registry_path_from_units(&units),
            PathBuf::from(r"C:\Program Files\Olem")
        );
    }

    #[cfg(windows)]
    #[test]
    fn reads_windows_registry_paths_without_modifying_them() {
        let root = registry_path(
            Hive::Machine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "SystemRoot",
        )
        .unwrap();
        assert!(root.join("System32/cmd.exe").is_file());
    }

    #[test]
    fn cli_install_paths_are_product_specific_and_distinct_from_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let custom = home.join("开发工具/CLI Programs");
        for (id, variable, bin) in [
            ("codex", "CODEX_INSTALL_DIR", custom.clone()),
            ("pi", "PI_MANAGED_BIN_DIR", custom.clone()),
            ("pi", "PI_NPM_INSTALL_PREFIX", custom.clone()),
            ("pi", "PI_CODING_AGENT_DIR", custom.join("bin")),
            ("kimi", "KIMI_INSTALL_DIR", custom.join("bin")),
            ("claude", "NPM_CONFIG_PREFIX", custom.clone()),
        ] {
            let env = |name: &str| (name == variable).then(|| custom.clone());
            assert!(install_dirs(home, id, &env).contains(&bin));
            if variable != "NPM_CONFIG_PREFIX" {
                assert!(!install_dirs(home, "claude", &env).contains(&bin));
            }
        }
        let env = |name: &str| (name == "KIMI_CODE_HOME").then(|| custom.clone());
        assert_eq!(
            install_dirs(home, "kimi", &env)[0],
            home.join(".kimi-code/bin")
        );
    }

    #[test]
    fn custom_installs_use_their_own_keys_and_ignore_stale_records() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("Programs");
        let custom = temp.path().join("开发工具/My IDE");
        fs::create_dir_all(&custom)?;
        for (id, hive, key, names) in [
            (
                "agy",
                Hive::User,
                r"Software\121a0be4-63bd-531e-acf8-fc3924c7e984",
                &["Antigravity"][..],
            ),
            (
                "dsh",
                Hive::User,
                r"Software\1bf39983-50d0-5fe0-9ef4-cece76f67c5e",
                &["DeepSeek Harness"],
            ),
            (
                "qoder",
                Hive::Machine,
                r"Software\f160a86b-5726-553b-9fff-d78743c4373f",
                &["Qoder CN"],
            ),
            (
                "qoder",
                Hive::User,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{943D6004-554E-4B49-A1D5-52F999A1B3C9}_is1",
                &["Qoder IDE"],
            ),
            (
                "codebuddy",
                Hive::Machine,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{98765432-FEDC-BA98-7654-3210FEDCBA98}}_is1",
                &[
                    "CodeBuddy CN",
                    "CodeBuddy",
                    "WorkBuddy Code CN",
                    "WorkBuddy Code",
                ],
            ),
        ] {
            let spec = application_spec(id).unwrap();
            let probe = || {
                spec.find(std::slice::from_ref(&root), |h, k| {
                    (h == hive && k == key).then(|| custom.clone())
                })
            };
            for name in names {
                let exe = custom.join(format!("{name}.exe"));
                fs::write(&exe, [])?;
                assert_eq!(probe().as_ref(), Some(&exe));
                fs::remove_file(exe)?;
                assert_eq!(probe(), None);
            }
        }
        let default = root.join("CodeBuddy CN/CodeBuddy CN.exe");
        fs::create_dir_all(default.parent().unwrap())?;
        fs::write(&default, [])?;
        let app = application_spec("codebuddy").unwrap();
        assert_eq!(
            app.find(&[root], |_, _| Some(custom.clone())),
            Some(default)
        );
        Ok(())
    }
}
