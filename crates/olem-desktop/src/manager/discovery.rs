use super::*;
use std::collections::HashSet;
use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub(super) fn search_dirs(paths: &GlobalHostPaths) -> Vec<PathBuf> {
    let home = &paths.home_dir;
    let mut dirs: Vec<_> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .collect();
    dirs.extend([
        paths.bin_install_dir.clone(),
        GlobalHostPaths::under_home(home).bin_install_dir,
        home.join(".cargo/bin"),
        home.join(".local/bin"),
        home.join(".npm-global/bin"),
        home.join(".volta/bin"),
    ]);
    #[cfg(unix)]
    {
        dirs.extend([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ]);
        if let Ok(versions) = fs::read_dir(home.join(".nvm/versions/node")) {
            dirs.extend(versions.flatten().map(|dir| dir.path().join("bin")));
        }
    }
    #[cfg(windows)]
    {
        dirs.extend([home.join("AppData/Roaming/npm"), home.join("scoop/shims")]);
        for (key, suffix) in [
            ("APPDATA", "npm"),
            ("LOCALAPPDATA", "olem/bin"),
            ("ProgramFiles", "nodejs"),
        ] {
            if let Some(dir) = std::env::var_os(key) {
                dirs.push(PathBuf::from(dir).join(suffix));
            }
        }
    }
    dirs
}

/// npm places the executable in a platform package, or under vendor after postinstall.
fn npm_candidates(dir: &Path) -> Vec<PathBuf> {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        os => os,
    };
    let abi = match os {
        "win32" => "-msvc",
        "linux" => "-gnu",
        _ => "",
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let mut roots = vec![dir.join("node_modules/@olemer/cli")];
    if let Some(parent) = dir.parent() {
        roots.push(parent.join("lib/node_modules/@olemer/cli"));
        roots.push(parent.join("@olemer/cli"));
        if parent.ends_with("@olemer/cli") {
            roots.push(parent.to_owned());
        }
    }
    let mut candidates = Vec::new();
    for root in roots.into_iter().filter(|root| root.is_dir()) {
        for platform in [arch, if arch == "x64" { "arm64" } else { "x64" }] {
            let package = format!("cli-{os}-{platform}{abi}/bin/{EXE}");
            candidates.push(root.join("node_modules/@olemer").join(&package));
            candidates.push(root.parent().unwrap().join(&package));
        }
        candidates.push(root.join("vendor").join(EXE));
    }
    candidates
}

fn native(path: &Path) -> Result<bool> {
    let mut header = [0; 4];
    File::open(path)?.read_exact(&mut header)?;
    Ok(match &header {
        b"\x7fELF" | [b'M', b'Z', _, _] => true,
        _ => matches!(
            u32::from_be_bytes(header),
            0xfeedfacf | 0xcffaedfe | 0xcafebabe | 0xcafebabf
        ),
    })
}

pub(super) fn resolve(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "请提供 Olem 可执行文件的绝对路径");
    let raw = if path.is_dir() {
        path.join(EXE)
    } else {
        path.to_owned()
    };
    let canonical = olem_proto::try_normalize_canon_path(&raw)
        .with_context(|| format!("找不到程序 {}", raw.display()))?;
    ensure!(canonical.is_file(), "{} 不是普通文件", raw.display());
    if native(&canonical)? {
        return Ok(canonical);
    }
    for dir in [canonical.parent(), raw.parent()].into_iter().flatten() {
        for binary in npm_candidates(dir) {
            if binary.is_file() && native(&binary)? {
                return Ok(olem_proto::try_normalize_canon_path(&binary)?);
            }
        }
    }
    bail!(
        "{} 是启动脚本或格式无效，请选择 Olem 原生可执行文件",
        raw.display()
    )
}

/// Keep a broken executable from blocking the manager indefinitely. Capture into private
/// files so full stdout/stderr pipes cannot deadlock the wait loop.
pub(super) fn run(cmd: &mut Command, seconds: u64) -> Result<Output> {
    use std::io::{Seek, SeekFrom};
    let scratch = olem_proto::TempDirGuard::new("olem-probe")?;
    let mut out = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(scratch.path().join("stdout"))?;
    let mut err = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(scratch.path().join("stderr"))?;
    olem_proto::configure_no_window_std(cmd, false);
    let out_clone = out.try_clone()?;
    let err_clone = match err.try_clone() {
        Ok(file) => file,
        Err(error) => {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            return Err(error).context("无法准备宿主探测输出文件");
        }
    };
    cmd.stdin(Stdio::null())
        .stdout(out_clone)
        .stderr(err_clone);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            return Err(error).with_context(|| {
                format!("无法运行 {}", Path::new(cmd.get_program()).display())
            });
        }
    };
    // Release Command-owned handles before the scratch directory is dropped on Windows.
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() >= Duration::from_secs(seconds) {
            let _ = child.kill();
            child.wait()?;
            bail!(
                "{} 运行超时，请检查程序",
                Path::new(cmd.get_program()).display()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let read_output = |file: &mut File| -> Result<Vec<u8>> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = vec![];
        file.take(4 * 1024 * 1024).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    Ok(Output {
        status,
        stdout: read_output(&mut out)?,
        stderr: read_output(&mut err)?,
    })
}

pub(super) fn probe(binary: &Path) -> Result<String> {
    let output = run(Command::new(binary).arg("--version"), 8)?;
    let text = std::str::from_utf8(&output.stdout)?.trim();
    let mut parts = text.split_whitespace();
    let (name, version, extra) = (parts.next(), parts.next(), parts.next());
    ensure!(
        output.status.success()
            && name.is_some_and(|s| s.eq_ignore_ascii_case("olem"))
            && extra.is_none(),
        "{} 未返回有效的 Olem 版本",
        binary.display()
    );
    version_id(version.context("Olem 未返回版本号")?)
}

pub(super) fn check_version(binary: &Path, version: &str) -> Result<()> {
    let actual = probe(binary)?;
    ensure!(
        actual == version,
        "{} 应为 v{version}，实际为 v{actual}",
        binary.display()
    );
    Ok(())
}

pub(super) fn program(raw: &Path) -> Result<Program> {
    let file = resolve(raw)?;
    let version = probe(&file)?;
    let origin = update::classify_install_origin(raw, &file);
    // 保留 Homebrew 的稳定链接，npm 脚本仍解析到平台包里的原生文件。
    let path = if raw.file_name().is_some_and(|s| s == EXE) && raw.is_symlink() && native(raw)? {
        raw.to_owned()
    } else {
        file
    };
    Ok(Program {
        version,
        path,
        source: origin.as_str().to_owned(),
    })
}

impl Manager {
    pub(super) fn discover(
        &self,
        hosts: &[Host],
        clients: &[Status],
        warnings: &mut Vec<String>,
    ) -> Vec<Program> {
        let mut found = Vec::new();
        let mut seen = HashSet::new();
        let managed = olem_proto::normalize_canon_path(&self.root);
        let mut visit = |raw: PathBuf| {
            if !raw.is_file() {
                return;
            }
            let result = resolve(&raw).and_then(|path| {
                if path.starts_with(&managed) || !seen.insert(path.clone()) {
                    return Ok(());
                }
                let program = program(&raw)?;
                if program.source != "npx" {
                    found.push(program);
                }
                Ok(())
            });
            if let Err(err) = result {
                warnings.push(format!("{} · {err:#}", raw.display()));
            }
        };
        for dir in self.search.iter().filter(|dir| dir.is_absolute()) {
            visit(dir.join(EXE));
            for path in npm_candidates(dir) {
                visit(path);
            }
        }
        let commands = hosts
            .iter()
            .filter(|h| h.configured && !h.read_only)
            .filter_map(|h| h.command.as_ref());
        let registered = clients
            .iter()
            .filter_map(|s| s.target.as_ref().map(|t| &t.binary));
        for path in commands.chain(registered) {
            if path.is_absolute()
                && !path.starts_with(&self.root)
                && path.file_name().is_some_and(|n| n == EXE)
            {
                visit(path.clone());
            }
        }
        found
    }
}
