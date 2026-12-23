use super::*;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Asset {
    name: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
    assets: Vec<Asset>,
}

pub(super) fn catalog(
    triple: &str,
    fetch: impl Fn(usize) -> Result<Vec<u8>>,
) -> Result<Vec<Release>> {
    let mut releases = BTreeMap::new();
    let ext = if triple.contains("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    for number in 1.. {
        let response =
            fetch(number).with_context(|| format!("无法读取 GitHub Releases 第 {number} 页"))?;
        let page: Vec<GitHubRelease> =
            serde_json::from_slice(&response).context("GitHub 返回的版本列表格式无效")?;
        let last = page.len() < 100;
        for entry in page {
            let Ok(version) = SemVer::parse(&entry.tag_name) else {
                continue;
            };
            if entry.draft || version.tag() != entry.tag_name {
                continue;
            }
            let archive = format!("olem-{}-{triple}.{ext}", entry.tag_name);
            let digest = format!("{archive}.sha256");
            if entry.assets.iter().any(|a| a.name == archive)
                && entry.assets.iter().any(|a| a.name == digest)
            {
                let release = Release {
                    version: version.to_string(),
                    prerelease: entry.prerelease || version.pre.is_some(),
                    published_at: entry.published_at,
                };
                releases.insert(version, release);
            }
        }
        if last {
            break;
        }
    }
    Ok(releases.into_values().rev().collect())
}

impl Manager {
    pub fn releases(&self) -> Result<Vec<Release>> {
        catalog(update::release_triple()?, update::official_releases_page)
    }

    pub fn check_update(&self) -> Result<Option<Release>> {
        let active = self
            .configuration()?
            .active
            .as_deref()
            .map(SemVer::parse)
            .transpose()?;
        for release in self.releases()? {
            let version = SemVer::parse(&release.version)?;
            if !release.prerelease && active.as_ref().is_none_or(|current| &version > current) {
                return Ok(Some(release));
            }
        }
        Ok(None)
    }

    pub fn preview_download(&self, version: &str) -> Result<Preview> {
        if let Some(hint) = self.configuration()?.update_hint {
            bail!("请通过原安装工具更新程序。{hint}");
        }
        let version = version_id(version)?;
        let tmp = tempfile::tempdir()?;
        let binary = tmp.path().join(EXE);
        let report = update::run_update(&update::UpdateOptions {
            repo: update::DEFAULT_REPO.into(),
            version: version.clone(),
            binary: Some(binary.clone()),
            from_archive: None,
            sha256_file: None,
            check_only: false,
            force: true,
            no_refresh: true,
            mode_override: None,
            dry_run: false,
            json: true,
        })
        .with_context(|| format!("下载或校验 Olem v{version} 失败"))?;
        ensure!(
            report.sha256.is_some() && report.target_version.as_deref() == Some(&version),
            "版本或 SHA-256 校验不完整"
        );
        discovery::check_version(&binary, &version)?;
        self.preview_replacement(version, binary, Some(tmp))
    }

    pub(super) fn program(&self, version: &str) -> Result<Program> {
        let path = self.stored(version)?;
        let dir = path.parent().unwrap();
        ensure!(
            !dir.is_symlink() && !path.is_symlink() && path.is_file(),
            "未找到托管程序 {}",
            path.display()
        );
        let source = fs::read_to_string(dir.join("source"))
            .with_context(|| format!("无法读取 v{version} 的来源"))?;
        Ok(Program {
            version: version.to_owned(),
            path,
            source,
        })
    }

    pub(super) fn installed(&self, warnings: &mut Vec<String>) -> Result<Vec<Program>> {
        let dir = self.root.join("versions");
        if !dir.try_exists()? {
            return Ok(Vec::new());
        }
        let mut versions = BTreeMap::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(version) = SemVer::parse(name) else {
                continue;
            };
            if version.to_string() != name {
                continue;
            }
            match self.program(name) {
                Ok(program) => {
                    versions.insert(version, program);
                }
                Err(err) => warnings.push(format!("{err:#}")),
            }
        }
        Ok(versions.into_values().rev().collect())
    }

    pub fn remove(&self, version: &str) -> Result<()> {
        let version = version_id(version)?;
        let _lock = self.lock()?;
        let mut selection = self.selection()?;
        let program = self.program(&version)?;
        let current = selection.entry.clone().unwrap_or_else(|| self.binary());
        ensure!(
            olem_proto::normalize_canon_path(&current)
                != olem_proto::normalize_canon_path(&program.path),
            "此文件正在使用，请先切换入口"
        );
        let dir = program.path.parent().unwrap();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_file()
                    && (entry.file_name() == EXE || entry.file_name() == "source"),
                "{} 中有其他文件，已取消删除",
                dir.display()
            );
        }
        let mut tx = ConfigTransaction::default();
        if selection.previous.as_ref() == Some(&version) {
            selection.previous = None;
            self.stage_selection(&mut tx, &selection)?;
        }
        let trash = tempfile::tempdir_in(self.root.join("versions"))?;
        tx.commit_then(|| {
            fs::rename(dir, trash.path().join("removed"))
                .context("无法删除版本，请先关闭正在使用它的进程")?;
            Ok(())
        })?;
        trash
            .close()
            .context("已从版本列表移除，但未能清理相关文件")
    }

    pub(super) fn stage_selection(
        &self,
        tx: &mut ConfigTransaction,
        selection: &Selection,
    ) -> Result<()> {
        let path = self.root.join("selection.json");
        tx.stage_checked(
            &path,
            read(&path)?.as_deref(),
            Some(serde_json::to_vec_pretty(selection)?),
            false,
        )
    }
}
