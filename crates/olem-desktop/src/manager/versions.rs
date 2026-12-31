use super::*;
use crate::release_api::{RELEASES_PER_PAGE, Request as ReleaseRequest};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishedRelease {
    version: String,
    tag: String,
    targets: Vec<String>,
    #[serde(with = "chrono::serde::ts_seconds")]
    published_at: DateTime<Utc>,
    release_notes: String,
}

#[derive(Deserialize)]
struct ReleasePage {
    items: Vec<PublishedRelease>,
    total: usize,
    offset: usize,
    limit: usize,
}

impl PublishedRelease {
    fn for_platform(self, target: &str) -> Result<(SemVer, Release)> {
        let version = SemVer::parse(&self.version).context("发布服务返回的 CLI 版本号无效")?;
        ensure!(
            version.pre.is_none()
                && version.to_string() == self.version
                && version.tag() == self.tag,
            "发布服务返回的正式版版本号或标签无效"
        );
        ensure!(
            self.targets.iter().any(|t| t == target),
            "v{version} 没有适用于本机且包含校验文件的安装包"
        );
        let release = Release {
            version: self.version,
            prerelease: false,
            published_at: Some(self.published_at.to_rfc3339()),
            notes: Some(self.release_notes),
        };
        Ok((version, release))
    }
}

impl Release {
    pub fn lookup(version: &SemVer) -> Result<Self> {
        let raw = ReleaseRequest::CliVersion(version).get()?;
        Self::from_response(&raw, version, update::release_triple()?)
    }

    pub(super) fn from_response(raw: &[u8], version: &SemVer, target: &str) -> Result<Self> {
        let entry: PublishedRelease =
            serde_json::from_slice(raw).context("发布服务返回的 CLI 版本信息格式无效")?;
        let (actual, release) = entry.for_platform(target)?;
        ensure!(actual == *version, "发布服务返回的版本号与查询不符");
        Ok(release)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCatalog {
    pub entries: Vec<Release>,
    pub next_offset: Option<usize>,
}

impl Default for ReleaseCatalog {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            next_offset: Some(0),
        }
    }
}

impl ReleaseCatalog {
    pub fn latest_stable(&self) -> Option<&Release> {
        self.entries.iter().find(|r| !r.prerelease)
    }

    pub fn load(self, count: usize) -> Result<Self> {
        let target = update::release_triple()?;
        self.load_with(count, target, |offset| {
            ReleaseRequest::CliVersions { target, offset }.get()
        })
    }

    pub(super) fn load_with(
        self,
        count: usize,
        target: &str,
        fetch: impl Fn(usize) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let mut releases = BTreeMap::new();
        for entry in self.entries {
            releases.insert(SemVer::parse(&entry.version)?, entry);
        }
        let mut next_offset = self.next_offset;
        // 翻页期间可能有新版本发布。按版本号去重，按服务端返回的条数推进偏移量。
        for _ in 0..3 {
            let Some(offset) = next_offset else { break };
            if releases.len() >= count {
                break;
            }
            let raw = fetch(offset)
                .with_context(|| format!("无法读取 CLI 版本列表（offset={offset}）"))?;
            let page: ReleasePage =
                serde_json::from_slice(&raw).context("发布服务返回的 CLI 版本列表格式无效")?;
            ensure!(
                page.offset == offset
                    && page.limit == RELEASES_PER_PAGE
                    && page.items.len() <= page.limit,
                "发布服务返回的分页信息与查询不符"
            );
            let end = offset + page.items.len();
            next_offset = (end < page.total && end > offset).then_some(end);
            for entry in page.items {
                let (version, release) = entry.for_platform(target)?;
                releases.insert(version, release);
            }
        }
        Ok(Self {
            entries: releases.into_values().rev().collect(),
            next_offset,
        })
    }
}

impl Manager {
    pub fn preview_download(
        &self,
        version: &str,
        progress: impl FnMut(DownloadProgress),
    ) -> Result<Preview> {
        if let Some(hint) = self.configuration()?.update_hint {
            bail!("请通过原安装工具更新程序。{hint}");
        }
        let version = version_id(version)?;
        let tmp = olem_proto::TempDirGuard::new("olem-dl")?;
        let binary = tmp.path().join(EXE);
        let options = update::UpdateOptions {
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
        };
        let report = update::run_update_with_download(&options, |url, file, sha_url, sha| {
            download::release(url, file, sha_url, sha, progress)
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
        let path = olem_proto::normalize_canon_path(&program.path);
        if let Some(target) = Inventory::load(&self.paths)?
            .targets()
            .values()
            .find(|t| olem_proto::normalize_canon_path(&t.binary) == path)
        {
            bail!("{} 仍在使用此副本，请先切换入口或移除接入", target.name);
        }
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
        let trash = olem_proto::TempDirGuard::new_in(self.root.join("versions"), "olem-trash")?;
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
