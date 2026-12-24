use anyhow::{Context, Result, ensure};
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(PartialEq, Eq)]
struct FileContents {
    bytes: Vec<u8>,
    permissions: Permissions,
}

#[derive(PartialEq, Eq)]
struct Snapshot {
    contents: Option<FileContents>,
    symlink: Option<PathBuf>,
}

impl Snapshot {
    fn read(path: &Path) -> Result<Self> {
        Self::read_path(path).with_context(|| format!("failed to read {}", path.display()))
    }

    fn read_path(path: &Path) -> Result<Self> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    contents: None,
                    symlink: None,
                });
            }
            Err(err) => return Err(err.into()),
        };
        let (metadata, symlink) = if metadata.is_symlink() {
            let symlink = Some(fs::read_link(path)?);
            match fs::metadata(path) {
                Ok(metadata) => (metadata, symlink),
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Ok(Self {
                        contents: None,
                        symlink,
                    });
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            (metadata, None)
        };
        ensure!(metadata.is_file(), "expected a regular configuration file");
        let contents = Some(FileContents {
            bytes: fs::read(path)?,
            permissions: metadata.permissions(),
        });
        Ok(Self { contents, symlink })
    }
}

pub(crate) struct ConfigFile {
    pub(super) path: PathBuf,
    snapshot: Snapshot,
}

impl ConfigFile {
    pub(super) fn exists(&self) -> bool {
        self.snapshot.contents.is_some()
    }

    pub(crate) fn backup_path(&self) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".olem.bak");
        path.into()
    }

    pub(crate) fn read(path: PathBuf) -> Result<Self> {
        let snapshot = Snapshot::read(&path)?;
        Ok(Self { path, snapshot })
    }

    pub(crate) fn text(&self) -> Result<Option<&str>> {
        self.snapshot
            .contents
            .as_ref()
            .map(|contents| {
                std::str::from_utf8(&contents.bytes)
                    .with_context(|| format!("invalid UTF-8 in {}", self.path.display()))
            })
            .transpose()
    }
}

struct FileUpdate {
    file: ConfigFile,
    updated: Option<Vec<u8>>,
    permissions: Option<Permissions>,
}

impl FileUpdate {
    fn apply(&self, created_dirs: &mut Vec<PathBuf>) -> Result<Permissions> {
        let path = &self.file.path;
        create_parent(parent_dir(path), created_dirs)
            .with_context(|| format!("failed to create parent directory for {}", path.display()))?;
        let verify = || {
            ensure!(
                Snapshot::read(path)? == self.file.snapshot,
                "configuration at {} changed during installation",
                path.display(),
            );
            Ok(())
        };
        if let Some(updated) = &self.updated {
            replace_file(path, updated, self.permissions.as_ref(), verify)
        } else {
            verify()?;
            let permissions = fs::symlink_metadata(path)?.permissions();
            fs::remove_file(path)
                .with_context(|| format!("failed to remove {}", path.display()))?;
            Ok(permissions)
        }
    }

    fn rollback(&self, installed_permissions: Permissions) -> Result<()> {
        let path = &self.file.path;
        if Snapshot::read(path)? == self.file.snapshot {
            return Ok(());
        }
        let verify = || {
            let current = Snapshot::read(path)?;
            let Some(updated) = &self.updated else {
                ensure!(
                    current.contents.is_none() && current.symlink.is_none(),
                    "file {} recreated before rollback",
                    path.display()
                );
                return Ok(());
            };
            ensure!(
                current.symlink.is_none()
                    && current.contents.is_some_and(|contents| {
                        contents.bytes == *updated && contents.permissions == installed_permissions
                    }),
                "configuration at {} changed before rollback, preserved current state",
                path.display(),
            );
            Ok(())
        };
        match (&self.file.snapshot.symlink, &self.file.snapshot.contents) {
            (Some(link), _) => {
                let temp =
                    create_unique_temp(parent_dir(path), |temp| create_symlink(link, temp))?.0;
                finish_replace(path, &temp, Ok(()), verify)
            }
            (None, Some(contents)) => {
                replace_file(path, &contents.bytes, Some(&contents.permissions), verify)?;
                Ok(())
            }
            (None, None) => {
                verify()?;
                fs::remove_file(path)
                    .with_context(|| format!("failed to remove {}", path.display()))
            }
        }
    }
}

#[derive(Default)]
pub struct ConfigTransaction {
    updates: Vec<FileUpdate>,
}

impl ConfigTransaction {
    pub(super) fn replace_managed(&mut self, file: ConfigFile, content: Option<String>) {
        self.updates.push(FileUpdate {
            file,
            updated: content.map(String::into_bytes),
            permissions: None,
        });
    }
    pub(super) fn write(&mut self, file: ConfigFile, content: impl Into<Vec<u8>>) -> Result<()> {
        self.stage(file, Some(content.into()), None)
    }
    pub(super) fn delete(&mut self, file: ConfigFile) -> Result<()> {
        self.stage(file, None, None)
    }

    pub(crate) fn write_preserving_backup(
        &mut self,
        file: ConfigFile,
        updated: String,
    ) -> Result<PathBuf> {
        let mut path = file.backup_path();
        if path.try_exists()? || path.is_symlink() {
            let mut name = file.path.as_os_str().to_owned();
            name.push(format!(
                ".{}.olem.bak",
                olem_proto::next_unique_id("conflict")
            ));
            path = name.into();
        }
        let backup = ConfigFile::read(path.clone())?;
        ensure!(
            !backup.exists() && backup.snapshot.symlink.is_none(),
            "backup already exists at {}",
            path.display()
        );
        self.stage(file, Some(updated.into_bytes()), Some(backup))?;
        Ok(path)
    }

    fn stage(
        &mut self,
        file: ConfigFile,
        updated: Option<Vec<u8>>,
        backup: Option<ConfigFile>,
    ) -> Result<()> {
        let permissions = if let Some(original) = &file.snapshot.contents {
            let backup = match backup {
                Some(backup) => backup,
                None => ConfigFile::read(file.backup_path())?,
            };
            self.updates.push(FileUpdate {
                file: backup,
                updated: Some(original.bytes.clone()),
                permissions: Some(original.permissions.clone()),
            });
            Some(original.permissions.clone())
        } else {
            None
        };
        self.updates.push(FileUpdate {
            file,
            updated,
            permissions,
        });
        Ok(())
    }

    pub(super) fn commit(self, dry_run: bool) -> Result<()> {
        if dry_run {
            return Ok(());
        }
        self.commit_then(|| Ok(()))
    }

    /// Publish output prepared by another CLI version only if its input is still current.
    pub fn stage_checked(
        &mut self,
        path: &Path,
        expected: Option<&[u8]>,
        updated: Option<Vec<u8>>,
        backup: bool,
    ) -> Result<()> {
        let file = ConfigFile::read(path.to_owned())?;
        let original = file.snapshot.contents.as_ref();
        ensure!(
            original.map(|c| c.bytes.as_slice()) == expected,
            "configuration changed since preview: {}",
            path.display()
        );
        if updated.as_deref() == expected {
            return Ok(());
        }
        if backup {
            return self.stage(file, updated, None);
        }
        let permissions = original.map(|c| c.permissions.clone());
        self.updates.push(FileUpdate {
            file,
            updated,
            permissions,
        });
        Ok(())
    }

    /// Keep a private pre-adoption copy separate from the rolling .olem.bak.
    pub(super) fn stage_original(
        &mut self,
        source: &Path,
        bytes: &[u8],
        dest: &Path,
    ) -> Result<()> {
        let source = ConfigFile::read(source.to_owned())?;
        let contents = source
            .snapshot
            .contents
            .context("the adopted file disappeared")?;
        ensure!(
            contents.bytes == bytes,
            "{} changed since preview",
            source.path.display()
        );
        let file = ConfigFile::read(dest.to_owned())?;
        ensure!(
            !file.exists() && file.snapshot.symlink.is_none(),
            "backup already exists at {}",
            dest.display()
        );
        self.updates.push(FileUpdate {
            file,
            updated: Some(contents.bytes),
            permissions: Some(contents.permissions),
        });
        Ok(())
    }

    pub fn commit_then<T>(self, finish: impl FnOnce() -> Result<T>) -> Result<T> {
        let mut applied = Vec::new();
        let mut created_dirs = Vec::new();
        let result = self
            .updates
            .iter()
            .try_for_each(|update| {
                let permissions = update.apply(&mut created_dirs)?;
                applied.push((update, permissions));
                Ok::<_, anyhow::Error>(())
            })
            .and_then(|()| finish());
        let Err(cause) = result else {
            return result;
        };
        let mut failures = Vec::new();
        for (update, permissions) in applied.into_iter().rev() {
            if let Err(err) = update.rollback(permissions) {
                failures.push(format!("{}: {err:#}", update.file.path.display()));
            }
        }
        for directory in created_dirs.iter().rev() {
            match fs::remove_dir(directory) {
                Ok(()) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(err) => {
                    failures.push(format!("failed to remove {}: {err}", directory.display()))
                }
            }
        }
        if failures.is_empty() {
            Err(cause.context("configuration change failed, changes rolled back"))
        } else {
            Err(cause.context(format!(
                "configuration change failed, rollback incomplete: {}",
                failures.join(" | ")
            )))
        }
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn create_parent(path: &Path, created_dirs: &mut Vec<PathBuf>) -> Result<()> {
    match fs::metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_dir(), "{} is not a directory", path.display());
            return Ok(());
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    create_parent(parent_dir(path), created_dirs)?;
    match fs::create_dir(path) {
        Ok(()) => created_dirs.push(path.to_path_buf()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists && fs::metadata(path)?.is_dir() => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn create_unique_temp<T>(
    parent: &Path,
    mut create: impl FnMut(&Path) -> std::io::Result<T>,
) -> std::io::Result<(PathBuf, T)> {
    loop {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".olem-cfg-tmp-{}-{sequence}", std::process::id()));
        match create(&path) {
            Ok(value) => return Ok((path, value)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
}

fn replace_file(
    path: &Path,
    contents: &[u8],
    permissions: Option<&Permissions>,
    verify: impl FnOnce() -> Result<()>,
) -> Result<Permissions> {
    let (temp, mut file) = create_unique_temp(parent_dir(path), |temp| File::create_new(temp))
        .with_context(|| format!("failed to stage {}", path.display()))?;
    let staged = (|| -> std::io::Result<Permissions> {
        // Do not expose private configuration bytes under the creation mask
        // while staging either the replacement or the backup.
        if let Some(permissions) = permissions {
            file.set_permissions(permissions.clone())?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(file.metadata()?.permissions())
    })()
    .with_context(|| {
        format!(
            "failed to write staged configuration for {}",
            path.display()
        )
    });
    drop(file);
    finish_replace(path, &temp, staged, verify)
}

fn finish_replace<T>(
    path: &Path,
    temp: &Path,
    staged: Result<T>,
    verify: impl FnOnce() -> Result<()>,
) -> Result<T> {
    let result = staged.and_then(|value| {
        // Check the live file after staging to catch edits made while the replacement was written.
        verify()?;
        olem_proto::rename_with_windows_retry(temp, path)
            .with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(value)
    });
    result.map_err(
        |cause| match olem_proto::remove_file_with_windows_retry(temp) {
            Ok(()) => cause,
            Err(err) if err.kind() == ErrorKind::NotFound => cause,
            Err(err) => cause.context(format!(
                "failed to remove staged file {}: {err}",
                temp.display()
            )),
        },
    )
}

#[cfg(unix)]
use std::os::unix::fs::symlink as create_symlink;
#[cfg(windows)]
use std::os::windows::fs::symlink_file as create_symlink;
