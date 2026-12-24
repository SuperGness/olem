use super::{SnapshotFile, is_sensitive_git_path, normalize_path};
use crate::svn::{self, WorkingCopy};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
pub(super) struct Tree {
    wc: WorkingCopy,
    pub revision: u64,
}

#[derive(Deserialize)]
struct Info {
    #[serde(default, rename = "entry")]
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "@kind")]
    kind: String,
    #[serde(rename = "@size")]
    size: Option<u64>,
    url: String,
    #[serde(rename = "relative-url")]
    relative_url: String,
}

#[derive(Deserialize)]
struct Properties {
    #[serde(default, rename = "target")]
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    #[serde(rename = "@path")]
    path: String,
}

// Keep each command below platform argument limits without starting a process per file.
fn batches<T>(
    items: &[T],
    target: impl Fn(&T) -> String,
    mut run: impl FnMut(&[String]) -> Result<()>,
) -> Result<()> {
    let mut args = Vec::new();
    let mut bytes = 0;
    for item in items {
        let url = target(item);
        if !args.is_empty() && bytes + url.len() > 24 * 1024 {
            run(&args)?;
            args.clear();
            bytes = 0;
        }
        bytes += url.len() + 1;
        args.push(url);
    }
    if !args.is_empty() {
        run(&args)?;
    }
    Ok(())
}

impl Tree {
    pub fn open(root: &Path, reference: &str) -> Result<Self> {
        let wc = WorkingCopy::open(root)?;
        let revision = wc.revision(root, reference)?;
        Ok(Self { wc, revision })
    }

    pub fn list(&self, root: &Path, paths: &[String]) -> Result<Arc<[SnapshotFile]>> {
        let key = format!(
            "svn:{}:{}@{}",
            self.wc.repository.uuid, self.wc.url, self.revision
        );
        super::tree::load(root, &key, paths, || self.list_files(root, paths))
    }

    fn list_files(&self, root: &Path, paths: &[String]) -> Result<Vec<SnapshotFile>> {
        let base = self.wc.prefix()?;
        let prefix = format!("{}/", base.trim_end_matches('/'));
        let rev = self.revision.to_string();
        let mut files = Vec::new();
        let all = [String::new()];
        let paths = if paths.is_empty() { &all[..] } else { paths };
        batches(
            paths,
            |path| self.wc.target(path, self.revision),
            |targets| {
                let mut args = vec!["info", "--xml", "-R", "-r", &rev, "--"];
                args.extend(targets.iter().map(String::as_str));
                let info: Info = svn::xml(root, &args)?;
                let mut present = Vec::new();
                let mut regular = Vec::new();
                for entry in info.entries {
                    let full = svn::decode_url_path(
                        entry
                            .relative_url
                            .strip_prefix('^')
                            .context("invalid SVN relative URL")?,
                    )?;
                    let path = if full == base {
                        String::new()
                    } else {
                        normalize_path(
                            full.strip_prefix(&prefix)
                                .context("SVN entry outside the working copy")?,
                        )?
                    };
                    // propget aborts the whole batch for a single absent target.
                    if paths.binary_search(&path).is_ok() {
                        present.push(self.wc.target(&path, self.revision));
                    }
                    if entry.kind == "file" {
                        regular.push((path, entry));
                    }
                }
                if regular.is_empty() {
                    return Ok(());
                }
                ensure!(
                    !present.is_empty(),
                    "SVN returned files outside the requested paths"
                );
                let mut args = vec!["propget", "svn:special", "--xml", "-R", "-r", &rev, "--"];
                args.extend(present.iter().map(String::as_str));
                let props: Properties = svn::xml(root, &args)?;
                let special: HashSet<_> = props.targets.into_iter().map(|t| t.path).collect();
                for (path, entry) in regular {
                    if special.contains(&entry.url) {
                        continue;
                    }
                    ensure!(!path.is_empty(), "empty file path in SVN snapshot");
                    files.push(SnapshotFile {
                        sensitive: is_sensitive_git_path(&path),
                        oid: format!("svn:{}:{}@{rev}", self.wc.repository.uuid, entry.url),
                        size: entry
                            .size
                            .context("SVN repository did not report file size")?,
                        path,
                    });
                }
                Ok(())
            },
        )?;
        files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        ensure!(
            files.windows(2).all(|p| p[0].path != p[1].path),
            "duplicate SVN snapshot path"
        );
        Ok(files)
    }

    pub fn read(
        &self,
        root: &Path,
        files: &[&SnapshotFile],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Vec<u8>>> {
        let mut blobs = Vec::with_capacity(files.len());
        let rev = self.revision.to_string();
        batches(
            files,
            |file| self.wc.target(&file.path, self.revision),
            |targets| {
                ensure!(
                    !cancel.is_some_and(|c| c.load(Ordering::Relaxed)),
                    "SVN snapshot read cancelled"
                );
                let batch = &files[blobs.len()..blobs.len() + targets.len()];
                // cat concatenates the raw files. Keyword expansion would invalidate the lengths.
                let size: usize = batch.iter().map(|f| f.size as usize).sum();
                let mut args = vec!["cat", "--ignore-keywords", "-r", &rev, "--"];
                args.extend(targets.iter().map(String::as_str));
                let bytes = svn::run(root, &args, size.max(4096))?;
                ensure!(
                    bytes.len() == size,
                    "svn cat returned {} bytes, expected {size} at r{rev}",
                    bytes.len()
                );
                let mut pos = 0;
                for file in batch {
                    let end = pos + file.size as usize;
                    blobs.push(bytes[pos..end].to_vec());
                    pos = end;
                }
                Ok(())
            },
        )?;
        Ok(blobs)
    }
}
