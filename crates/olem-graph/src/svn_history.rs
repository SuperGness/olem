//! One bounded, persistent log per workspace. Analysis and log queries share the
//! same window. No file contents or working-copy changes are cached here.
use crate::cochange::COCHANGE_MAX_COMMITS;
use anyhow::{Context, Result, ensure};
use olem_proto::svn::{self, WorkingCopy};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const CHECK_INTERVAL_MS: u64 = 5 * 60 * 1000;
const RETRY_INTERVAL_MS: u64 = 60 * 1000;

#[derive(Deserialize, Serialize)]
pub(crate) struct History {
    uuid: String,
    url: String,
    pub head: Option<u64>,
    checked_ms: u64,
    local: u64,
    pub entries: Vec<Revision>,
    pub warning: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Revision {
    #[serde(rename = "@revision")]
    pub number: u64,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub msg: String,
    #[serde(default)]
    pub paths: Paths,
    #[serde(default)]
    pub file_count: usize,
    #[serde(skip)]
    starts_history: bool,
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Paths {
    #[serde(default, rename = "path")]
    pub items: Vec<Change>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Change {
    #[serde(rename = "@action")]
    pub action: String,
    #[serde(rename = "@kind", default)]
    pub kind: String,
    #[serde(rename = "$text")]
    pub path: String,
}

pub(crate) fn fetch(
    root: &Path,
    wc: &WorkingCopy,
    from: u64,
    to: u64,
    peg: u64,
) -> Result<Vec<Revision>> {
    let doc = svn::xml_doc(
        root,
        &[
            "log",
            "--xml",
            "--verbose",
            "--stop-on-copy",
            "--limit",
            &COCHANGE_MAX_COMMITS.to_string(),
            "-r",
            &format!("{from}:{to}"),
            "--",
            // File targets may no longer exist at the peg, including on their deletion revision.
            &wc.target("", peg),
        ],
    )?;
    let mut entries = Vec::new();
    for node in doc.children_named("logentry") {
        let number = node
            .attr("revision")
            .context("missing @revision on SVN <logentry>")?
            .parse()
            .context("invalid @revision on SVN <logentry>")?;
        let mut items = Vec::new();
        if let Some(paths_node) = node.child("paths") {
            for p in paths_node.children_named("path") {
                items.push(Change {
                    action: p
                        .attr("action")
                        .context("missing @action on SVN <path>")?
                        .to_owned(),
                    kind: p.attr("kind").unwrap_or_default().to_owned(),
                    path: p.text.clone(),
                });
            }
        }
        entries.push(Revision {
            number,
            author: node.child_text("author").unwrap_or_default().to_owned(),
            date: node.child_text("date").unwrap_or_default().to_owned(),
            msg: node.child_text("msg").unwrap_or_default().to_owned(),
            paths: Paths { items },
            file_count: 0,
            starts_history: false,
        });
    }
    ensure!(
        entries.len() <= COCHANGE_MAX_COMMITS,
        "SVN log exceeded the revision limit"
    );
    // SVN returns all changed repository paths, even for a subtree checkout.
    let project = wc.prefix()?;
    let prefix = format!("{}/", project.trim_end_matches('/'));
    for entry in &mut entries {
        ensure!(
            (from.min(to)..=from.max(to)).contains(&entry.number),
            "SVN log returned an out-of-range revision"
        );
        if let std::borrow::Cow::Owned(safe) = olem_proto::redact::redact_secrets_cow(&entry.msg).0
        {
            entry.msg = safe;
        }
        entry.paths.items.retain_mut(|change| {
            // Count the whole commit before removing private or out-of-project paths.
            if change.kind != "dir" {
                entry.file_count += 1;
            }
            // A replacement of any parent also starts a new history for this URL.
            if matches!(change.action.as_str(), "A" | "R")
                && Path::new(&project).starts_with(&change.path)
            {
                entry.starts_history = true;
            }
            let Some(rel) = change.path.strip_prefix(&prefix) else {
                return false;
            };
            if rel.is_empty() || olem_proto::git_snapshot::is_sensitive_git_path(rel) {
                return false;
            }
            change.path.drain(..prefix.len());
            true
        });
    }
    Ok(entries)
}

impl History {
    fn update(&mut self, root: &Path, wc: &WorkingCopy) -> Result<()> {
        let head = wc.revision(root, "HEAD")?;
        let previous = self.head.unwrap_or(0);
        ensure!(
            head >= previous,
            "SVN HEAD moved backwards from r{previous} to r{head}"
        );
        if head > previous {
            let mut recent = fetch(root, wc, head, previous + 1, head)?;
            if !recent.iter().any(|entry| entry.starts_history) {
                let remaining = COCHANGE_MAX_COMMITS - recent.len();
                recent.extend(self.entries.drain(..).take(remaining));
            }
            self.entries = recent;
        }
        // Advance even if this subtree had no commits in the new revision range.
        self.head = Some(head);
        Ok(())
    }

    fn read(path: &Path, wc: &WorkingCopy) -> Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                let saved: Self = serde_json::from_slice(&bytes)
                    .with_context(|| format!("invalid SVN history cache {}", path.display()))?;
                if saved.uuid == wc.repository.uuid && saved.url == wc.url {
                    return Ok(saved);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        }
        Ok(Self {
            uuid: wc.repository.uuid.clone(),
            url: wc.url.clone(),
            head: None,
            checked_ms: 0,
            local: 0,
            entries: Vec::new(),
            warning: None,
        })
    }

    fn refresh_due(&self, local: u64) -> bool {
        let interval = if self.warning.is_none() {
            CHECK_INTERVAL_MS
        } else {
            RETRY_INTERVAL_MS
        };
        let elapsed = olem_proto::now_epoch_ms().checked_sub(self.checked_ms);
        local > self.local.max(self.head.unwrap_or(0)) || elapsed.is_none_or(|ms| ms >= interval)
    }

    pub fn load(root: &Path, wc: &WorkingCopy, refresh: bool) -> Result<Self> {
        let dir = olem_proto::discover_repo_fast(root).olem_data_dir();
        let path = dir.join("svn-history.json");
        let lock_path = dir.join("svn-history.lock");
        let local = svn::local_revision(root)?;
        // Readers of a fresh window must not look like competing refreshes.
        let mut previous = Self::read(&path, wc)?;
        if !refresh && !previous.refresh_due(local) {
            return previous.report();
        }
        let writer = olem_proto::try_lock_file(&lock_path)?;
        let _initial_writer;
        if writer.is_none() {
            if let Some(head) = previous.head {
                previous.warning = Some(format!(
                    "SVN history refresh in progress, using cache through r{head}"
                ));
                return Ok(previous);
            }
            _initial_writer =
                olem_proto::TxLock::acquire(&lock_path, std::time::Duration::from_secs(15))
                    .context("stage=svn_history waiting for initial refresh")?;
        }
        // A writer might have replaced the file between the initial read and the lock.
        drop(previous);
        let mut history = Self::read(&path, wc)?;
        if refresh || history.refresh_due(local) {
            history.warning = history
                .update(root, wc)
                .err()
                .map(|error| format!("{error:#}"));
            history.local = local;
            history.checked_ms = olem_proto::now_epoch_ms();
            olem_proto::write_json_atomic(&path, &history)
                .with_context(|| format!("save {}", path.display()))?;
        }
        history.report()
    }

    fn report(mut self) -> Result<Self> {
        if let Some(reason) = &mut self.warning {
            let Some(head) = self.head else {
                anyhow::bail!("SVN history unavailable: {reason}")
            };
            *reason = format!("SVN history refresh failed, using cache through r{head}: {reason}");
        }
        Ok(self)
    }
}
