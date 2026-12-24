mod batch;
mod svn;
mod tree;
pub use tree::request_paths;

// Keep the public Git snapshot names shipped in v0.1.17.
pub use SnapshotFile as GitFile;
pub use SourceSnapshot as GitSnapshot;

use std::path::{Component, Path};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, bail, ensure};

const GIT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TREE_OUTPUT: usize = 64 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_BATCH_FILES: usize = 4096;

#[derive(Clone, Debug)]
pub struct SnapshotFile {
    pub path: String,
    pub size: u64,
    pub sensitive: bool,
    oid: String,
}

#[derive(Clone, Debug)]
pub struct SourceSnapshot {
    root: std::path::PathBuf,
    commit: String,
    entries: Arc<[SnapshotFile]>,
    scoped: bool,
    complete: OnceLock<Arc<[SnapshotFile]>>,
    backend: Backend,
}

#[derive(Clone, Debug)]
enum Backend {
    Git(Arc<batch::Reader>),
    Svn(Arc<svn::Tree>),
}

pub enum SnapshotRef {
    Git(String),
    Svn(String),
}

impl crate::ExploreRequest {
    pub fn snapshot_ref(&self) -> Option<SnapshotRef> {
        self.git_ref
            .clone()
            .map(SnapshotRef::Git)
            .or_else(|| self.svn_rev.clone().map(SnapshotRef::Svn))
    }
}

/// Normalize a user supplied repository path into Git's slash separated form.
/// Empty input, `.` and `./` refer to the repository root.
pub fn normalize_path(path: &str) -> anyhow::Result<String> {
    ensure!(!path.contains('\0'), "repository path contains a NUL byte");

    let candidate = Path::new(path);
    let mut parts = Vec::new();
    for component in candidate.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                bail!("repository path must be relative")
            }
            Component::CurDir => {}
            Component::ParentDir => bail!("repository path cannot contain parent traversal"),
            Component::Normal(part) => {
                parts.push(part.to_str().expect("components of a UTF-8 path"));
            }
        }
    }

    Ok(parts.join("/"))
}

impl SourceSnapshot {
    pub fn open_ref(root: &Path, reference: SnapshotRef, paths: &[String]) -> anyhow::Result<Self> {
        match reference {
            SnapshotRef::Git(value) => Self::open_paths(root, &value, paths),
            SnapshotRef::Svn(value) => {
                let tree = svn::Tree::open(root, &value)?;
                let paths = tree::compact_paths(paths)?;
                Ok(Self {
                    root: root.to_owned(),
                    commit: format!("r{}", tree.revision),
                    entries: tree.list(root, &paths)?,
                    scoped: !paths.is_empty(),
                    complete: OnceLock::new(),
                    backend: Backend::Svn(Arc::new(tree)),
                })
            }
        }
    }

    pub fn set_revision(&self, response: &mut crate::ExploreResponse) {
        match &self.backend {
            Backend::Git(_) => response.git_commit = Some(self.commit.clone()),
            Backend::Svn(_) => response.svn_rev = Some(self.commit.clone()),
        }
    }

    /// Open a read-only snapshot of the commit selected by a local revision.
    /// The requested revision is resolved once and all later reads use its full object IDs.
    pub fn open(root: &Path, reference: &str) -> anyhow::Result<Self> {
        Self::open_paths(root, reference, &[])
    }

    /// Limit a read-only request to its literal file or directory paths. An empty list
    /// selects the whole tree, as required for repository-wide searches.
    pub fn open_paths(root: &Path, reference: &str, paths: &[String]) -> anyhow::Result<Self> {
        let commit = resolve_revision(root, reference)?;
        let paths = tree::compact_paths(paths)?;
        let entries = tree::load(root, &commit, &paths, || {
            Self::list_files(root, &commit, &paths)
        })?;
        Ok(Self {
            root: root.to_owned(),
            commit,
            entries,
            scoped: !paths.is_empty(),
            complete: OnceLock::new(),
            backend: Backend::Git(Arc::default()),
        })
    }

    fn list_files(
        root: &Path,
        commit: &str,
        paths: &[String],
    ) -> anyhow::Result<Vec<SnapshotFile>> {
        let mut args = vec!["ls-tree", "-rzl", "--full-tree", commit, "--"];
        args.extend(paths.iter().map(String::as_str));
        let tree = run_local_git(root, &args, None, MAX_TREE_OUTPUT)?;
        ensure!(
            tree.truncated_bytes == 0,
            "git tree listing exceeded the output limit"
        );
        ensure!(
            tree.success && !tree.timed_out,
            "git tree listing failed: {}",
            output_error(&tree.stderr)
        );

        let mut entries = Vec::new();
        for record in tree.stdout.split(|byte| *byte == 0) {
            if record.is_empty() {
                continue;
            }
            let tab = record
                .iter()
                .position(|byte| *byte == b'\t')
                .context("malformed git tree entry")?;
            let header =
                std::str::from_utf8(&record[..tab]).context("git tree header is not UTF-8")?;
            let path = match std::str::from_utf8(&record[tab + 1..]) {
                Ok(path) => path,
                // Git permits non-UTF-8 names on Unix, but the public API uses String paths.
                // Keep the snapshot usable while making such names inaccessible through this API.
                Err(_) => continue,
            };
            let mut fields = header.split_ascii_whitespace();
            let mode = fields.next().context("git tree entry has no mode")?;
            let kind = fields.next().context("git tree entry has no object type")?;
            let oid = fields.next().context("git tree entry has no object ID")?;
            let size = fields.next().context("git tree entry has no object size")?;
            ensure!(fields.next().is_none(), "malformed git tree header");
            if kind != "blob" || !matches!(mode, "100644" | "100755") {
                continue;
            }
            ensure!(valid_oid(oid), "git returned an invalid object ID");
            let size = size
                .parse::<u64>()
                .context("git returned an invalid blob size")?;
            let normalized = normalize_path(path)?;
            ensure!(!normalized.is_empty(), "git returned an empty file path");
            entries.push(SnapshotFile {
                sensitive: is_sensitive_git_path(&normalized),
                path: normalized,
                size,
                oid: oid.to_owned(),
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        ensure!(
            entries.windows(2).all(|pair| pair[0].path != pair[1].path),
            "git tree contains duplicate file paths"
        );

        Ok(entries)
    }

    pub fn commit(&self) -> &str {
        &self.commit
    }

    pub fn entries(&self) -> &[SnapshotFile] {
        self.complete.get().unwrap_or(&self.entries)
    }

    /// Widening a failed search or resolving a missing symbol must use the
    /// originally pinned commit even if the branch has moved in the meantime.
    pub fn ensure_complete(&self) -> anyhow::Result<()> {
        if self.scoped && self.complete.get().is_none() {
            let files = match &self.backend {
                Backend::Git(_) => tree::load(&self.root, &self.commit, &[], || {
                    Self::list_files(&self.root, &self.commit, &[])
                })?,
                Backend::Svn(tree) => tree.list(&self.root, &[])?,
            };
            let _ = self.complete.set(files);
        }
        Ok(())
    }

    pub fn under(&self, path: &str) -> &[SnapshotFile] {
        tree::under(self.entries(), path)
    }

    pub fn file(&self, rel: &str) -> Option<&SnapshotFile> {
        let entries = self.entries();
        entries
            .binary_search_by(|entry| entry.path.as_str().cmp(rel))
            .ok()
            .map(|index| &entries[index])
    }

    pub fn is_dir(&self, rel: &str) -> bool {
        if rel.is_empty() {
            return true;
        }
        let prefix = format!("{rel}/");
        let entries = self.entries();
        let index = entries.partition_point(|entry| entry.path < prefix);
        entries
            .get(index)
            .is_some_and(|entry| entry.path.starts_with(&prefix))
    }

    fn readable_file(&self, rel: &str, max_bytes: usize) -> anyhow::Result<&SnapshotFile> {
        let file = self
            .file(rel)
            .with_context(|| format!("file is not present in this snapshot: {rel}"))?;
        ensure!(
            !file.sensitive,
            "refusing to read sensitive repository path: {rel}"
        );
        ensure!(
            file.size <= max_bytes as u64,
            "Snapshot file exceeds the per-file byte limit: {rel}"
        );
        Ok(file)
    }

    /// Check the current path's access policy before consulting a blob cache.
    pub fn blob_id(&self, rel: &str, max_bytes: usize) -> anyhow::Result<&str> {
        Ok(&self.readable_file(rel, max_bytes)?.oid)
    }

    /// Read one regular blob, rejecting oversized and sensitive paths.
    pub fn read(&self, rel: &str, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
        let mut batch = self.read_batch(&[rel], max_bytes)?;
        Ok(batch.remove(0))
    }

    /// Read regular blobs through one cat-file process. Results preserve input order and duplicates.
    pub fn read_batch(&self, paths: &[&str], max_bytes: usize) -> anyhow::Result<Vec<Vec<u8>>> {
        self.read_batch_cancellable(paths, max_bytes, None)
    }

    pub fn read_batch_cancellable(
        &self,
        paths: &[&str],
        max_bytes: usize,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        ensure!(
            paths.len() <= MAX_BATCH_FILES,
            "Snapshot batch contains too many files"
        );
        let mut requested = Vec::with_capacity(paths.len());
        let mut total = 0usize;
        for path in paths {
            let file = self.readable_file(path, max_bytes)?;
            let size = file.size as usize;
            total = total
                .checked_add(size)
                .context("Snapshot batch byte count overflow")?;
            ensure!(
                total <= MAX_BATCH_BYTES,
                "Snapshot batch exceeds the memory limit"
            );
            requested.push(file);
        }

        let result = match &self.backend {
            Backend::Git(reader) => reader.read(&self.root, &requested, cancel)?,
            Backend::Svn(tree) => tree.read(&self.root, &requested, cancel)?,
        };
        crate::record_disk_read(total as u64);
        Ok(result)
    }
}

fn resolve_revision(root: &Path, reference: &str) -> anyhow::Result<String> {
    validate_revision_input(reference)?;
    let expression = format!("{reference}^{{commit}}");
    let output = run_local_git(
        root,
        &[
            "-c",
            "core.warnAmbiguousRefs=true",
            "rev-parse",
            "--verify",
            "--end-of-options",
            &expression,
        ],
        None,
        4096,
    )?;
    ensure!(
        output.success && !output.timed_out && output.truncated_bytes == 0,
        "git_ref '{reference}' is missing or does not resolve to a local commit: {}",
        output_error(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(
        !stderr.contains("refname '") || !stderr.contains("is ambiguous"),
        "ambiguous Git revision: {reference}"
    );
    let commit = std::str::from_utf8(&output.stdout)
        .context("Git returned a non-UTF-8 commit ID")?
        .trim();
    ensure!(valid_oid(commit), "Git returned an invalid commit ID");
    Ok(commit.to_owned())
}

fn validate_revision_input(reference: &str) -> anyhow::Result<()> {
    // Let Git resolve names and abbreviations. Only accept one revision and
    // optional parent selectors, never command options, ranges or object paths.
    let mut parts = reference.split(['~', '^']);
    let base = parts.next().unwrap();
    ensure!(
        !base.is_empty()
            && !base.starts_with('-')
            && !base.contains(':')
            && !base.contains("..")
            && !base.contains("@{")
            && !base
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            && parts.all(|steps| steps.bytes().all(|b| b.is_ascii_digit())),
        "invalid git_ref '{reference}': use a branch, tag or commit with optional parent selectors"
    );
    Ok(())
}

fn valid_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn git_command(root: &Path, args: &[&str]) -> std::process::Command {
    let mut command = crate::git::git_command(root);
    command
        .args(["-c", "safe.directory=*", "-c", "core.quotePath=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("LC_ALL", "C");
    command
}

pub(crate) fn run_local_git(
    root: &Path,
    args: &[&str],
    stdin: Option<Vec<u8>>,
    max_output: usize,
) -> anyhow::Result<crate::proc_exec::BoundedOutput> {
    crate::proc_exec::run_bounded(&mut git_command(root, args), GIT_TIMEOUT, max_output, stdin)
        .with_context(|| format!("run git {}", args.first().copied().unwrap_or("command")))
}

pub(crate) fn output_error(stderr: &[u8]) -> String {
    crate::redact::redact_secrets_cow(&String::from_utf8_lossy(stderr))
        .0
        .trim()
        .chars()
        .take(2048)
        .collect()
}

/// Git output can contain paths below a sensitive directory, even if a normal
/// filesystem walk would have pruned the directory before reaching the file.
pub fn is_sensitive_git_path(path: &str) -> bool {
    Path::new(path).ancestors().any(|part| {
        crate::is_sensitive_path(part)
            || part.file_name().is_some_and(|name| {
                [".ssh", ".aws", ".gnupg", ".kube"]
                    .iter()
                    .any(|dir| name.eq_ignore_ascii_case(dir))
            })
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::{SourceSnapshot, is_sensitive_git_path, normalize_path};

    fn git(root: &Path, args: &[&str]) {
        assert!(
            crate::test_git::run(root, args).success(),
            "git {args:?} failed"
        );
    }

    fn repo() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-q"]);
        git(temp.path(), &["config", "user.name", "Snapshot Test"]);
        git(
            temp.path(),
            &["config", "user.email", "snapshot@example.invalid"],
        );
        temp
    }

    fn commit_all(root: &Path, message: &str) {
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", message]);
    }

    #[test]
    fn normalizes_repository_relative_paths() {
        assert_eq!(normalize_path("").unwrap(), "");
        assert_eq!(normalize_path("./src//lib.rs").unwrap(), "src/lib.rs");
        assert_eq!(normalize_path("src/./nested/").unwrap(), "src/nested");
        assert!(normalize_path("../escape").is_err());
        assert!(normalize_path("a/../../escape").is_err());
        assert!(normalize_path("/absolute").is_err());
        #[cfg(windows)]
        {
            assert_eq!(
                normalize_path("src\\nested\\lib.rs").unwrap(),
                "src/nested/lib.rs"
            );
            assert!(normalize_path("C:relative").is_err());
        }
        #[cfg(unix)]
        assert_eq!(normalize_path("dir\\name").unwrap(), "dir\\name");
    }

    #[test]
    fn snapshots_committed_regular_blobs_and_reads_batches() {
        let temp = repo();
        let root = temp.path();
        fs::create_dir_all(root.join("src/目录")).unwrap();
        fs::write(root.join("README.md"), b"first\n").unwrap();
        fs::write(root.join("src/目录/file with spaces.rs"), b"old content\n").unwrap();
        fs::write(root.join("long.txt"), vec![b'x'; 1_048_576]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("README.md", root.join("link-to-readme")).unwrap();
        commit_all(root, "initial");
        let first = super::GitSnapshot::open(root, "HEAD").unwrap();
        let first_commit = first.commit().to_owned();
        fs::write(root.join("README.md"), b"working tree changed\n").unwrap();
        fs::write(root.join("src/目录/file with spaces.rs"), b"new content\n").unwrap();
        let snapshot = SourceSnapshot::open(root, &format!("{}~0", "HEAD")).unwrap();

        assert_eq!(snapshot.commit(), first_commit);
        let entries: &[super::GitFile] = snapshot.entries();
        let paths: Vec<_> = entries.iter().map(|entry| entry.path.as_str()).collect();
        assert!(paths.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(snapshot.file("link-to-readme").is_none());
        assert!(snapshot.is_dir("src"));
        assert!(snapshot.is_dir("src/目录"));
        assert!(!snapshot.is_dir("README.md"));
        assert_eq!(snapshot.read("README.md", 100).unwrap(), b"first\n");
        let nested = "src/目录/file with spaces.rs";
        let reads = snapshot
            .read_batch(&[nested, "README.md", nested], 100)
            .unwrap();
        assert_eq!(
            reads,
            [
                b"old content\n".to_vec(),
                b"first\n".to_vec(),
                b"old content\n".to_vec()
            ]
        );
        assert!(snapshot.read("long.txt", 100).is_err());
        assert_eq!(
            snapshot.read("long.txt", 1_048_576).unwrap().len(),
            1_048_576
        );
        assert!(snapshot.read("missing", 10).is_err());
    }

    #[test]
    fn cached_scopes_preserve_literal_paths_and_expand_only_at_the_pinned_commit() {
        let temp = repo();
        let root = temp.path();
        fs::create_dir(root.join("src")).unwrap();
        fs::write(root.join("src/a[1].rs"), "first").unwrap();
        fs::write(root.join("src/a1.rs"), "second").unwrap();
        fs::write(root.join("src-old"), "other").unwrap();
        commit_all(root, "initial");
        let paths = ["src/a[1].rs".to_owned()];
        let part = SourceSnapshot::open_paths(root, "HEAD", &paths).unwrap();
        assert_eq!(part.entries().len(), 1);
        assert_eq!(part.entries()[0].path, paths[0]);
        let same = SourceSnapshot::open_paths(root, part.commit(), &paths).unwrap();
        assert!(std::sync::Arc::ptr_eq(&part.entries, &same.entries));
        fs::write(root.join("src/a[1].rs"), "changed").unwrap();
        fs::write(root.join("new.txt"), "new").unwrap();
        commit_all(root, "next");
        part.ensure_complete().unwrap();
        assert!(part.file("new.txt").is_none());
        assert_eq!(part.under("src").len(), 2);
        assert_eq!(part.read(&paths[0], 1024).unwrap(), b"first");
        assert_eq!(same.entries().len(), 1);
        let newer = SourceSnapshot::open_paths(root, "HEAD", &paths).unwrap();
        assert_eq!(newer.read(&paths[0], 1024).unwrap(), b"changed");
        let sub =
            SourceSnapshot::open_paths(root, part.commit(), &["src".into(), paths[0].clone()])
                .unwrap();
        assert_eq!(sub.entries().len(), 2);
        assert!(sub.file("src-old").is_none());
    }

    #[test]
    fn resolves_local_branches_tags_and_parent_revisions() {
        let temp = repo();
        let root = temp.path();
        fs::write(root.join("tracked.txt"), b"one").unwrap();
        commit_all(root, "one");
        let initial = SourceSnapshot::open(root, "HEAD")
            .unwrap()
            .commit()
            .to_owned();
        git(root, &["tag", "v1"]);
        git(root, &["branch", "stable"]);
        fs::write(root.join("tracked.txt"), b"two").unwrap();
        commit_all(root, "two");

        assert_eq!(SourceSnapshot::open(root, "v1").unwrap().commit(), initial);
        assert_eq!(
            SourceSnapshot::open(root, "stable").unwrap().commit(),
            initial
        );
        assert_eq!(
            SourceSnapshot::open(root, "HEAD~1").unwrap().commit(),
            initial
        );
        assert!(SourceSnapshot::open(root, "missing-branch").is_err());
        assert!(SourceSnapshot::open(root, "HEAD:tracked.txt").is_err());
        assert!(SourceSnapshot::open(root, "--all").is_err());
        assert!(SourceSnapshot::open(root, "HEAD..HEAD~1").is_err());
        assert!(SourceSnapshot::open(root, "HEAD@{0}").is_err());
        assert_eq!(
            SourceSnapshot::open(root, "HEAD^1").unwrap().commit(),
            initial
        );
        assert_eq!(
            SourceSnapshot::open(root, "HEAD~").unwrap().commit(),
            initial
        );
    }

    #[test]
    fn marks_sensitive_ancestors_and_blocks_content_reads() {
        let temp = repo();
        let root = temp.path();
        fs::create_dir_all(root.join("config/.ssh/sub")).unwrap();
        fs::create_dir_all(root.join("config/.vault-token")).unwrap();
        fs::write(root.join(".env.production"), b"secret").unwrap();
        fs::write(root.join("config/.ssh/sub/id_ed25519.pub"), b"public key").unwrap();
        fs::write(
            root.join("config/.vault-token/ordinary.txt"),
            b"secret token",
        )
        .unwrap();
        fs::write(root.join("safe.txt"), b"safe").unwrap();
        commit_all(root, "sensitive files");
        let snapshot = SourceSnapshot::open(root, "HEAD").unwrap();

        for path in [
            ".env.production",
            "config/.ssh/sub/id_ed25519.pub",
            "config/.vault-token/ordinary.txt",
        ] {
            assert!(snapshot.file(path).unwrap().sensitive, "{path}");
            assert!(snapshot.read(path, 100).is_err(), "{path}");
        }
        assert!(!snapshot.file("safe.txt").unwrap().sensitive);
        assert_eq!(snapshot.read("safe.txt", 100).unwrap(), b"safe");
        assert!(
            snapshot
                .read_batch(&["safe.txt", ".env.production"], 100)
                .is_err()
        );
        assert!(is_sensitive_git_path("nested/.aws/sso/cache/token.json"));
    }

    #[test]
    fn resolves_remote_tracking_refs_without_fetching() {
        let temp = repo();
        let root = temp.path();
        fs::write(root.join("a.txt"), b"a").unwrap();
        commit_all(root, "initial");
        let expected = SourceSnapshot::open(root, "HEAD")
            .unwrap()
            .commit()
            .to_owned();
        git(
            root,
            &[
                "update-ref",
                "refs/remotes/origin/codex/regular-development",
                &expected,
            ],
        );

        assert_eq!(
            SourceSnapshot::open(root, "origin/codex/regular-development")
                .unwrap()
                .commit(),
            expected
        );
        assert_eq!(
            SourceSnapshot::open(root, "refs/remotes/origin/codex/regular-development")
                .unwrap()
                .commit(),
            expected
        );
    }

    #[test]
    fn rejects_ambiguous_shorthand_branch_and_tag() {
        let temp = repo();
        let root = temp.path();
        fs::write(root.join("a.txt"), b"a").unwrap();
        commit_all(root, "initial");
        git(root, &["branch", "shared"]);
        git(root, &["tag", "shared"]);
        assert!(SourceSnapshot::open(root, "shared").is_err());
        assert!(SourceSnapshot::open(root, "refs/heads/shared").is_ok());
        assert!(SourceSnapshot::open(root, "refs/tags/shared").is_ok());
    }
}
