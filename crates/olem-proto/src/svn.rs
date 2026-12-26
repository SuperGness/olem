//! Read-only Subversion operations. Only typed callers construct command arguments.
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::git_snapshot::normalize_path;

pub const XML_LIMIT: usize = 64 * 1024 * 1024;

pub fn working_copy_root(path: &Path) -> Option<&Path> {
    path.ancestors()
        .take_while(|dir| !dir.join(".git").exists())
        .find(|dir| dir.join(".svn/wc.db").is_file())
}

fn execute(root: &Path, cmd: &mut Command, label: &str, limit: usize) -> Result<Vec<u8>> {
    // Keep diff headers stable without changing the character encoding of file names.
    cmd.current_dir(root)
        .env_remove("LC_ALL")
        .env("LC_MESSAGES", "C")
        .env("LANGUAGE", "C");
    let started = Instant::now();
    let out = crate::proc_exec::run_bounded(cmd, Duration::from_secs(15), limit, None)
        .with_context(|| format!("stage=svn_exec run {label} in {}", root.display()))?;
    let elapsed_ms = started.elapsed().as_millis();
    ensure!(
        !out.timed_out,
        "stage=svn_exec {label} timed out in {} elapsed_ms={elapsed_ms}",
        root.display()
    );
    ensure!(
        out.truncated_bytes == 0,
        "stage=svn_exec {label} exceeded the output limit ({limit} bytes, omitted={}, elapsed_ms={elapsed_ms}). Narrow the requested paths or revisions",
        out.truncated_bytes
    );
    if !out.success || !out.stderr.is_empty() {
        // Server diagnostics can include credentials or URLs. Only propagate SVN codes.
        let error = String::from_utf8_lossy(&out.stderr);
        let codes: std::collections::BTreeSet<_> = error
            .lines()
            .filter_map(|line| {
                let (_, message) = line.split_once(": ")?;
                let (code, _) = message
                    .strip_prefix("warning: ")
                    .unwrap_or(message)
                    .split_once(':')?;
                (code.len() == 7
                    && code.starts_with(['W', 'E'])
                    && code[1..].bytes().all(|b| b.is_ascii_digit()))
                .then_some(code)
            })
            .collect();
        // Recursive info returns a complete XML document for the targets that exist.
        let missing_paths = label == "svn info"
            && cmd.get_args().any(|arg| arg == "-R")
            && codes.len() == 2
            && codes.contains("W170000")
            && codes.contains("E200009");
        // `svn status` can exit successfully with an empty result for an absent node.
        ensure!(
            missing_paths || (out.success && (label != "svn status" || codes.is_empty())),
            "stage=svn_exec {label} failed or incomplete in {} exit={} codes={codes:?} elapsed_ms={elapsed_ms}",
            root.display(),
            out.exit_code
        );
    }
    Ok(out.stdout)
}

pub fn run(root: &Path, args: &[&str], limit: usize) -> Result<Vec<u8>> {
    let operation = args.first().context("missing SVN subcommand")?;
    let mut cmd = Command::new("svn");
    cmd.args(["--non-interactive", "--no-auth-cache"])
        .args(args);
    execute(root, &mut cmd, &format!("svn {operation}"), limit)
}

pub fn xml_doc(root: &Path, args: &[&str]) -> Result<crate::xml::XmlNode> {
    let bytes = run(root, args, XML_LIMIT)?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("non-UTF-8 XML from svn {}", args[0]))?;
    crate::xml::parse_xml(text).with_context(|| format!("invalid XML from svn {}", args[0]))
}

/// The directory's BASE revision need not advance after committing a child.
/// svnversion reads the highest mixed revision locally, including partial updates.
pub fn local_revision(root: &Path) -> Result<u64> {
    let bytes = execute(
        root,
        Command::new("svnversion").args(["-n", "."]),
        "svnversion",
        1024,
    )?;
    let text = std::str::from_utf8(&bytes)?.trim();
    text.rsplit(':')
        .next()
        .unwrap()
        .trim_end_matches(['M', 'S', 'P'])
        .parse()
        .with_context(|| format!("invalid svnversion output: {text}"))
}

#[derive(Debug)]
pub struct WorkingCopy {
    pub base: u64,
    pub url: String,
    relative_url: String,
    pub repository: Repository,
}

#[derive(Debug)]
pub struct Repository {
    pub uuid: String,
}

impl WorkingCopy {
    pub fn open(root: &Path) -> Result<Self> {
        let doc = xml_doc(root, &["info", "--xml", "--", "."])?;
        let entry = doc.child("entry").context("missing <entry> in svn info")?;
        let base = entry
            .attr("revision")
            .context("missing revision attribute in svn info")?
            .parse()
            .context("invalid revision attribute in svn info")?;
        let url = entry
            .child_text("url")
            .context("missing <url> in svn info")?
            .to_owned();
        let relative_url = entry
            .child_text("relative-url")
            .context("missing <relative-url> in svn info")?
            .to_owned();
        let uuid = entry
            .child("repository")
            .and_then(|r| r.child_text("uuid"))
            .context("missing <repository><uuid> in svn info")?
            .to_owned();
        Ok(Self {
            base,
            url,
            relative_url,
            repository: Repository { uuid },
        })
    }

    pub fn prefix(&self) -> Result<String> {
        decode_url_path(
            self.relative_url
                .strip_prefix('^')
                .context("invalid SVN relative URL")?,
        )
    }

    pub fn revision(&self, root: &Path, value: &str) -> Result<u64> {
        match value {
            "BASE" => Ok(self.base),
            "HEAD" => {
                let bytes = run(
                    root,
                    &["info", "--show-item", "revision", "-r", "HEAD", "--", "."],
                    1024,
                )?;
                std::str::from_utf8(&bytes)?
                    .trim()
                    .parse()
                    .context("invalid SVN HEAD revision")
            }
            _ => parse_revision(value),
        }
    }

    /// Always use a numeric peg on the repository URL, even for files deleted locally.
    pub fn target(&self, path: &str, rev: u64) -> String {
        use std::fmt::Write;
        let mut target = self.url.clone();
        if !path.is_empty() {
            target.push('/');
            for b in path.bytes() {
                if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
                    target.push(char::from(b));
                } else {
                    write!(&mut target, "%{b:02X}").unwrap();
                }
            }
        }
        format!("{target}@{rev}")
    }
}

pub(crate) fn deserialize_revision<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Text(String),
        Number(u64),
    }
    Ok(Option::<Value>::deserialize(de)?.map(|v| match v {
        Value::Text(s) => s,
        Value::Number(n) => n.to_string(),
    }))
}

pub fn parse_revision(value: &str) -> Result<u64> {
    let number = value.strip_prefix('r').unwrap_or(value);
    ensure!(
        !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()),
        "invalid SVN revision '{value}', expected a number, HEAD or BASE"
    );
    number.parse().context("SVN revision out of range")
}

pub fn decode_url_path(value: &str) -> Result<String> {
    let mut bytes = value.bytes();
    let mut path = Vec::with_capacity(value.len());
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut hex = || {
                bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .context("invalid SVN URL escape")
            };
            path.push((hex()? * 16 + hex()?) as u8);
        } else {
            path.push(b);
        }
    }
    String::from_utf8(path).context("invalid UTF-8 in SVN URL")
}

struct Entry {
    path: String,
    status: WcStatus,
}

struct WcStatus {
    item: String,
    props: String,
    conflict: bool,
}

fn parse_status_entries(doc: &crate::xml::XmlNode) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    for group in doc
        .children_named("target")
        .chain(doc.children_named("changelist"))
    {
        for entry in group.children_named("entry") {
            let path = entry
                .attr("path")
                .context("missing @path in svn status <entry>")?
                .to_owned();
            let ws = entry
                .child("wc-status")
                .context("missing <wc-status> in svn status <entry>")?;
            let item = ws
                .attr("item")
                .context("missing @item in svn status <wc-status>")?
                .to_owned();
            let props = ws
                .attr("props")
                .context("missing @props in svn status <wc-status>")?
                .to_owned();
            let conflict = ws.attr("tree-conflicted") == Some("true");
            out.push(Entry {
                path,
                status: WcStatus {
                    item,
                    props,
                    conflict,
                },
            });
        }
    }
    Ok(out)
}

/// Local only. `--verbose` includes unchanged files and directories even when
/// ignore rules hide them from the verification walk.
pub(crate) fn tracked_paths(root: &Path) -> Result<Vec<String>> {
    let doc = xml_doc(
        root,
        &[
            "status",
            "--xml",
            "--verbose",
            "--ignore-externals",
            "--",
            ".",
        ],
    )?;
    parse_status_entries(&doc)?
        .into_iter()
        .filter(|entry| {
            !matches!(
                entry.status.item.as_str(),
                "ignored" | "external" | "unversioned" | "deleted" | "missing" | "none"
            )
        })
        .map(|entry| normalize_path(&entry.path))
        .collect()
}

fn changed_entries(root: &Path) -> Result<impl Iterator<Item = Entry>> {
    let doc = xml_doc(root, &["status", "--xml", "--ignore-externals", "--", "."])?;
    Ok(parse_status_entries(&doc)?.into_iter().filter(|entry| {
        let s = &entry.status;
        !matches!(s.item.as_str(), "ignored" | "external")
            && (!matches!(s.item.as_str(), "normal" | "none")
                || !matches!(s.props.as_str(), "normal" | "none")
                || s.conflict)
    }))
}

/// Local zero-context text diff for selected files. SVN rejects a whole batch
/// containing an unversioned path. List changes before requesting any contents.
pub fn changed_line_diff(root: &Path, files: &[String], limit: usize) -> Result<Vec<u8>> {
    let wanted: std::collections::HashSet<_> = files.iter().map(String::as_str).collect();
    let mut paths = Vec::new();
    for entry in changed_entries(root)? {
        if matches!(
            entry.status.item.as_str(),
            "unversioned" | "deleted" | "missing"
        ) {
            continue;
        }
        let path = normalize_path(&entry.path)?;
        if wanted.contains(path.as_str()) {
            // A local BASE diff treats '@' literally and needs no peg suffix.
            paths.push(format!("./{path}"));
        }
    }
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec![
        "diff",
        "--internal-diff",
        "--ignore-properties",
        "--depth",
        "empty",
        "-x",
        "-U0",
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    run(root, &args, limit)
}

pub fn changed_files(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    for entry in changed_entries(root)? {
        let path = normalize_path(&entry.path)?;
        if entry.status.item == "unversioned" && root.join(&path).symlink_metadata()?.is_dir() {
            collect_unversioned(root, &root.join(path), &mut files)?;
        } else if !path.is_empty() {
            files.push(path);
        }
    }
    files.sort_unstable();
    files.dedup();
    Ok(files)
}

// SVN reports only the top directory of an unversioned subtree.
fn collect_unversioned(root: &Path, dir: &Path, files: &mut Vec<String>) -> Result<()> {
    if crate::has_any_vcs_marker(dir)
        || crate::should_prune_walk_dir(
            dir,
            &dir.file_name().unwrap().to_string_lossy(),
            root,
            false,
        )
    {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_unversioned(root, &path, files)?;
        } else if kind.is_file() {
            files.push(crate::git::slash_path(path.strip_prefix(root)?));
        }
    }
    Ok(())
}
