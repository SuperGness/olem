use super::{
    MAX_SEARCHABLE_FILE_BYTES, decode_file_bytes_owned, split_vcs_args, truncate_vcs_output,
};
use crate::svn_history::{self, History, Revision};
use anyhow::{Context, Result, bail, ensure};
use olem_proto::git_snapshot::{
    SnapshotRef, SourceSnapshot, is_sensitive_git_path, normalize_path,
};
use olem_proto::svn::{self, WorkingCopy};
use std::fmt::Write;
use std::path::Path;
use std::sync::Mutex;

#[derive(Default)]
struct Query {
    command: String,
    paths: Vec<String>,
    revision: Option<String>,
    change: Option<u64>,
    limit: Option<usize>,
    verbose: bool,
    refresh: bool,
}

fn revision(raw: &str) -> Result<String> {
    match raw {
        "BASE" | "HEAD" => Ok(raw.into()),
        _ => Ok(svn::parse_revision(raw)?.to_string()),
    }
}

fn parse(raw: &str) -> Result<Query> {
    let args = split_vcs_args(raw).map_err(anyhow::Error::msg)?;
    let mut args = args.iter().map(String::as_str);
    let cmd = args.next().context("missing SVN subcommand")?;
    ensure!(
        matches!(cmd, "status" | "diff" | "log" | "cat"),
        "only svn status, diff, log and cat are supported"
    );
    let mut q = Query {
        command: cmd.into(),
        ..Default::default()
    };
    let mut files = false;
    while let Some(arg) = args.next() {
        if !files && arg == "--" {
            files = true;
            continue;
        }
        if files || !arg.starts_with('-') {
            ensure!(
                !arg.contains([':', '\\'])
                    && !arg.starts_with("^/")
                    && !arg.chars().any(char::is_control),
                "expected a relative SVN working-copy path"
            );
            let path = normalize_path(arg)?;
            ensure!(
                !path.split('/').any(olem_proto::is_vcs_metadata_dir_name)
                    && !is_sensitive_git_path(&path),
                "refusing to read protected SVN path: {path}"
            );
            if !path.is_empty() {
                q.paths.push(path);
            }
            continue;
        }
        let (key, inline) = if let Some((key, value)) = arg.split_once('=') {
            (key, Some(value))
        } else if arg.len() > 2 && ["-r", "-c", "-l"].iter().any(|key| arg.starts_with(key)) {
            (&arg[..2], Some(&arg[2..]))
        } else {
            (arg, None)
        };
        let mut value = || {
            inline
                .or_else(|| args.next())
                .with_context(|| format!("missing value for {key}"))
        };
        match (cmd, key) {
            ("log", "-v" | "--verbose") if inline.is_none() => q.verbose = true,
            ("log", "--refresh") if inline.is_none() => q.refresh = true,
            ("log", "-l" | "--limit") => {
                ensure!(q.limit.is_none(), "svn log accepts only one limit");
                let n = value()?.parse::<usize>().context("invalid SVN log limit")?;
                ensure!(
                    (1..=crate::COCHANGE_MAX_COMMITS).contains(&n),
                    "SVN log limit must be 1..=1000"
                );
                q.limit = Some(n);
            }
            ("diff", "-c" | "--change") | ("diff" | "cat" | "log", "-r" | "--revision")
                if q.revision.is_some() || q.change.is_some() =>
            {
                bail!("svn {cmd} accepts only one revision argument")
            }
            ("diff", "-c" | "--change") => {
                let change = svn::parse_revision(value()?)?;
                ensure!(change > 0, "svn diff --change requires a positive revision");
                q.change = Some(change);
            }
            ("diff" | "cat" | "log", "-r" | "--revision") => {
                let input = value()?;
                q.revision = Some(if let Some((a, b)) = input.split_once(':') {
                    ensure!(cmd != "cat", "svn cat accepts one revision");
                    format!("{}:{}", revision(a)?, revision(b)?)
                } else {
                    revision(input)?
                });
            }
            _ => bail!("unsupported option for svn {cmd}: {key}"),
        }
    }
    ensure!(
        cmd != "cat" || q.paths.len() == 1,
        "svn cat requires one file. Use svn_rev and read_files for multiple files"
    );
    Ok(q)
}

pub(super) fn query(root: &Path, raw: &str, redacted: &Mutex<Vec<String>>) -> Result<String> {
    let q = parse(raw)?;
    ensure!(
        svn::working_copy_root(root).is_some(),
        "no SVN working copy at {}",
        root.display()
    );
    let text = match q.command.as_str() {
        "log" => log(root, &q)?,
        "cat" => {
            let reference = SnapshotRef::Svn(q.revision.unwrap_or_else(|| "HEAD".into()));
            let tree = SourceSnapshot::open_ref(root, reference, &q.paths)?;
            let bytes = tree.read(&q.paths[0], MAX_SEARCHABLE_FILE_BYTES)?;
            let content =
                decode_file_bytes_owned(bytes).context("svn cat cannot display a binary file")?;
            format!("[svn_rev={}]\n{content}", tree.commit())
        }
        _ => working_copy_query(root, &q, redacted)?,
    };
    Ok(truncate_vcs_output(
        text,
        16 * 1024,
        "\n...[svn output truncated at 16KB. Narrow the path or use svn_rev with read_files]",
    ))
}

fn working_copy_query(root: &Path, q: &Query, redacted: &Mutex<Vec<String>>) -> Result<String> {
    let diff = q.command == "diff";
    let mut args = if diff {
        vec!["diff", "--internal-diff"]
    } else {
        vec!["status", "--ignore-externals"]
    };
    let number = q.change.map(|n| n.to_string());
    if let Some(n) = number.as_deref() {
        args.extend(["-c", n]);
    }
    if let Some(range) = &q.revision {
        args.extend(["-r", range]);
    }
    // A local BASE-to-working-copy diff takes literal filenames, without peg parsing.
    let literal =
        diff && q.change.is_none() && matches!(q.revision.as_deref(), None | Some("BASE"));
    let mut targets = Vec::new();
    for path in &q.paths {
        let target = root.join(path);
        for existing in target.ancestors() {
            if existing.try_exists()? {
                ensure!(
                    existing.canonicalize()?.starts_with(root),
                    "SVN path outside the working copy: {path}"
                );
                break;
            }
        }
        let peg = if !literal && path.contains('@') {
            "@"
        } else {
            ""
        };
        targets.push(format!("./{path}{peg}"));
    }
    args.push("--");
    args.extend(targets.iter().map(String::as_str));
    let output = svn::run(root, &args, 16 * 1024 * 1024)?;
    let text = String::from_utf8_lossy(&output);
    let mut out = String::new();
    let mut blocked = diff;
    for line in text.lines() {
        let path = if diff {
            line.strip_prefix("Index: ")
        } else {
            line.get(8..).map(str::trim_start)
        };
        if let Some(path) = path {
            blocked = is_sensitive_git_path(path);
            if blocked {
                redacted.lock().unwrap().push(path.into());
            }
        }
        if !blocked {
            writeln!(out, "{line}")?;
        }
    }
    Ok(out)
}

fn log(root: &Path, q: &Query) -> Result<String> {
    let wc = WorkingCopy::open(root)?;
    let history = History::load(root, &wc, q.refresh)?;
    let head = history
        .head
        .context("missing revision in SVN history cache")?;
    let limit = q.limit.unwrap_or(10);
    let resolve = |value: &str| {
        if value == "HEAD" {
            Ok(head)
        } else {
            wc.revision(root, value)
        }
    };
    let (from, to) = match q.revision.as_deref() {
        None => (head, 0),
        Some(value) => {
            let (a, b) = value.split_once(':').unwrap_or((value, value));
            (resolve(a)?, resolve(b)?)
        }
    };
    let (low, high) = (from.min(to), from.max(to));
    let matches = |rev: &&Revision| {
        (low..=high).contains(&rev.number)
            && (q.paths.is_empty()
                || rev.paths.items.iter().any(|change| {
                    q.paths
                        .iter()
                        .any(|path| Path::new(&change.path).starts_with(path))
                }))
    };
    let mut selected: Vec<_> = history.entries.iter().filter(matches).collect();
    let mut text = String::new();
    let boundary = history.entries.last().filter(|oldest| {
        history.entries.len() == crate::COCHANGE_MAX_COMMITS && low.max(1) < oldest.number
    });
    let outside = if q.revision.is_none() {
        if let Some(oldest) = boundary
            && selected.len() < limit
        {
            writeln!(
                text,
                "[Cached through r{}. For earlier history use -r {}:1]",
                oldest.number,
                oldest.number - 1
            )?;
        }
        None
    } else if high > head || (from < to && boundary.is_some()) {
        // Request the correct end of a long ascending range from the server.
        selected.clear();
        Some(from)
    } else if selected.len() < limit && from >= to {
        boundary.map(|oldest| from.min(oldest.number - 1))
    } else {
        None
    };
    let extra;
    if let Some(start) = outside {
        extra = svn_history::fetch(root, &wc, start, to, head.max(high))?;
        selected.extend(extra.iter().filter(matches));
        if extra.len() == crate::COCHANGE_MAX_COMMITS && selected.len() < limit {
            let last = extra.last().unwrap().number;
            if last != to && (to != 0 || last > 1) {
                let next = if start < to { last + 1 } else { last - 1 };
                writeln!(
                    text,
                    "[SVN log search stopped at r{last}. Continue with -r {next}:{to}]"
                )?;
            }
        }
    } else if from < to {
        selected.reverse();
    }
    if let Some(warning) = history.warning {
        writeln!(text, "[{warning}]")?;
    }
    for entry in selected.into_iter().take(limit) {
        writeln!(
            text,
            "r{} | {} | {}\n{}",
            entry.number, entry.author, entry.date, entry.msg
        )?;
        if q.verbose {
            for change in &entry.paths.items {
                writeln!(text, "  {} {}", change.action, change.path)?;
            }
        }
    }
    Ok(text)
}
