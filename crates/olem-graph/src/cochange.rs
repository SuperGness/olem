use crate::svn_history::History;
use anyhow::{Context, Result, ensure};
use olem_proto::git::try_git_readonly;
use olem_proto::git_snapshot::is_sensitive_git_path;
use olem_proto::{
    CoChangeExample, CoChangeMatch, EdgeSource, RepoIdentity, VcsKind, norm_rel_path_cow,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::path::Path;
use std::sync::Arc;

pub const COCHANGE_MAX_COMMITS: usize = 1_000;
pub const COCHANGE_MAX_FILES_PER_COMMIT: usize = 30;
pub const COCHANGE_MIN_SUPPORT: usize = 3;
pub const COCHANGE_MIN_CONFIDENCE: f64 = 0.75;

const COCHANGE_EXAMPLE_MATCHES: usize = 3;
const COCHANGE_EXAMPLES_PER_MATCH: usize = 2;
const COCHANGE_EXAMPLE_LINES: usize = 4;
const COCHANGE_EXAMPLE_LINE_CHARS: usize = 120;
const MAX_BLOB_DIFF_BYTES: usize = 256 * 1024;
const COCHANGE_CACHE_MAX_ENTRIES: usize = 32;

type CoChangeCache = Vec<(String, Arc<[CoChangeMatch]>)>;
static CACHE: olem_proto::Lock<CoChangeCache> = olem_proto::Lock::new(Vec::new());

fn cochange_cache_key(root: &Path, head_id: &str, targets: &[String]) -> String {
    let mut key = root.to_string_lossy().into_owned();
    key.push('\0');
    key.push_str(head_id);
    for target in targets {
        key.push('\0');
        key.push_str(target);
    }
    key
}

fn cache_cochanges(key: String, matches: &[CoChangeMatch]) {
    let entry = (key, Arc::from(matches));
    let mut cache = CACHE.lock();
    if let Some(pos) = cache.iter().position(|(existing, _)| existing == &entry.0) {
        cache.remove(pos);
    }
    cache.insert(0, entry);
    cache.truncate(COCHANGE_CACHE_MAX_ENTRIES);
}

fn cached_pairs(key: &str) -> Option<Vec<CoChangeMatch>> {
    let pairs = {
        let mut cache = CACHE.lock();
        let pos = cache.iter().position(|(stored, _)| stored == key)?;
        cache[..=pos].rotate_right(1);
        Arc::clone(&cache[0].1)
    };
    Some(pairs.to_vec())
}

/// Check loose branch refs before starting Git. Packed or symbolic refs and
/// unfamiliar layouts are left to Git. Never cache an unborn branch by name.
fn lookup_head(repo: &RepoIdentity, targets: &[String]) -> Option<Vec<CoChangeMatch>> {
    use std::io::Read;
    let read = |path: &Path| -> std::io::Result<String> {
        let (file, _) = olem_proto::encoding::open_regular_file(path)?;
        let mut text = String::new();
        file.take(1024).read_to_string(&mut text)?;
        Ok(text)
    };
    let head = read(&repo.git_dir.join("HEAD")).ok()?;
    let oid = if let Some(branch) = head.trim_end().strip_prefix("ref: refs/heads/") {
        if branch.contains(['\\', ':']) || branch.split('/').any(|p| matches!(p, "" | "." | "..")) {
            return None;
        }
        match read(&repo.common_dir.join("refs/heads").join(branch)) {
            Ok(value) => value,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && !repo.common_dir.join("packed-refs").try_exists().ok()?
                    && !repo.common_dir.join("reftable").try_exists().ok()? =>
            {
                return Some(Vec::new());
            }
            Err(_) => return None,
        }
    } else {
        head
    };
    let oid = oid.trim_end();
    if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    cached_pairs(&cochange_cache_key(&repo.worktree_root, oid, targets))
}

pub fn compute_cochanges(root: &Path, target_files: &[String]) -> Result<Vec<CoChangeMatch>> {
    let mut warnings = Vec::new();
    let matches = compute_cochanges_with_warnings(root, target_files, &mut warnings)?;
    for warning in warnings {
        olem_proto::log_daemon_event("warn", "cochange", &warning);
    }
    Ok(matches)
}

pub fn compute_cochanges_with_warnings(
    root: &Path,
    target_files: &[String],
    warnings: &mut Vec<String>,
) -> Result<Vec<CoChangeMatch>> {
    if target_files.is_empty() {
        return Ok(Vec::new());
    }

    let mut target_list: Vec<_> = target_files
        .iter()
        .map(|s| norm_rel_path_cow(s))
        .filter(|s| !s.is_empty() && !is_sensitive_git_path(s))
        .map(|s| s.into_owned())
        .collect();
    ensure!(
        !target_list.iter().any(|s| s.contains('\0')),
        "co-change path contains a NUL byte"
    );
    target_list.sort_unstable();
    target_list.dedup();
    if target_list.is_empty() {
        return Ok(Vec::new());
    }

    if olem_proto::svn::working_copy_root(root).is_some() {
        return Ok(svn_cochanges(root, &target_list, warnings));
    }
    let repo = olem_proto::discover_repo_fast(root);
    if repo.is_git_repo {
        return Ok(git_cochanges(&repo, &target_list, warnings));
    }

    // Group by checkout and return paths relative to the container.
    let topo = olem_proto::discover_container_topology(root);
    let mut grouped = BTreeMap::new();
    for t in &target_list {
        if let Some((sub, inner)) = topo.subrepo_for_rel_path(t)
            && matches!(sub.vcs, VcsKind::Git | VcsKind::Svn)
            && !inner.is_empty()
        {
            grouped
                .entry(&sub.rel_prefix)
                .or_insert_with(|| (sub, Vec::new()))
                .1
                .push(inner);
        }
    }
    let mut merged = Vec::new();
    for (prefix, (sub, targets)) in grouped {
        let pairs = if sub.vcs == VcsKind::Svn {
            svn_cochanges(&sub.abs_root, &targets, warnings)
        } else {
            let repo = olem_proto::discover_repo_fast(&sub.abs_root);
            if !repo.is_git_repo {
                warnings.push(format!(
                    "Git history unavailable in {prefix}: checkout not found"
                ));
                continue;
            }
            git_cochanges(&repo, &targets, warnings)
        };
        for mut pair in pairs {
            pair.target_file = format!("{prefix}/{}", pair.target_file);
            pair.co_file = format!("{prefix}/{}", pair.co_file);
            merged.push(pair);
        }
    }
    merged.sort_by(compare_matches);
    Ok(merged)
}

fn svn_cochanges(
    root: &Path,
    targets: &[String],
    warnings: &mut Vec<String>,
) -> Vec<CoChangeMatch> {
    let history =
        olem_proto::svn::WorkingCopy::open(root).and_then(|wc| History::load(root, &wc, false));
    let history = match history {
        Ok(history) => history,
        Err(err) => {
            warnings.push(format!(
                "SVN history unavailable in {}: {err:#}",
                root.display()
            ));
            return vec![];
        }
    };
    warnings.extend(history.warning);
    let commits = history
        .entries
        .iter()
        .filter(|rev| rev.file_count <= COCHANGE_MAX_FILES_PER_COMMIT)
        .map(|rev| {
            let files = rev
                .paths
                .items
                .iter()
                .filter(|change| change.kind != "dir")
                .map(|change| change.path.as_str());
            (rev, files)
        });
    score_commits(targets, commits, EdgeSource::SvnCoChange, |wanted| {
        wanted
            .iter()
            .map(|&(idx, rev, _)| {
                (
                    idx,
                    CoChangeExample {
                        commit: format!("r{}", rev.number),
                        subject: rev
                            .msg
                            .lines()
                            .next()
                            .unwrap_or_default()
                            .chars()
                            .take(COCHANGE_EXAMPLE_LINE_CHARS)
                            .collect(),
                        lines: Vec::new(),
                    },
                )
            })
            .collect()
    })
}

fn git_cochanges(
    repo: &RepoIdentity,
    targets: &[String],
    warnings: &mut Vec<String>,
) -> Vec<CoChangeMatch> {
    match compute_cochanges_in_repo(repo, targets, warnings) {
        Ok(matches) => matches,
        Err(err) => {
            warnings.push(format!(
                "Git history unavailable in {}: {err:#}",
                repo.worktree_root.display()
            ));
            Vec::new()
        }
    }
}

fn compute_cochanges_in_repo(
    repo: &RepoIdentity,
    target_list: &[String],
    warnings: &mut Vec<String>,
) -> Result<Vec<CoChangeMatch>> {
    let root = repo.worktree_root.as_path();
    // Fetching more history can change a shallow window without moving HEAD.
    let shallow = match std::fs::read_to_string(repo.common_dir.join("shallow")) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err).context("stage=git_history read shallow boundaries"),
    };
    let cacheable = shallow.is_none();
    if cacheable && let Some(matches) = lookup_head(repo, target_list) {
        return Ok(matches);
    }
    let max_count = format!("--max-count={COCHANGE_MAX_COMMITS}");
    let window = try_git_readonly(root, &["rev-list", "--parents", &max_count, "HEAD"], None)?;
    let window = std::str::from_utf8(&window).context("invalid Git revision list")?;
    let head_id = window
        .split_ascii_whitespace()
        .next()
        .context("empty Git revision list")?;
    let cache_key = cochange_cache_key(root, head_id, target_list);
    if cacheable && let Some(matches) = cached_pairs(&cache_key) {
        return Ok(matches);
    }

    // Exclude parents outside the window. An unknown shallow parent is not an empty tree.
    let in_window: HashSet<_> = window
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().next())
        .collect();
    let mut stdin = format!("{head_id}\n");
    let mut excluded = HashSet::new();
    for parent in window
        .lines()
        .flat_map(|line| line.split_ascii_whitespace().skip(1))
    {
        if !in_window.contains(parent) && excluded.insert(parent) {
            writeln!(stdin, "^{parent}")?;
        }
    }
    stdin.push_str("--\n");
    let mut args = vec![
        "log",
        "--stdin",
        "--no-merges",
        "--full-history",
        "--full-diff",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--no-show-signature",
        "--name-status",
        "-z",
        "--format=%x00%H",
        "--",
    ];
    for path in target_list {
        // --stdin is line based. Literal paths with newlines must travel as arguments.
        if path.contains(['\n', '\r']) {
            args.push(path);
        } else {
            writeln!(stdin, "{path}")?;
        }
    }
    let log = try_git_readonly(root, &args, Some(stdin.into_bytes()))?;
    let shallow: HashSet<_> = shallow
        .as_deref()
        .into_iter()
        .flat_map(str::lines)
        .collect();
    let log = std::str::from_utf8(&log).context("stage=git_history non-UTF-8 path in git log")?;
    // With -z, only a commit boundary can have two consecutive NUL bytes.
    let mut revisions = Vec::new();
    for record in log
        .trim_matches('\0')
        .split("\0\0")
        .filter(|r| !r.is_empty())
    {
        let (id, changes) = record
            .split_once("\0\n")
            .context("stage=git_history malformed git log record")?;
        if in_window.contains(id) && !shallow.contains(id) {
            revisions.push(GitRevision { id, changes });
        }
    }
    let commits = revisions
        .iter()
        .map(|rev| (rev, rev.changes().map(|(_, path)| path)));
    let before = warnings.len();
    let result = score_commits(target_list, commits, EdgeSource::GitCoChange, |wanted| {
        match cochange_examples(root, wanted, warnings) {
            Ok(examples) => examples,
            Err(err) => {
                warnings.push(format!(
                    "Git co-change examples unavailable in {}: {err:#}",
                    root.display()
                ));
                Vec::new()
            }
        }
    });
    if cacheable && warnings.len() == before {
        cache_cochanges(cache_key, &result);
    }
    Ok(result)
}

fn compare_matches(a: &CoChangeMatch, b: &CoChangeMatch) -> std::cmp::Ordering {
    b.confidence
        .total_cmp(&a.confidence)
        .then_with(|| b.support.cmp(&a.support))
        .then_with(|| a.co_file.cmp(&b.co_file))
        .then_with(|| a.target_file.cmp(&b.target_file))
}

fn score_commits<'a, Id: Copy, Files: Iterator<Item = &'a str>>(
    target_list: &[String],
    commits: impl Iterator<Item = (Id, Files)>,
    source: EdgeSource,
    examples: impl FnOnce(&[(usize, Id, &str)]) -> Vec<(usize, CoChangeExample)>,
) -> Vec<CoChangeMatch> {
    let mut totals: HashMap<_, usize> = target_list.iter().map(|t| (t.as_str(), 0)).collect();
    let mut pairs = HashMap::new();
    let mut touched = HashSet::with_capacity(COCHANGE_MAX_FILES_PER_COMMIT + 1);
    'commits: for (id, paths) in commits {
        touched.clear();
        for path in paths {
            touched.insert(path);
            if touched.len() > COCHANGE_MAX_FILES_PER_COMMIT {
                continue 'commits;
            }
        }
        for &target in &touched {
            let Some(total) = totals.get_mut(target) else {
                continue;
            };
            *total += 1;
            for &peer in &touched {
                if target == peer {
                    continue;
                }
                let (support, samples) = pairs
                    .entry((target, peer))
                    .or_insert((0usize, [None; COCHANGE_EXAMPLES_PER_MATCH]));
                if let Some(slot) = samples.get_mut(*support) {
                    *slot = Some(id);
                }
                *support += 1;
            }
        }
    }

    let mut matches = Vec::new();
    for ((target, peer), (support, samples)) in pairs {
        if support < COCHANGE_MIN_SUPPORT {
            continue;
        }
        let total_target_commits = totals[target];
        let confidence = support as f64 / total_target_commits as f64;
        if confidence >= COCHANGE_MIN_CONFIDENCE && !is_sensitive_git_path(peer) {
            matches.push((
                samples,
                CoChangeMatch {
                    source,
                    target_file: target.to_owned(),
                    co_file: peer.to_owned(),
                    support,
                    total_target_commits,
                    confidence,
                    examples: Vec::new(),
                },
            ));
        }
    }
    matches.sort_by(|a, b| compare_matches(&a.1, &b.1));
    let wanted: Vec<_> = matches
        .iter()
        .take(COCHANGE_EXAMPLE_MATCHES)
        .enumerate()
        .flat_map(|(i, (samples, pair))| {
            samples
                .iter()
                .flatten()
                .map(move |&id| (i, id, pair.co_file.as_str()))
        })
        .collect();
    for (i, example) in examples(&wanted) {
        matches[i].1.examples.push(example);
    }
    matches.into_iter().map(|(_, pair)| pair).collect()
}

struct GitRevision<'a> {
    id: &'a str,
    changes: &'a str,
}

impl<'a> GitRevision<'a> {
    // --no-renames --name-status -z emits one status and one path per change.
    fn changes(&self) -> impl Iterator<Item = (&'a str, &'a str)> {
        let mut fields = self.changes.split('\0');
        std::iter::from_fn(move || Some((fields.next()?, fields.next()?)))
    }
}

/// Ask for sizes before transferring any content. Never present an unavailable
/// object as an empty file, including in partial clones without a local blob.
fn cochange_examples(
    root: &Path,
    wanted: &[(usize, &GitRevision<'_>, &str)],
    warnings: &mut Vec<String>,
) -> Result<Vec<(usize, CoChangeExample)>> {
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec!["cat-file", "--batch-check"];
    let sep = if wanted
        .iter()
        .any(|(_, _, path)| path.contains(['\n', '\r']))
    {
        args.push("-Z");
        '\0'
    } else {
        '\n'
    };
    // Several targets can name the same peer in the same commit. Read and
    // redact that change once, then restore each target's own sample order.
    let mut changes = HashMap::new();
    let mut unique = Vec::new();
    let mut specs = String::new();
    for &(_, rev, file) in wanted {
        let oid = rev.id;
        if changes.insert((oid, file), None).is_some() {
            continue;
        }
        unique.push((rev, file));
        write!(specs, "{oid}{sep}{oid}^:{file}{sep}{oid}:{file}{sep}")?;
    }
    let metadata = try_git_readonly(root, &args, Some(specs.into_bytes()))?;
    let headers: Vec<_> = std::str::from_utf8(&metadata)?
        .split_terminator(sep)
        .collect();
    ensure!(
        headers.len() == unique.len() * 3,
        "git cat-file returned an incomplete object list"
    );
    let mut request = String::new();
    let mut selected = Vec::new();
    let mut missing = None;
    'examples: for ((rev, file), group) in unique.into_iter().zip(headers.chunks_exact(3)) {
        let commit = rev.id;
        let mut frames = [None; 3];
        for (i, &header) in group.iter().enumerate() {
            if header.ends_with(" missing") {
                let change = rev.changes().find(|&(_, path)| path == file);
                if matches!((i, change), (1, Some(("A", _))) | (2, Some(("D", _)))) {
                    continue;
                }
                missing.get_or_insert(commit);
                continue 'examples;
            }
            let (oid, tail) = header.split_once(' ').context("missing Git object ID")?;
            let (kind, size) = tail.split_once(' ').context("missing Git object size")?;
            let size: usize = size.parse().context("invalid Git object size")?;
            if size > MAX_BLOB_DIFF_BYTES || (i != 0 && kind != "blob") {
                continue 'examples;
            }
            ensure!(
                i != 0 || (kind == "commit" && oid == commit),
                "unexpected Git commit"
            );
            frames[i] = Some((oid, header, size));
        }
        for (oid, _, _) in frames.iter().flatten() {
            writeln!(request, "{oid}")?;
        }
        selected.push((commit, file, frames));
    }
    if let Some(commit) = missing {
        warnings.push(format!(
            "stage=git_history missing Git object in {} at {commit}, affected examples omitted",
            root.display()
        ));
    }
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = try_git_readonly(root, &["cat-file", "--batch"], Some(request.into_bytes()))?;
    let mut rest = bytes.as_slice();
    for (oid, file, frames) in selected {
        let mut objects = [&[][..]; 3];
        for (object, frame) in objects.iter_mut().zip(frames) {
            let Some((_, header, size)) = frame else {
                continue;
            };
            let (data, tail) = rest
                .strip_prefix(header.as_bytes())
                .and_then(|b| b.strip_prefix(b"\n"))
                .and_then(|b| b.split_at_checked(size))
                .context("git cat-file returned a mismatched or truncated object")?;
            *object = data;
            rest = tail
                .strip_prefix(b"\n")
                .context("missing Git object separator")?;
        }
        let [commit, old, new] = objects;
        changes.insert((oid, file), cochange_example(oid, commit, old, new));
    }
    ensure!(rest.is_empty(), "unexpected trailing Git object data");
    Ok(wanted
        .iter()
        .filter_map(|&(index, rev, file)| {
            changes[&(rev.id, file)]
                .as_ref()
                .map(|sample| (index, sample.clone()))
        })
        .collect())
}

fn cochange_example(oid: &str, commit: &[u8], old: &[u8], new: &[u8]) -> Option<CoChangeExample> {
    if old == new || old.contains(&0) || new.contains(&0) {
        return None;
    }
    let old_text = String::from_utf8_lossy(old);
    let new_text = String::from_utf8_lossy(new);
    // Dropping unchanged lines can separate a multiline credential from its key.
    let old_text = olem_proto::redact::redact_secrets_cow(&old_text).0;
    let new_text = olem_proto::redact::redact_secrets_cow(&new_text).0;
    let mut lines = Vec::with_capacity(COCHANGE_EXAMPLE_LINES);
    for (prefix, side, other) in [("-", &old_text, &new_text), ("+", &new_text, &old_text)] {
        if lines.len() == COCHANGE_EXAMPLE_LINES {
            break;
        }
        let other: HashSet<_> = other.lines().collect();
        for line in side.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !other.contains(line) {
                let clipped: String = trimmed.chars().take(COCHANGE_EXAMPLE_LINE_CHARS).collect();
                lines.push(format!("{prefix} {clipped}"));
                if lines.len() == COCHANGE_EXAMPLE_LINES {
                    break;
                }
            }
        }
    }
    if lines.is_empty() {
        return None;
    }
    let commit = String::from_utf8_lossy(commit);
    let message = commit.split_once("\n\n")?.1;
    let subject = olem_proto::redact::redact_secrets_cow(message)
        .0
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    Some(CoChangeExample {
        commit: oid.get(..7).unwrap_or(oid).to_string(),
        subject,
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git(root: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn commit_all(root: &Path, msg: &str) {
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", msg]);
    }

    fn init_repo() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        (dir, root)
    }

    fn build_history(root: &Path) {
        write(root, "a/b/t.rs", "fn t() { 1 }\n");
        write(root, "a/b/co.rs", "fn co() { 1 }\n");
        commit_all(root, "add t and co");
        write(root, "z/other.rs", "fn other() {}\n");
        commit_all(root, "root-level unrelated");
        write(root, "a/x.rs", "fn x() {}\n");
        commit_all(root, "unrelated under a/");
        write(root, "a/b/t.rs", "fn t() { 2 }\n");
        write(root, "a/b/co.rs", "fn co() { 2 }\n");
        commit_all(root, "t+co 1");
        write(root, "a/b/t.rs", "fn t() { 3 }\n");
        write(root, "a/b/co.rs", "fn co() { 3 }\n");
        commit_all(root, "t+co 2");
        write(root, "a/b/t.rs", "fn t() { 4 }\n");
        commit_all(root, "t only");
        std::fs::remove_file(root.join("a/b/t.rs")).unwrap();
        commit_all(root, "delete t");
        write(root, "a/b/t.rs", "fn t() { 5 }\n");
        write(root, "a/b/co.rs", "fn co() { 4 }\n");
        commit_all(root, "re-add t, change co");
        std::fs::remove_dir_all(root.join("a/b")).unwrap();
        write(root, "a/b", "now a file\n");
        commit_all(root, "directory a/b becomes a file");
        std::fs::remove_file(root.join("a/b")).unwrap();
        write(root, "a/b/t.rs", "fn t() { 6 }\n");
        write(root, "a/b/co.rs", "fn co() { 5 }\n");
        commit_all(root, "restore directory with t+co");
        write(root, "top.rs", "fn top() {}\n");
        commit_all(root, "top only");
    }

    #[test]
    fn pair_is_mined_across_directory_file_flips_and_examples_are_read() {
        let (_dir, root) = init_repo();
        build_history(&root);

        // t.rs is touched by commits 1, 4, 5, 6, 7, 8, 9, 10 (total 8); co.rs is touched together
        // with it by 1, 4, 5, 8, 9, 10 (support 6); commits 6 and 7 touch t.rs without co.rs.
        let matches = compute_cochanges(&root, &["a/b/t.rs".to_string()]).unwrap();
        let pair = matches
            .iter()
            .find(|m| m.co_file == "a/b/co.rs")
            .unwrap_or_else(|| panic!("pair missing: {matches:?}"));
        assert_eq!(pair.target_file, "a/b/t.rs");
        assert_eq!(pair.support, 6);
        assert_eq!(pair.total_target_commits, 8);
        assert!((pair.confidence - 0.75).abs() < 1e-9);
        assert!(!pair.examples.is_empty());
        let ex = &pair.examples[0];
        assert_eq!(ex.commit.len(), 7);
        assert_eq!(ex.subject, "restore directory with t+co");
        assert_eq!(ex.lines, ["+ fn co() { 5 }"]);
        assert!(
            compute_cochanges(&root, &["nope/deep/x.rs".to_string()])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unavailable_git_history_is_distinct_from_an_empty_repository() {
        let (_dir, root) = init_repo();
        let targets = ["a.rs".into()];
        let mut warnings = Vec::new();
        assert!(
            compute_cochanges_with_warnings(&root, &targets, &mut warnings)
                .unwrap()
                .is_empty()
        );
        assert!(warnings.is_empty());
        // A syntactically valid detached HEAD whose object is unavailable locally.
        write(&root, ".git/HEAD", &format!("{}\n", "1".repeat(40)));
        assert!(
            compute_cochanges_with_warnings(&root, &targets, &mut warnings)
                .unwrap()
                .is_empty()
        );
        assert!(
            warnings
                .iter()
                .any(|message| message.contains("rev-list") && message.contains("exit=")),
            "{warnings:?}"
        );
    }

    #[test]
    fn example_redacts_whole_documents_before_removing_context_or_clipping() {
        let settings = |version| {
            format!("db:\n  password: |\n    hidden-value-{version}\n  port: {version}\n")
        };
        let example = cochange_example(
            "1234567",
            b"tree example\n\npassword=hidden-subject\n",
            settings(1).as_bytes(),
            settings(2).as_bytes(),
        )
        .unwrap();
        assert_eq!(example.lines, ["- port: 1", "+ port: 2"]);
        assert!(!example.subject.contains("hidden-subject"));
    }

    #[test]
    fn missing_history_blob_is_not_a_file_addition_and_can_be_retried() {
        let (_dir, root) = init_repo();
        for i in 1..=3 {
            write(&root, "target.rs", &format!("version {i}"));
            write(&root, "peer.txt", &format!("peer {i}"));
            write(&root, "valid.txt", &format!("valid {i}"));
            commit_all(&root, &format!("change {i}"));
        }
        let oid = try_git_readonly(&root, &["rev-parse", "HEAD^:peer.txt"], None).unwrap();
        let oid = std::str::from_utf8(&oid).unwrap().trim();
        let blob = root.join(".git/objects").join(&oid[..2]).join(&oid[2..]);
        let saved = root.join("missing-object");
        std::fs::rename(&blob, &saved).unwrap();
        let targets = ["target.rs".into()];
        let mut warnings = Vec::new();
        let pairs = compute_cochanges_with_warnings(&root, &targets, &mut warnings).unwrap();
        assert_eq!(pairs[0].support, 3);
        assert!(pairs[0].examples.is_empty(), "{:?}", pairs[0]);
        assert_eq!(pairs[1].examples[0].lines, ["- valid 2", "+ valid 3"]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("missing Git object"), "{warnings:?}");
        std::fs::rename(saved, blob).unwrap();
        let pairs = compute_cochanges(&root, &targets).unwrap();
        assert_eq!(pairs[0].examples[0].lines, ["- peer 2", "+ peer 3"]);
    }

    #[test]
    fn protected_and_oversized_peers_do_not_supply_misleading_examples() {
        let (_dir, root) = init_repo();
        let large = "x".repeat(MAX_BLOB_DIFF_BYTES + 1);
        for (i, body) in ["initial", &large, "final"].into_iter().enumerate() {
            write(&root, "target.rs", &format!("version {i}"));
            write(&root, "a.txt", body);
            write(&root, ".env/private.txt", &format!("private {i}"));
            write(&root, "b.rs", &format!("peer {i}"));
            commit_all(&root, &format!("change {i}"));
        }
        let pairs = compute_cochanges(&root, &["target.rs".into()]).unwrap();
        assert_eq!(
            pairs.iter().map(|m| m.co_file.as_str()).collect::<Vec<_>>(),
            ["a.txt", "b.rs"]
        );
        assert_eq!(pairs[0].support, 3);
        assert!(pairs[0].examples.is_empty(), "{:?}", pairs[0]);
        assert_eq!(pairs[1].examples[0].lines, ["- peer 1", "+ peer 2"]);
    }

    #[cfg(unix)]
    #[test]
    fn git_path_bytes_do_not_split_commit_records_or_shift_examples() {
        let (_dir, root) = init_repo();
        let names = ["a\u{1}b.txt", "c\nd.txt", "peer.rs", "target.rs"];
        for i in 1..=3 {
            for (j, name) in names.iter().enumerate() {
                write(&root, name, &format!("file {j} change {i}"));
            }
            commit_all(&root, &format!("change {i}"));
        }
        let pairs = compute_cochanges(&root, &["target.rs".into()]).unwrap();
        assert_eq!(
            pairs.iter().map(|m| m.co_file.as_str()).collect::<Vec<_>>(),
            &names[..3]
        );
        for (j, pair) in pairs.iter().enumerate() {
            assert_eq!(pair.support, 3);
            assert_eq!(
                pair.examples[0].lines,
                [
                    format!("- file {j} change 2"),
                    format!("+ file {j} change 3")
                ]
            );
        }
    }

    #[test]
    fn loose_head_cache_tracks_new_commits_and_falls_back_to_packed_refs() {
        let (_dir, root) = init_repo();
        let targets = ["a.rs".into()];
        let repo = olem_proto::discover_repo_fast(&root);
        assert!(compute_cochanges(&root, &targets).unwrap().is_empty());
        for value in ["one", "two", "three"] {
            write(&root, "a.rs", value);
            write(&root, "b.rs", value);
            commit_all(&root, value);
        }
        let support = || compute_cochanges(&root, &targets).unwrap()[0].support;
        assert_eq!(support(), 3);
        assert_eq!(lookup_head(&repo, &targets).unwrap()[0].support, 3);
        git(&root, &["pack-refs", "--all", "--prune"]);
        assert_eq!(support(), 3);
        write(&root, "a.rs", "four");
        write(&root, "b.rs", "four");
        commit_all(&root, "four");
        assert!(lookup_head(&repo, &targets).is_none());
        assert_eq!(support(), 4);
        git(&root, &["checkout", "--detach", "HEAD~1"]);
        assert_eq!(support(), 3);
    }

    #[test]
    fn shallow_boundary_is_not_an_initial_commit() {
        let (_dir, root) = init_repo();
        write(&root, "a.rs", "base");
        write(&root, "b.rs", "base");
        commit_all(&root, "base");
        write(&root, "other.rs", "unrelated");
        commit_all(&root, "boundary");
        for version in ["one", "two"] {
            write(&root, "a.rs", version);
            write(&root, "b.rs", version);
            commit_all(&root, version);
        }
        git(&root, &["clone", "--no-local", "--depth=3", ".", "shallow"]);
        let pairs = compute_cochanges(&root.join("shallow"), &["a.rs".into()]).unwrap();
        assert!(pairs.is_empty(), "only two known joint changes: {pairs:?}");
        let clone = root.join("shallow");
        git(&clone, &["fetch", "--unshallow"]);
        let pairs = compute_cochanges(&clone, &["a.rs".into()]).unwrap();
        assert_eq!(pairs[0].support, 3);
    }

    #[test]
    fn merge_commits_are_skipped_when_mining() {
        let (_dir, root) = init_repo();
        let lines = |a: &str, b: &str, c: &str| format!("{a}\nmid\n{b}\nmid2\n{c}\n");
        write(&root, "a/t.rs", &lines("t0", "t0", "t0"));
        write(&root, "a/co.rs", &lines("c0", "c0", "c0"));
        commit_all(&root, "base");
        write(&root, "a/t.rs", &lines("t1", "t0", "t0"));
        write(&root, "a/co.rs", &lines("c1", "c0", "c0"));
        commit_all(&root, "c2");
        write(&root, "a/t.rs", &lines("t2", "t0", "t0"));
        write(&root, "a/co.rs", &lines("c2", "c0", "c0"));
        commit_all(&root, "c3");
        git(&root, &["checkout", "-q", "-b", "feat"]);
        write(&root, "a/t.rs", &lines("t2", "t0", "tF"));
        write(&root, "a/co.rs", &lines("c2", "c0", "cF"));
        commit_all(&root, "feat change");
        git(&root, &["checkout", "-q", "main"]);
        write(&root, "a/t.rs", &lines("tM", "t0", "t0"));
        write(&root, "a/co.rs", &lines("cM", "c0", "c0"));
        commit_all(&root, "main change");
        git(
            &root,
            &["merge", "-q", "--no-ff", "-m", "merge feat", "feat"],
        );

        // Commits touching both files: base, c2, c3, feat change, main change = 5. The merge
        // commit also differs from its first parent in both files but must be skipped.
        let matches = compute_cochanges(&root, &["a/t.rs".to_string()]).unwrap();
        let pair = matches.iter().find(|m| m.co_file == "a/co.rs").unwrap();
        assert_eq!(pair.support, 5);
        assert_eq!(pair.total_target_commits, 5);
        assert!((pair.confidence - 1.0).abs() < 1e-9);
    }

    #[test]
    fn shared_examples_keep_each_targets_commit_order() {
        let (_dir, root) = init_repo();
        for version in 1..=4 {
            let body = format!("version {version}\n");
            write(&root, "peer.txt", &body);
            if version != 4 {
                write(&root, "t.rs", &body);
            }
            if version != 2 {
                write(&root, "u.rs", &body);
            }
            commit_all(&root, &format!("sync {version}"));
        }
        let pairs = compute_cochanges(&root, &["t.rs".into(), "u.rs".into()]).unwrap();
        assert_eq!(pairs.len(), 2);
        for (pair, (target, versions)) in pairs.iter().zip([("t.rs", [3, 2]), ("u.rs", [4, 3])]) {
            assert_eq!(pair.target_file, target);
            assert_eq!(pair.co_file, "peer.txt");
            assert_eq!(pair.examples.len(), 2);
            for (example, version) in pair.examples.iter().zip(versions) {
                assert_eq!(example.subject, format!("sync {version}"));
                assert_eq!(
                    example.lines,
                    [
                        format!("- version {}", version - 1),
                        format!("+ version {version}")
                    ]
                );
            }
        }
    }

    #[test]
    fn shared_prefix_multi_target_and_input_normalization_produce_identical_matches() {
        let (_dir, root) = init_repo();
        for i in 0..4 {
            write(&root, "a/b/t.rs", &format!("pub fn t() {{ {i} }}\n"));
            write(&root, "a/b/u.rs", &format!("pub fn u() {{ {i} }}\n"));
            write(&root, "a/x.rs", &format!("pub fn x() {{ {i} }}\n"));
            commit_all(&root, &format!("sync {i}"));
        }
        let clean =
            compute_cochanges(&root, &["a/b/t.rs".to_string(), "a/b/u.rs".to_string()]).unwrap();
        let messy = compute_cochanges(
            &root,
            &["./a\\b\\t.rs".to_string(), "././a/b\\u.rs".to_string()],
        )
        .unwrap();
        assert_eq!(clean.len(), messy.len());
        for (a, b) in clean.iter().zip(&messy) {
            assert_eq!(a.target_file, b.target_file);
            assert_eq!(a.co_file, b.co_file);
            assert_eq!(a.support, b.support);
            assert_eq!(a.total_target_commits, b.total_target_commits);
        }
        assert!(
            clean
                .iter()
                .any(|m| m.target_file == "a/b/t.rs" && m.co_file == "a/x.rs")
        );
        assert!(
            clean
                .iter()
                .any(|m| m.target_file == "a/b/u.rs" && m.co_file == "a/x.rs")
        );
    }

    #[test]
    fn compute_cochanges_drills_into_nested_git_subrepo_and_preserves_container_rel_paths() {
        let container = tempfile::tempdir().unwrap();
        let backend = container.path().join("backend");
        std::fs::create_dir_all(&backend).unwrap();
        git(&backend, &["init", "-q"]);
        git(&backend, &["config", "user.email", "t@example.com"]);
        git(&backend, &["config", "user.name", "t"]);

        for i in 0..4 {
            write(
                &backend,
                "src/auth.rs",
                &format!("pub fn auth() {{ {i} }}\n"),
            );
            write(
                &backend,
                "src/session.rs",
                &format!("pub fn session() {{ {i} }}\n"),
            );
            commit_all(&backend, &format!("cochange {i}"));
        }

        let matches =
            compute_cochanges(container.path(), &["backend/src/auth.rs".to_string()]).unwrap();
        assert!(
            matches.iter().any(|m| {
                m.target_file == "backend/src/auth.rs"
                    && m.co_file == "backend/src/session.rs"
                    && m.support == 4
            }),
            "expected container-relative co-change match from nested subrepo, got: {matches:?}"
        );
    }
}
