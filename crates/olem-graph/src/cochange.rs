use anyhow::Result;
use olem_proto::{CoChangeExample, CoChangeMatch, RepoIdentity, git_readonly, norm_rel_path_cow};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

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

type CoChangeCache = Vec<(String, Vec<CoChangeMatch>)>;

fn cochange_cache() -> &'static Mutex<CoChangeCache> {
    static CACHE: OnceLock<Mutex<CoChangeCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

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
    let Ok(mut cache) = cochange_cache().lock() else {
        return;
    };
    if let Some(pos) = cache.iter().position(|(existing, _)| existing == &key) {
        cache.remove(pos);
    }
    cache.insert(0, (key, matches.to_vec()));
    cache.truncate(COCHANGE_CACHE_MAX_ENTRIES);
}

fn cached_pairs(key: &str) -> Option<Vec<CoChangeMatch>> {
    let mut cache = cochange_cache().lock().ok()?;
    let pos = cache.iter().position(|(stored, _)| stored == key)?;
    cache[..=pos].rotate_right(1);
    Some(cache[0].1.clone())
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

/// Computes Git historical co-change coupling for `target_files` with three `git` calls:
/// - `rev-list` bounds the window to `COCHANGE_MAX_COMMITS` (1,000) commits from `HEAD`.
/// - `log --full-diff -- <targets>` lists every file of only the window commits touching a target.
/// - Skips merge commits, shallow-boundary commits and bulk commits touching `> 30` files.
/// - Reads example blobs and subjects through one `cat-file --batch`.
pub fn compute_cochanges(root: &Path, target_files: &[String]) -> Result<Vec<CoChangeMatch>> {
    if target_files.is_empty() {
        return Ok(Vec::new());
    }

    let mut target_list = Vec::with_capacity(target_files.len());
    let mut target_set = HashSet::with_capacity(target_files.len());
    for s in target_files {
        let norm = norm_rel_path_cow(s);
        if !norm.is_empty() && target_set.insert(norm.clone()) {
            target_list.push(norm.into_owned());
        }
    }
    drop(target_set);
    if target_list.is_empty() {
        return Ok(Vec::new());
    }

    let repo = olem_proto::discover_repo_fast(root);
    if repo.is_git_repo {
        return compute_cochanges_in_repo(&repo, &target_list);
    }

    // Non-Git container workspace: drill down into nested Git subrepos and re-prefix results
    // relative to the container root so callers keep a consistent path base.
    let topo = olem_proto::discover_container_topology(root);
    if topo.subrepos.is_empty() {
        return Ok(Vec::new());
    }
    let mut grouped: std::collections::BTreeMap<usize, Vec<String>> =
        std::collections::BTreeMap::new();
    for t in &target_list {
        if let Some((sub, inner)) = topo.subrepo_for_rel_path(t)
            && sub.vcs == olem_proto::VcsKind::Git
            && !inner.is_empty()
            && let Some(sub_idx) = topo
                .subrepos
                .iter()
                .position(|s| s.rel_prefix == sub.rel_prefix)
        {
            grouped.entry(sub_idx).or_default().push(inner);
        }
    }
    if grouped.is_empty() {
        return Ok(Vec::new());
    }
    let mut merged: Vec<CoChangeMatch> = Vec::new();
    for (sub_idx, sub_targets) in grouped {
        let sub = &topo.subrepos[sub_idx];
        let sub_repo = olem_proto::discover_repo_fast(&sub.abs_root);
        if !sub_repo.is_git_repo {
            continue;
        }
        let sub_matches = compute_cochanges_in_repo(&sub_repo, &sub_targets)?;
        for mut m in sub_matches {
            m.target_file = format!("{}/{}", sub.rel_prefix, m.target_file);
            m.co_file = format!("{}/{}", sub.rel_prefix, m.co_file);
            merged.push(m);
        }
    }
    merged.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.support.cmp(&a.support))
            .then_with(|| a.co_file.cmp(&b.co_file))
            .then_with(|| a.target_file.cmp(&b.target_file))
    });
    Ok(merged)
}

fn compute_cochanges_in_repo(
    repo: &RepoIdentity,
    target_list: &[String],
) -> Result<Vec<CoChangeMatch>> {
    let root = repo.worktree_root.as_path();
    // Fetching more history can change a shallow window without moving HEAD.
    let cacheable = matches!(repo.common_dir.join("shallow").try_exists(), Ok(false));
    if cacheable && let Some(matches) = lookup_head(repo, target_list) {
        return Ok(matches);
    }
    let max_count = format!("--max-count={COCHANGE_MAX_COMMITS}");
    let Some(window) = git_readonly(root, &["rev-list", "--parents", &max_count, "HEAD"], None)
    else {
        return Ok(Vec::new());
    };
    let window = String::from_utf8_lossy(&window);
    let commits: Vec<Vec<&str>> = window.lines().map(|l| l.split(' ').collect()).collect();
    let Some(head_id) = commits.first().map(|c| c[0]) else {
        return Ok(Vec::new());
    };
    let cache_key = cochange_cache_key(root, head_id, target_list);
    if cacheable && let Some(matches) = cached_pairs(&cache_key) {
        return Ok(matches);
    }

    // Excluding the window's outside parents limits the walk to exactly the window commits.
    let in_window: HashSet<&str> = commits.iter().map(|c| c[0]).collect();
    let boundary: BTreeSet<&str> = commits
        .iter()
        .flat_map(|c| c[1..].iter().copied())
        .filter(|p| !in_window.contains(p))
        .collect();
    let mut stdin = format!("{head_id}\n");
    boundary
        .iter()
        .for_each(|p| stdin.push_str(&format!("^{p}\n")));
    stdin.push_str("--\n");
    target_list
        .iter()
        .for_each(|t| stdin.push_str(&format!("{t}\n")));
    let Some(log) = git_readonly(
        root,
        &[
            "log",
            "--stdin",
            "--no-merges",
            "--full-history",
            "--full-diff",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--name-only",
            "-z",
            "--format=%x01%H",
        ],
        Some(stdin.as_bytes()),
    ) else {
        return Ok(Vec::new());
    };
    // A missing parent at a shallow boundary is not an empty tree. Counting it
    // as a root commit would mark every file as changed together.
    let shallow = std::fs::read_to_string(repo.common_dir.join("shallow")).unwrap_or_default();
    let shallow: HashSet<&str> = shallow.lines().map(str::trim).collect();

    let mut path_to_id: HashMap<String, u32> = HashMap::new();
    let mut id_to_path: Vec<String> = Vec::new();
    let mut intern_str = |p: &str| -> u32 {
        if let Some(&id) = path_to_id.get(p) {
            return id;
        }
        let id = id_to_path.len() as u32;
        id_to_path.push(p.to_string());
        path_to_id.insert(p.to_string(), id);
        id
    };
    for t in target_list {
        let _ = intern_str(t);
    }
    let target_count = target_list.len() as u32;
    let mut target_commit_counts: Vec<usize> = vec![0; target_list.len()];
    type PairAccum = (usize, [Option<String>; COCHANGE_EXAMPLES_PER_MATCH]);
    let mut pair_stats: HashMap<(u32, u32), PairAccum> = HashMap::new();
    let mut touched_ids: Vec<u32> = Vec::with_capacity(COCHANGE_MAX_FILES_PER_COMMIT);

    let log = String::from_utf8_lossy(&log);
    for record in log.split('\x01').filter(|r| !r.is_empty()) {
        let mut fields = record.split('\0');
        let Some(id) = fields.next() else { continue };
        if !in_window.contains(id) || shallow.contains(id) {
            continue;
        }
        let touched: BTreeSet<Cow<str>> = fields
            .map(|f| norm_rel_path_cow(f.trim_start_matches('\n')))
            .filter(|f| !f.is_empty())
            .collect();
        if touched.is_empty() || touched.len() > COCHANGE_MAX_FILES_PER_COMMIT {
            continue;
        }
        touched_ids.clear();
        touched_ids.extend(touched.iter().map(|p| intern_str(p)));
        for &fid in &touched_ids {
            if fid >= target_count {
                continue;
            }
            target_commit_counts[fid as usize] += 1;
            for &other in touched_ids.iter().filter(|&&o| o != fid) {
                let entry = pair_stats
                    .entry((fid, other))
                    .or_insert_with(|| (0, Default::default()));
                entry.0 += 1;
                if let Some(slot) = entry.1.iter_mut().find(|s| s.is_none()) {
                    *slot = Some(id.to_string());
                }
            }
        }
    }

    let mut matches: Vec<([Option<String>; COCHANGE_EXAMPLES_PER_MATCH], CoChangeMatch)> =
        Vec::new();
    for ((tid, cid), (support, ex_oids)) in pair_stats {
        if support < COCHANGE_MIN_SUPPORT {
            continue;
        }
        let total_target_commits = target_commit_counts
            .get(tid as usize)
            .copied()
            .unwrap_or(support);
        if total_target_commits == 0 {
            continue;
        }
        let confidence = support as f64 / total_target_commits as f64;
        if confidence + 1e-9 >= COCHANGE_MIN_CONFIDENCE {
            matches.push((
                ex_oids,
                CoChangeMatch {
                    target_file: id_to_path[tid as usize].clone(),
                    co_file: id_to_path[cid as usize].clone(),
                    support,
                    total_target_commits,
                    confidence,
                    examples: Vec::new(),
                },
            ));
        }
    }

    matches.sort_by(|a, b| {
        b.1.confidence
            .partial_cmp(&a.1.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.support.cmp(&a.1.support))
            .then_with(|| a.1.co_file.cmp(&b.1.co_file))
            .then_with(|| a.1.target_file.cmp(&b.1.target_file))
    });

    let wanted: Vec<(usize, &str, &str)> = matches
        .iter()
        .take(COCHANGE_EXAMPLE_MATCHES)
        .enumerate()
        .filter(|(_, (_, m))| !olem_proto::is_sensitive_path(Path::new(&m.co_file)))
        .flat_map(|(i, (oids, m))| {
            oids.iter()
                .flatten()
                .map(move |o| (i, o.as_str(), m.co_file.as_str()))
        })
        .collect();
    for (i, example) in cochange_examples(root, &wanted) {
        matches[i].1.examples.push(example);
    }

    let result: Vec<CoChangeMatch> = matches.into_iter().map(|(_, m)| m).collect();
    if cacheable {
        cache_cochanges(cache_key, &result);
    }
    Ok(result)
}

/// Reads `<oid>` (commit), `<oid>^:<file>` and `<oid>:<file>` for every wanted example through a
/// single `git cat-file --batch`; a missing object (root commit, added/deleted file) reads as empty.
fn cochange_examples(root: &Path, wanted: &[(usize, &str, &str)]) -> Vec<(usize, CoChangeExample)> {
    if wanted.is_empty() {
        return Vec::new();
    }
    let mut stdin = String::new();
    for (_, oid, file) in wanted {
        stdin.push_str(&format!("{oid}\n{oid}^:{file}\n{oid}:{file}\n"));
    }
    let Some(out) = git_readonly(root, &["cat-file", "--batch"], Some(stdin.as_bytes())) else {
        return Vec::new();
    };
    let mut objects: Vec<&[u8]> = Vec::with_capacity(wanted.len() * 3);
    let mut rest = out.as_slice();
    while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
        let header = std::str::from_utf8(&rest[..nl]).unwrap_or("");
        rest = &rest[nl + 1..];
        let size = header
            .rsplit(' ')
            .next()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|_| !header.ends_with(" missing") && !header.ends_with(" ambiguous"));
        match size {
            Some(size) if size < rest.len() => {
                objects.push(&rest[..size]);
                rest = &rest[size + 1..];
            }
            _ => objects.push(&[]),
        }
    }
    wanted
        .iter()
        .zip(objects.chunks(3))
        .filter_map(|((i, oid, _), objs)| {
            let [commit, old, new] = objs else {
                return None;
            };
            cochange_example(oid, commit, old, new).map(|e| (*i, e))
        })
        .collect()
}

fn cochange_example(oid: &str, commit: &[u8], old: &[u8], new: &[u8]) -> Option<CoChangeExample> {
    if old == new {
        return None;
    }
    let blob_text = |data: &[u8]| -> String {
        if data.len() > MAX_BLOB_DIFF_BYTES || data.contains(&0) {
            return String::new();
        }
        String::from_utf8_lossy(data).into_owned()
    };
    let old_text = blob_text(old);
    let new_text = blob_text(new);
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let old_set: HashSet<&str> = old_lines.iter().copied().collect();
    let new_set: HashSet<&str> = new_lines.iter().copied().collect();

    let mut lines = Vec::with_capacity(COCHANGE_EXAMPLE_LINES);
    for (prefix, side, other) in [("-", &old_lines, &new_set), ("+", &new_lines, &old_set)] {
        for l in side {
            if lines.len() >= COCHANGE_EXAMPLE_LINES {
                break;
            }
            let trimmed = l.trim();
            if !trimmed.is_empty() && !other.contains(*l) {
                let clipped: String = trimmed.chars().take(COCHANGE_EXAMPLE_LINE_CHARS).collect();
                lines.push(format!("{prefix} {clipped}"));
            }
        }
    }
    if lines.is_empty() {
        return None;
    }
    let commit = String::from_utf8_lossy(commit);
    let subject = commit
        .split_once("\n\n")
        .map_or("", |(_, msg)| msg)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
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
