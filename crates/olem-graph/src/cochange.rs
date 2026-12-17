use anyhow::Result;
use gix::diff::tree::{Recorder, State, Visit, visit};
use gix::objs::TreeRefIter;
use olem_proto::{CoChangeExample, CoChangeMatch};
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

fn cochange_cache_key(root: &Path, head_id: gix::ObjectId, targets: &[String]) -> String {
    let mut key = root.to_string_lossy().into_owned();
    key.push('\0');
    key.push_str(&head_id.to_string());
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

#[derive(Default)]
struct BoundedChanges {
    paths: Recorder,
    touched: BTreeSet<String>,
}

impl Visit for BoundedChanges {
    fn pop_front_tracked_path_and_set_current(&mut self) {
        self.paths.pop_front_tracked_path_and_set_current();
    }

    fn push_back_tracked_path_component(&mut self, component: &gix::objs::bstr::BStr) {
        self.paths.push_back_tracked_path_component(component);
    }

    fn push_path_component(&mut self, component: &gix::objs::bstr::BStr) {
        self.paths.push_path_component(component);
    }

    fn pop_path_component(&mut self) {
        self.paths.pop_path_component();
    }

    fn visit(&mut self, change: visit::Change) -> visit::Action {
        if !change.entry_mode().is_tree() {
            let raw_bytes: &[u8] = self.paths.path().as_ref();
            let lossy = match std::str::from_utf8(raw_bytes) {
                Ok(s) => Cow::Borrowed(s),
                Err(_) => String::from_utf8_lossy(raw_bytes),
            };
            let norm = normalize_rel_cow(lossy.as_ref());
            if !norm.is_empty() {
                if !self.touched.contains(norm.as_ref()) {
                    self.touched.insert(norm.into_owned());
                }
                if self.touched.len() > COCHANGE_MAX_FILES_PER_COMMIT {
                    return std::ops::ControlFlow::Break(());
                }
            }
        }
        std::ops::ControlFlow::Continue(())
    }
}

#[inline]
fn normalize_rel_cow(p: &str) -> Cow<'_, str> {
    if p.contains('\\') {
        let mut s = p.replace('\\', "/");
        let trimmed_len = s.trim_start_matches("./").len();
        if trimmed_len < s.len() {
            s.drain(..s.len() - trimmed_len);
        }
        Cow::Owned(s)
    } else {
        Cow::Borrowed(p.trim_start_matches("./"))
    }
}

fn normalize_rel(p: &str) -> String {
    normalize_rel_cow(p).into_owned()
}

fn split_target_components(rel: &str) -> Vec<&[u8]> {
    Path::new(rel)
        .components()
        .map(|c| c.as_os_str().as_encoded_bytes())
        .collect()
}

/// Walks each target path down both trees in lockstep and compares `(oid, mode)` per component:
/// an identical entry means an identical rest of the path, so unrelated commits decode no
/// objects beyond the already-loaded root trees.
#[cfg(test)]
fn any_target_oid_changed(
    repo: &gix::Repository,
    old_tree: &gix::Tree<'_>,
    new_tree: &gix::Tree<'_>,
    target_paths: &[String],
) -> bool {
    let precomputed: Vec<Vec<&[u8]>> = target_paths
        .iter()
        .map(|rel| split_target_components(rel))
        .collect();
    any_target_oid_changed_precomputed(repo, old_tree, new_tree, &precomputed)
}

fn any_target_oid_changed_precomputed(
    repo: &gix::Repository,
    old_tree: &gix::Tree<'_>,
    new_tree: &gix::Tree<'_>,
    target_comps: &[Vec<&[u8]>],
) -> bool {
    target_comps
        .iter()
        .any(|comps| target_changed_on_spine(repo, Some(old_tree), Some(new_tree), comps))
}

fn target_changed_on_spine(
    repo: &gix::Repository,
    old: Option<&gix::Tree<'_>>,
    new: Option<&gix::Tree<'_>>,
    comps: &[&[u8]],
) -> bool {
    let Some((&name, rest)) = comps.split_first() else {
        return false;
    };
    let entry = |tree: Option<&gix::Tree<'_>>| {
        tree.and_then(|t| t.find_entry(name))
            .map(|e| (e.object_id(), e.mode()))
    };
    let (old_entry, new_entry) = (entry(old), entry(new));
    if old_entry == new_entry {
        return false;
    }
    if rest.is_empty() {
        return old_entry.map(|e| e.0) != new_entry.map(|e| e.0);
    }
    let subtree = |e: Option<(gix::ObjectId, gix::objs::tree::EntryMode)>| {
        let (id, mode) = e?;
        if !mode.is_tree() {
            return None;
        }
        repo.find_object(id).ok()?.try_into_tree().ok()
    };
    let (old_sub, new_sub) = (subtree(old_entry), subtree(new_entry));
    match (&old_sub, &new_sub) {
        (None, None) => false,
        (Some(only), None) | (None, Some(only)) => only
            .lookup_entry(rest.iter().copied())
            .ok()
            .flatten()
            .is_some(),
        (Some(_), Some(_)) => {
            target_changed_on_spine(repo, old_sub.as_ref(), new_sub.as_ref(), rest)
        }
    }
}
/// Computes Git historical co-change coupling for `target_files` using pure in-memory `gix`:
/// - Walks up to `COCHANGE_MAX_COMMITS` (1,000) commits from `HEAD`.
/// - Spine-prunes commits whose target blob OIDs are identical in parent & child trees (`O(|Targets|*Depth)`).
/// - Skips merge commits (`parents > 1`) and bulk commits touching `> 30` files.
/// - Interns touched file paths to `u32` IDs (zero `String` pair clones) and diffs blobs in memory (zero `git show` subprocesses).
pub fn compute_cochanges(root: &Path, target_files: &[String]) -> Result<Vec<CoChangeMatch>> {
    if target_files.is_empty() {
        return Ok(Vec::new());
    }

    let mut target_list: Vec<String> = Vec::new();
    let mut target_set: HashSet<String> = HashSet::new();
    for s in target_files {
        let norm = normalize_rel(s);
        if !norm.is_empty() && target_set.insert(norm.clone()) {
            target_list.push(norm);
        }
    }
    if target_list.is_empty() {
        return Ok(Vec::new());
    }

    if let Some(repo) = olem_proto::discover_gix_repo_isolated(root) {
        return compute_cochanges_in_repo(root, repo, &target_list);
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
        let Some(sub_repo) = olem_proto::discover_gix_repo_isolated(&sub.abs_root) else {
            continue;
        };
        let sub_matches = compute_cochanges_in_repo(&sub.abs_root, sub_repo, &sub_targets)?;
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
    root: &Path,
    mut repo: gix::Repository,
    target_list: &[String],
) -> Result<Vec<CoChangeMatch>> {
    repo.object_cache_size_if_unset(4 * 1024 * 1024);
    let Ok(head_id) = repo.head_id() else {
        return Ok(Vec::new());
    };
    let cache_key = cochange_cache_key(root, head_id.detach(), target_list);
    if let Ok(mut cache) = cochange_cache().lock()
        && let Some(pos) = cache.iter().position(|(key, _)| key == &cache_key)
    {
        let entry = cache.remove(pos);
        cache.insert(0, entry);
        return Ok(cache[0].1.clone());
    }
    let Ok(walk) = head_id.ancestors().all() else {
        return Ok(Vec::new());
    };

    let empty_tree = repo.empty_tree();
    let mut diff_state = State::default();

    let mut path_to_id: HashMap<String, u32> = HashMap::new();
    let mut id_to_path: Vec<String> = Vec::new();
    let mut intern_str = |p: &str| -> u32 {
        if let Some(&id) = path_to_id.get(p) {
            return id;
        }
        let id = id_to_path.len() as u32;
        let owned = p.to_string();
        id_to_path.push(owned.clone());
        path_to_id.insert(owned, id);
        id
    };

    for t in target_list {
        let _ = intern_str(t);
    }
    let target_count = target_list.len() as u32;
    let target_comps: Vec<Vec<&[u8]>> = target_list
        .iter()
        .map(|s| split_target_components(s))
        .collect();

    let mut target_commit_counts: Vec<usize> = vec![0; target_list.len()];
    type PairAccum = (usize, [Option<gix::ObjectId>; COCHANGE_EXAMPLES_PER_MATCH]);
    let mut pair_stats: HashMap<(u32, u32), PairAccum> = HashMap::new();
    let mut changes = BoundedChanges::default();
    let mut touched_ids: Vec<u32> = Vec::with_capacity(COCHANGE_MAX_FILES_PER_COMMIT);

    // `(commit id, its tree)` of the previous commit's first parent, so the next walked commit
    // does not decode the same tree again.
    let mut kept: Option<(gix::ObjectId, gix::Tree<'_>)> = None;

    for (inspected, info_res) in walk.enumerate() {
        if inspected >= COCHANGE_MAX_COMMITS {
            break;
        }
        let Ok(info) = info_res else {
            continue;
        };
        let reused = match kept.take() {
            Some((id, tree)) if id == info.id => Some(tree),
            _ => None,
        };
        let (first_parent, new_tree) = match reused {
            Some(tree) if !info.parent_ids.is_empty() => {
                if info.parent_ids.len() > 1 {
                    continue; // skip merge commits
                }
                (Some(info.parent_ids[0]), tree)
            }
            reused => {
                let Ok(commit) = repo.find_commit(info.id) else {
                    continue;
                };
                let mut parents_iter = commit.parent_ids();
                let first_parent = parents_iter.next().map(|pid| pid.detach());
                if parents_iter.next().is_some() {
                    continue; // skip merge commits
                }
                let Some(tree) = reused.or_else(|| commit.tree().ok()) else {
                    continue;
                };
                (first_parent, tree)
            }
        };
        // A missing parent at a shallow boundary is not an empty tree. Counting it
        // as a root commit would mark every file as changed together.
        let old_tree_owned = if let Some(pid) = first_parent {
            let Some(tree) = repo
                .find_object(pid)
                .ok()
                .and_then(|o| o.peel_to_tree().ok())
            else {
                continue;
            };
            Some(tree)
        } else {
            None
        };

        let diff_ok = {
            let old_tree = old_tree_owned.as_ref().unwrap_or(&empty_tree);
            // Spine check skips ~95% of unrelated commits without decoding any subtree.
            if !any_target_oid_changed_precomputed(&repo, old_tree, &new_tree, &target_comps) {
                false
            } else {
                changes.paths = Recorder::default();
                changes.touched.clear();
                gix::diff::tree(
                    TreeRefIter::from_bytes(&old_tree.data, old_tree.id.kind()),
                    TreeRefIter::from_bytes(&new_tree.data, new_tree.id.kind()),
                    &mut diff_state,
                    &repo.objects,
                    &mut changes,
                )
                .is_ok()
            }
        };
        kept = old_tree_owned
            .zip(first_parent)
            .map(|(tree, pid)| (pid, tree));
        if !diff_ok
            || changes.touched.is_empty()
            || changes.touched.len() > COCHANGE_MAX_FILES_PER_COMMIT
        {
            continue;
        }

        touched_ids.clear();
        for p in &changes.touched {
            touched_ids.push(intern_str(p));
        }
        for &fid in &touched_ids {
            if fid < target_count {
                target_commit_counts[fid as usize] += 1;
                for &other in &touched_ids {
                    if other != fid {
                        let entry = pair_stats
                            .entry((fid, other))
                            .or_insert((0, [None; COCHANGE_EXAMPLES_PER_MATCH]));
                        entry.0 += 1;
                        if entry.1[0].is_none() {
                            entry.1[0] = Some(info.id);
                        } else if COCHANGE_EXAMPLES_PER_MATCH > 1 && entry.1[1].is_none() {
                            entry.1[1] = Some(info.id);
                        }
                    }
                }
            }
        }
    }

    let mut matches: Vec<(
        [Option<gix::ObjectId>; COCHANGE_EXAMPLES_PER_MATCH],
        CoChangeMatch,
    )> = Vec::new();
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

    for (oids, m) in matches.iter_mut().take(COCHANGE_EXAMPLE_MATCHES) {
        if olem_proto::is_sensitive_path(Path::new(&m.co_file)) {
            continue;
        }
        m.examples = oids
            .iter()
            .flatten()
            .filter_map(|&oid| cochange_example_in_repo(&repo, oid, &m.co_file))
            .collect();
    }

    let result: Vec<CoChangeMatch> = matches.into_iter().map(|(_, m)| m).collect();
    cache_cochanges(cache_key, &result);
    Ok(result)
}

fn cochange_example_in_repo(
    repo: &gix::Repository,
    oid: gix::ObjectId,
    co_file: &str,
) -> Option<CoChangeExample> {
    if olem_proto::is_sensitive_path(Path::new(co_file)) {
        return None;
    }
    let commit = repo.find_commit(oid).ok()?;
    let new_tree = commit.tree().ok()?;
    let empty_tree = repo.empty_tree();
    let old_tree_owned = commit
        .parent_ids()
        .next()
        .and_then(|pid| pid.object().ok())
        .and_then(|o| o.peel_to_tree().ok());
    let old_tree = old_tree_owned.as_ref().unwrap_or(&empty_tree);

    let old_oid = old_tree
        .lookup_entry_by_path(co_file)
        .ok()
        .flatten()
        .map(|e| e.object_id());
    let new_oid = new_tree
        .lookup_entry_by_path(co_file)
        .ok()
        .flatten()
        .map(|e| e.object_id());
    if old_oid == new_oid {
        return None;
    }

    let read_blob_text = |id_opt: Option<gix::ObjectId>| -> String {
        let Some(id) = id_opt else {
            return String::new();
        };
        let Ok(obj) = repo.find_object(id) else {
            return String::new();
        };
        if obj.data.len() > MAX_BLOB_DIFF_BYTES || obj.data.contains(&0) {
            return String::new();
        }
        String::from_utf8_lossy(&obj.data).into_owned()
    };

    let old_text = read_blob_text(old_oid);
    let new_text = read_blob_text(new_oid);
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let old_set: HashSet<&str> = old_lines.iter().copied().collect();
    let new_set: HashSet<&str> = new_lines.iter().copied().collect();

    let mut lines = Vec::with_capacity(COCHANGE_EXAMPLE_LINES);
    for l in &old_lines {
        let trimmed = l.trim();
        if !trimmed.is_empty() && !new_set.contains(*l) {
            let clipped: String = trimmed.chars().take(COCHANGE_EXAMPLE_LINE_CHARS).collect();
            lines.push(format!("- {clipped}"));
            if lines.len() >= COCHANGE_EXAMPLE_LINES {
                break;
            }
        }
    }
    if lines.len() < COCHANGE_EXAMPLE_LINES {
        for l in &new_lines {
            let trimmed = l.trim();
            if !trimmed.is_empty() && !old_set.contains(*l) {
                let clipped: String = trimmed.chars().take(COCHANGE_EXAMPLE_LINE_CHARS).collect();
                lines.push(format!("+ {clipped}"));
                if lines.len() >= COCHANGE_EXAMPLE_LINES {
                    break;
                }
            }
        }
    }
    if lines.is_empty() {
        return None;
    }

    let full_hex = oid.to_string();
    let short_sha = full_hex.get(..7).unwrap_or(&full_hex).to_string();
    let subject = commit
        .message_raw_sloppy()
        .to_string()
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    Some(CoChangeExample {
        commit: short_sha,
        subject,
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn any_target_oid_changed_reference(
        old_tree: &gix::Tree<'_>,
        new_tree: &gix::Tree<'_>,
        target_paths: &[String],
    ) -> bool {
        for rel in target_paths {
            let old_oid = old_tree
                .lookup_entry_by_path(rel)
                .ok()
                .flatten()
                .map(|e| e.object_id());
            let new_oid = new_tree
                .lookup_entry_by_path(rel)
                .ok()
                .flatten()
                .map(|e| e.object_id());
            if old_oid != new_oid {
                return true;
            }
        }
        false
    }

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
    fn spine_predicate_matches_reference_on_every_commit_and_pair_is_mined() {
        let (_dir, root) = init_repo();
        build_history(&root);
        let repo = gix::open(&root).unwrap();
        let empty_tree = repo.empty_tree();
        let target_sets: [Vec<String>; 5] = [
            vec!["a/b/t.rs".into()],
            vec!["a/b/missing.rs".into()],
            vec!["top.rs".into()],
            vec!["a/b/t.rs".into(), "z/other.rs".into()],
            vec!["nope/deep/x.rs".into()],
        ];
        let mut seen = 0;
        let mut changed_somewhere = [false; 5];
        for info in repo.head_id().unwrap().ancestors().all().unwrap() {
            let commit = repo.find_commit(info.unwrap().id).unwrap();
            let new_tree = commit.tree().unwrap();
            let old_owned = commit
                .parent_ids()
                .next()
                .and_then(|p| p.object().ok())
                .and_then(|o| o.peel_to_tree().ok());
            let old_tree = old_owned.as_ref().unwrap_or(&empty_tree);
            for (i, targets) in target_sets.iter().enumerate() {
                let want = any_target_oid_changed_reference(old_tree, &new_tree, targets);
                let got = any_target_oid_changed(&repo, old_tree, &new_tree, targets);
                assert_eq!(got, want, "commit {} targets {targets:?}", commit.id);
                changed_somewhere[i] |= want;
            }
            seen += 1;
        }
        assert_eq!(seen, 11);
        assert_eq!(changed_somewhere, [true, false, true, true, false]);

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
            write(&backend, "src/auth.rs", &format!("pub fn auth() {{ {i} }}\n"));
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
