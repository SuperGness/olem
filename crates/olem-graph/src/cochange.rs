use anyhow::Result;
use gix::diff::tree::{Recorder, State, Visit, visit};
use gix::objs::TreeRefIter;
use olem_proto::{CoChangeExample, CoChangeMatch};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

pub const COCHANGE_MAX_COMMITS: usize = 1_000;
pub const COCHANGE_MAX_FILES_PER_COMMIT: usize = 30;
pub const COCHANGE_MIN_SUPPORT: usize = 3;
pub const COCHANGE_MIN_CONFIDENCE: f64 = 0.75;

const COCHANGE_EXAMPLE_MATCHES: usize = 3;
const COCHANGE_EXAMPLES_PER_MATCH: usize = 2;
const COCHANGE_EXAMPLE_LINES: usize = 4;
const COCHANGE_EXAMPLE_LINE_CHARS: usize = 120;
const MAX_BLOB_DIFF_BYTES: usize = 256 * 1024;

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
            let path = normalize_rel(&String::from_utf8_lossy(self.paths.path().as_ref()));
            if !path.is_empty() {
                self.touched.insert(path);
                if self.touched.len() > COCHANGE_MAX_FILES_PER_COMMIT {
                    return std::ops::ControlFlow::Break(());
                }
            }
        }
        std::ops::ControlFlow::Continue(())
    }
}

fn normalize_rel(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

/// Checks in `O(|targets| * depth)` whether any target path's blob OID changed between `old_tree`
/// and `new_tree`, letting us skip ~95% of unrelated monorepo commits without running `gix::diff::tree`.
fn any_target_oid_changed(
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

    let Some(repo) = olem_proto::discover_gix_repo_isolated(root) else {
        return Ok(Vec::new());
    };
    let Ok(head_id) = repo.head_id() else {
        return Ok(Vec::new());
    };
    let Ok(walk) = head_id.ancestors().all() else {
        return Ok(Vec::new());
    };

    let empty_tree = repo.empty_tree();
    let mut diff_state = State::default();

    let mut path_to_id: HashMap<String, u32> = HashMap::new();
    let mut id_to_path: Vec<String> = Vec::new();
    let mut intern = |p: String| -> u32 {
        if let Some(&id) = path_to_id.get(&p) {
            return id;
        }
        let id = id_to_path.len() as u32;
        id_to_path.push(p.clone());
        path_to_id.insert(p, id);
        id
    };

    let mut target_ids: HashSet<u32> = HashSet::with_capacity(target_list.len());
    for t in &target_list {
        target_ids.insert(intern(t.clone()));
    }

    let mut target_commit_counts: HashMap<u32, usize> = HashMap::new();
    let mut co_counts: HashMap<(u32, u32), usize> = HashMap::new();
    let mut pair_commits: HashMap<(u32, u32), Vec<gix::ObjectId>> = HashMap::new();

    for (inspected, info_res) in walk.enumerate() {
        if inspected >= COCHANGE_MAX_COMMITS {
            break;
        }
        let Ok(info) = info_res else {
            continue;
        };
        let Ok(commit) = repo.find_commit(info.id) else {
            continue;
        };
        let mut parents_iter = commit.parent_ids();
        let first_parent = parents_iter.next();
        if parents_iter.next().is_some() {
            continue; // skip merge commits
        }
        let Ok(new_tree) = commit.tree() else {
            continue;
        };
        let old_tree_owned = first_parent
            .and_then(|pid| pid.object().ok())
            .and_then(|o| o.peel_to_tree().ok());
        let old_tree = old_tree_owned.as_ref().unwrap_or(&empty_tree);

        // O(|targets| * depth) subtree-OID spine check skips ~95% of unrelated commits immediately!
        if !any_target_oid_changed(old_tree, &new_tree, &target_list) {
            continue;
        }

        let mut changes = BoundedChanges::default();
        if gix::diff::tree(
            TreeRefIter::from_bytes(&old_tree.data, old_tree.id.kind()),
            TreeRefIter::from_bytes(&new_tree.data, new_tree.id.kind()),
            &mut diff_state,
            &repo.objects,
            &mut changes,
        )
        .is_err()
        {
            continue;
        }
        if changes.touched.is_empty() || changes.touched.len() > COCHANGE_MAX_FILES_PER_COMMIT {
            continue;
        }

        let touched_ids: Vec<u32> = changes.touched.into_iter().map(&mut intern).collect();
        for &fid in &touched_ids {
            if target_ids.contains(&fid) {
                *target_commit_counts.entry(fid).or_insert(0) += 1;
                for &other in &touched_ids {
                    if other != fid {
                        *co_counts.entry((fid, other)).or_insert(0) += 1;
                        let list = pair_commits.entry((fid, other)).or_default();
                        if list.len() < COCHANGE_EXAMPLES_PER_MATCH {
                            list.push(info.id);
                        }
                    }
                }
            }
        }
    }

    let mut matches: Vec<(u32, u32, CoChangeMatch)> = Vec::new();
    for ((tid, cid), support) in co_counts {
        if support < COCHANGE_MIN_SUPPORT {
            continue;
        }
        let total_target_commits = target_commit_counts.get(&tid).copied().unwrap_or(support);
        if total_target_commits == 0 {
            continue;
        }
        let confidence = support as f64 / total_target_commits as f64;
        if confidence + 1e-9 >= COCHANGE_MIN_CONFIDENCE {
            matches.push((
                tid,
                cid,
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
        b.2.confidence
            .partial_cmp(&a.2.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.2.support.cmp(&a.2.support))
            .then_with(|| a.2.co_file.cmp(&b.2.co_file))
    });

    for (tid, cid, m) in matches.iter_mut().take(COCHANGE_EXAMPLE_MATCHES) {
        if olem_proto::is_sensitive_path(Path::new(&m.co_file)) {
            continue;
        }
        if let Some(oids) = pair_commits.get(&(*tid, *cid)) {
            m.examples = oids
                .iter()
                .filter_map(|&oid| cochange_example_in_repo(&repo, oid, &m.co_file))
                .collect();
        }
    }

    Ok(matches.into_iter().map(|(_, _, m)| m).collect())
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
