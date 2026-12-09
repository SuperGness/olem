use anyhow::Result;
use gix::diff::tree::{Recorder, State, Visit, visit};
use gix::objs::TreeRefIter;
use olem_proto::{CoChangeExample, CoChangeMatch};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const COCHANGE_MAX_COMMITS: usize = 1_000;
pub const COCHANGE_MAX_FILES_PER_COMMIT: usize = 30;
pub const COCHANGE_MIN_SUPPORT: usize = 3;
pub const COCHANGE_MIN_CONFIDENCE: f64 = 0.75;
const COCHANGE_CACHE_MAX_ENTRIES: usize = 128;

type CommitSetCacheKey = (PathBuf, String, String);
struct CommitTouch {
    id: String,
    files: Vec<String>,
}

type FilteredCommitList = std::sync::Arc<Vec<CommitTouch>>;
const COCHANGE_EXAMPLE_MATCHES: usize = 3;
const COCHANGE_EXAMPLES_PER_MATCH: usize = 2;
const COCHANGE_EXAMPLE_LINES: usize = 4;
const COCHANGE_EXAMPLE_LINE_CHARS: usize = 120;

fn commit_set_cache() -> &'static Mutex<HashMap<CommitSetCacheKey, FilteredCommitList>> {
    static CACHE: OnceLock<Mutex<HashMap<CommitSetCacheKey, FilteredCommitList>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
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

fn compute_shallow_boundary_stamp(repo: &gix::Repository) -> String {
    let mut hasher = blake3::Hasher::new();
    let mut found = false;
    for cand in [
        repo.git_dir().join("shallow"),
        repo.common_dir().join("shallow"),
    ] {
        if let Ok(bytes) = std::fs::read(&cand) {
            hasher.update(cand.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            hasher.update(&bytes);
            hasher.update(b"\n");
            found = true;
        }
    }
    if found {
        format!("shallow:{}", hasher.finalize().to_hex())
    } else {
        "full".to_string()
    }
}

fn normalize_rel(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

/// Computes Git historical co-change coupling for `target_files` using `gix`:
/// - Walks up to `COCHANGE_MAX_COMMITS` (1,000) commits from `HEAD`.
/// - Skips merge commits (`parents > 1`).
/// - Skips bulk commits touching `> COCHANGE_MAX_FILES_PER_COMMIT` (30) files.
/// - Includes root commits when they touch `<= 30` files.
/// - Emits pairs where `support >= 3` and `confidence = co_commits / target_commits >= 0.75`.
pub fn compute_cochanges(root: &Path, target_files: &[String]) -> Result<Vec<CoChangeMatch>> {
    if target_files.is_empty() {
        return Ok(Vec::new());
    }

    let target_set: HashSet<String> = target_files
        .iter()
        .map(|s| normalize_rel(s))
        .filter(|s| !s.is_empty())
        .collect();
    if target_set.is_empty() {
        return Ok(Vec::new());
    }

    let Some(repo) = olem_proto::discover_gix_repo_isolated(root) else {
        return Ok(Vec::new());
    };
    let Ok(head_id) = repo.head_id() else {
        return Ok(Vec::new());
    };

    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let shallow_stamp = compute_shallow_boundary_stamp(&repo);
    let commit_cache_key = (canon_root, head_id.detach().to_string(), shallow_stamp);

    let filtered_commits: FilteredCommitList = if let Ok(guard) = commit_set_cache().lock()
        && let Some(cached) = guard.get(&commit_cache_key)
    {
        std::sync::Arc::clone(cached)
    } else {
        let Ok(walk) = head_id.ancestors().all() else {
            return Ok(Vec::new());
        };
        let empty_tree = repo.empty_tree();
        let mut diff_state = State::default();
        let mut commits_out: Vec<CommitTouch> = Vec::new();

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
            let parents: Vec<_> = commit.parent_ids().collect();
            if parents.len() > 1 {
                continue;
            }
            let Ok(new_tree) = commit.tree() else {
                continue;
            };
            let old_tree = if let Some(parent_id) = parents.first() {
                parent_id.object().ok().and_then(|o| o.peel_to_tree().ok())
            } else {
                None
            };
            let old_tree = old_tree.as_ref().unwrap_or(&empty_tree);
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

            if !changes.touched.is_empty() {
                commits_out.push(CommitTouch {
                    id: info.id.to_string(),
                    files: changes.touched.into_iter().collect(),
                });
            }
        }

        let arc = std::sync::Arc::new(commits_out);
        if let Ok(mut guard) = commit_set_cache().lock() {
            if guard.len() >= COCHANGE_CACHE_MAX_ENTRIES {
                guard.clear();
            }
            guard.insert(commit_cache_key, std::sync::Arc::clone(&arc));
        }
        arc
    };

    let mut target_commit_counts: HashMap<String, usize> = HashMap::new();
    let mut co_counts: HashMap<(String, String), usize> = HashMap::new();

    for commit in filtered_commits.iter() {
        let touched = &commit.files;
        for f in touched {
            if target_set.contains(f) {
                *target_commit_counts.entry(f.clone()).or_insert(0) += 1;
                for other in touched {
                    if other != f {
                        *co_counts.entry((f.clone(), other.clone())).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    let mut matches = Vec::new();
    for ((target_file, co_file), support) in co_counts {
        if support < COCHANGE_MIN_SUPPORT {
            continue;
        }
        let total_target_commits = target_commit_counts
            .get(&target_file)
            .copied()
            .unwrap_or(support);
        if total_target_commits == 0 {
            continue;
        }
        let confidence = support as f64 / total_target_commits as f64;
        if confidence + 1e-9 >= COCHANGE_MIN_CONFIDENCE {
            matches.push(CoChangeMatch {
                target_file,
                co_file,
                support,
                total_target_commits,
                confidence,
                examples: Vec::new(),
            });
        }
    }

    matches.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.support.cmp(&a.support))
            .then_with(|| a.co_file.cmp(&b.co_file))
    });

    let git_root = repo
        .workdir()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.to_path_buf());
    for m in matches.iter_mut().take(COCHANGE_EXAMPLE_MATCHES) {
        if olem_proto::is_sensitive_path(Path::new(&m.co_file)) {
            continue;
        }
        m.examples = filtered_commits
            .iter()
            .filter(|c| c.files.contains(&m.target_file) && c.files.contains(&m.co_file))
            .take(COCHANGE_EXAMPLES_PER_MATCH)
            .filter_map(|c| cochange_example(&git_root, &c.id, &m.co_file))
            .collect();
    }
    Ok(matches)
}

const COCHANGE_EXAMPLE_CACHE_ENTRIES: usize = 64;
const COCHANGE_EXAMPLE_MAX_BYTES: usize = 32 * 1024;
type ExampleCache = VecDeque<((PathBuf, String, String), Option<CoChangeExample>)>;

fn example_cache() -> &'static Mutex<ExampleCache> {
    static CACHE: OnceLock<Mutex<ExampleCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn cochange_example(git_root: &Path, sha: &str, co_file: &str) -> Option<CoChangeExample> {
    if olem_proto::is_sensitive_path(Path::new(co_file)) {
        return None;
    }
    let root = std::fs::canonicalize(git_root).unwrap_or_else(|_| git_root.to_path_buf());
    let key = (root, sha.to_string(), co_file.to_string());
    if let Ok(mut cache) = example_cache().lock()
        && let Some(pos) = cache.iter().position(|(cached, _)| cached == &key)
    {
        let entry = cache.remove(pos)?;
        let result = entry.1.clone();
        cache.push_back(entry);
        return result;
    }
    let args: Vec<String> = [
        "--literal-pathspecs",
        "show",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--format=%h%x09%s",
        "--unified=0",
        sha,
        "--",
        co_file,
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    // A failed or timed-out `git show` is transient and must not be remembered.
    let output = olem_proto::run_command_bounded_sync(
        "git",
        &args,
        &key.0,
        &[("GIT_OPTIONAL_LOCKS", "0")],
        std::time::Duration::from_millis(500),
        COCHANGE_EXAMPLE_MAX_BYTES,
    )
    .ok()
    .filter(|output| output.success && !output.timed_out)?;
    let result = parse_cochange_example(&output.stdout);
    if let Ok(mut cache) = example_cache().lock() {
        cache.retain(|(cached, _)| cached != &key);
        while cache.len() >= COCHANGE_EXAMPLE_CACHE_ENTRIES {
            cache.pop_front();
        }
        cache.push_back((key, result.clone()));
    }
    result
}

fn parse_cochange_example(stdout: &[u8]) -> Option<CoChangeExample> {
    let end = stdout.iter().rposition(|&b| b == b'\n')? + 1;
    let text = String::from_utf8_lossy(&stdout[..end]);
    let mut iter = text.lines();
    let (commit, subject) = iter.next()?.split_once('\t')?;
    let mut lines = Vec::new();
    let mut in_hunk = false;
    for line in iter {
        if line.starts_with("@@") {
            in_hunk = true;
            continue;
        }
        if line.starts_with("diff --git") {
            in_hunk = false;
            continue;
        }
        if !in_hunk {
            continue;
        }
        let Some(sign) = line.chars().next().filter(|c| matches!(c, '+' | '-')) else {
            continue;
        };
        let body = line[1..].trim();
        if body.is_empty() {
            continue;
        }
        let clipped: String = body.chars().take(COCHANGE_EXAMPLE_LINE_CHARS).collect();
        lines.push(format!("{sign} {clipped}"));
        if lines.len() >= COCHANGE_EXAMPLE_LINES {
            break;
        }
    }
    if lines.is_empty() {
        return None;
    }
    Some(CoChangeExample {
        commit: commit.to_string(),
        subject: subject.to_string(),
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use tempfile::tempdir;

    fn git(root: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .expect("git command failed");
        assert!(status.success(), "git {:?} failed", args);
    }

    #[test]
    fn bounded_diff_visitor_stops_on_31st_unique_file_and_ignores_trees() {
        let mut changes = BoundedChanges::default();
        let addition = |kind| visit::Change::Addition {
            entry_mode: gix::objs::tree::EntryMode::from(kind),
            oid: gix::hash::ObjectId::null(gix::hash::Kind::Sha1),
            relation: None,
        };
        changes.push_path_component(gix::bstr::BStr::new("src"));
        assert!(
            changes
                .visit(addition(gix::objs::tree::EntryKind::Tree))
                .is_continue()
        );
        for i in 0..31 {
            let name = format!("f{i}.rs");
            changes.push_path_component(gix::bstr::BStr::new(name.as_bytes()));
            let action = changes.visit(addition(gix::objs::tree::EntryKind::Blob));
            assert_eq!(action.is_break(), i == 30);
            if i < 30 {
                assert!(
                    changes
                        .visit(addition(gix::objs::tree::EntryKind::Blob))
                        .is_continue()
                );
            }
            changes.pop_path_component();
        }
        assert_eq!(changes.touched.len(), 31);
        assert!(changes.touched.contains("src/f30.rs"));
        assert!(changes.paths.records.is_empty());
    }

    #[test]
    fn bounded_examples_keep_complete_lines_and_cache_by_root_commit_path() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "OlemTest"]);
        git(root, &["config", "user.email", "test@olem.dev"]);
        fs::write(
            root.join("schema.sql"),
            "CREATE TABLE orders(id INT);\n".repeat(4000),
        )
        .unwrap();
        git(root, &["add", "schema.sql"]);
        git(root, &["commit", "-q", "-m", "large schema"]);
        let repo = olem_proto::discover_gix_repo_isolated(root).unwrap();
        let sha = repo.head_id().unwrap().detach().to_string();
        let example = cochange_example(root, &sha, "schema.sql").unwrap();
        assert_eq!(example.subject, "large schema");
        assert_eq!(example.lines, vec!["+ CREATE TABLE orders(id INT);"; 4]);
        fs::rename(root.join(".git"), root.join("saved-git")).unwrap();
        let cached = cochange_example(root, &sha, "schema.sql").unwrap();
        assert_eq!(cached.lines, example.lines);
        assert!(cochange_example(root, &sha, "other.sql").is_none());
        assert!(cochange_example(root, &"0".repeat(40), "schema.sql").is_none());
        let other_root = tempdir().unwrap();
        assert!(cochange_example(other_root.path(), &sha, "schema.sql").is_none());
        assert!(cochange_example(root, &sha, ".env").is_none());
        let partial =
            parse_cochange_example(b"abc1234\tsubject\n@@ -0,0 +1,2 @@\n+complete\n+incomplete")
                .unwrap();
        assert_eq!(partial.lines, vec!["+ complete"]);
    }

    #[test]
    fn failed_example_lookup_is_retried_instead_of_cached() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "OlemTest"]);
        git(root, &["config", "user.email", "test@olem.dev"]);
        fs::write(root.join("retry.sql"), "CREATE TABLE retry(id INT);\n").unwrap();
        git(root, &["add", "retry.sql"]);
        git(root, &["commit", "-q", "-m", "retry schema"]);
        let repo = olem_proto::discover_gix_repo_isolated(root).unwrap();
        let sha = repo.head_id().unwrap().detach().to_string();
        drop(repo);
        fs::rename(root.join(".git"), root.join("saved-git")).unwrap();
        assert!(cochange_example(root, &sha, "retry.sql").is_none());
        fs::rename(root.join("saved-git"), root.join(".git")).unwrap();
        let example = cochange_example(root, &sha, "retry.sql").unwrap();
        assert_eq!(example.lines, vec!["+ CREATE TABLE retry(id INT);"]);
    }

    #[test]
    fn detects_dto_sql_cochange_and_skips_over_30_file_commits() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("migrations")).unwrap();
        fs::create_dir_all(root.join("bulk")).unwrap();

        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "OlemTest"]);
        git(root, &["config", "user.email", "test@olem.dev"]);

        // 3 co-change commits modifying BOTH src/order_dto.rs and migrations/001_orders.sql
        for i in 1..=3 {
            fs::write(
                root.join("src/order_dto.rs"),
                format!("pub struct OrderDto {{ pub v{i}: i64 }}\n"),
            )
            .unwrap();
            fs::write(
                root.join("migrations/001_orders.sql"),
                format!("ALTER TABLE orders ADD COLUMN v{i} BIGINT;\n"),
            )
            .unwrap();
            if i == 1 {
                // Only 1 commit touches unrelated.txt -> support=1, confidence=0.33 (excluded)
                fs::write(root.join("src/unrelated.txt"), "once\n").unwrap();
            }
            git(root, &["add", "."]);
            git(root, &["commit", "-q", "-m", &format!("dto+sql v{i}")]);
        }

        // 4th commit: > 30 files (35 bulk files + src/order_dto.rs + bulk_noise.sql) -> MUST BE SKIPPED!
        for k in 0..35 {
            fs::write(
                root.join(format!("bulk/f{k:02}.txt")),
                format!("bulk {k}\n"),
            )
            .unwrap();
        }
        fs::write(
            root.join("src/order_dto.rs"),
            "pub struct OrderDto { pub bulk: i64 }\n",
        )
        .unwrap();
        fs::write(root.join("migrations/bulk_noise.sql"), "-- bulk\n").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "massive formatting sweep"]);

        // If the >30-file commit were NOT skipped, total_target_commits would be 4 and confidence for
        // 001_orders.sql would drop from 3/3 (1.0) to 3/4 (0.75) and bulk files would appear.
        // Add a 2nd bulk sweep so skipping is unequivocally proven (3/5 = 0.60 < 0.75 if not skipped!).
        for k in 0..35 {
            fs::write(
                root.join(format!("bulk/f{k:02}.txt")),
                format!("bulk2 {k}\n"),
            )
            .unwrap();
        }
        fs::write(
            root.join("src/order_dto.rs"),
            "pub struct OrderDto { pub bulk2: i64 }\n",
        )
        .unwrap();
        fs::write(root.join("migrations/bulk_noise.sql"), "-- bulk2\n").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "massive formatting sweep 2"]);

        let results = compute_cochanges(root, &["src/order_dto.rs".to_string()]).unwrap();
        assert_eq!(
            results.len(),
            1,
            "expected exactly 1 co-change match, got {results:?}"
        );
        assert_eq!(results[0].co_file, "migrations/001_orders.sql");
        assert_eq!(results[0].support, 3);
        assert_eq!(results[0].total_target_commits, 3);
        assert!((results[0].confidence - 1.0).abs() < 1e-6);

        let examples = &results[0].examples;
        assert_eq!(examples.len(), 2, "{examples:?}");
        assert_eq!(examples[0].subject, "dto+sql v3");
        assert_eq!(examples[1].subject, "dto+sql v2");
        assert!(examples[0].commit.len() >= 7);
        assert_eq!(
            examples[0].lines,
            vec![
                "- ALTER TABLE orders ADD COLUMN v2 BIGINT;".to_string(),
                "+ ALTER TABLE orders ADD COLUMN v3 BIGINT;".to_string()
            ]
        );
    }

    #[test]
    fn cochange_examples_are_skipped_for_sensitive_co_files() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "OlemTest"]);
        git(root, &["config", "user.email", "test@olem.dev"]);
        for i in 1..=3 {
            fs::write(
                root.join("src/svc.rs"),
                format!("pub fn v() -> u8 {{ {i} }}\n"),
            )
            .unwrap();
            fs::write(root.join(".env"), format!("TOKEN_{i}=value\n")).unwrap();
            git(root, &["add", "."]);
            git(root, &["commit", "-q", "-m", &format!("svc+env {i}")]);
        }
        let results = compute_cochanges(root, &["src/svc.rs".to_string()]).unwrap();
        assert_eq!(results.len(), 1, "{results:?}");
        assert_eq!(results[0].co_file, ".env");
        assert!(results[0].examples.is_empty());
    }

    #[test]
    fn shallow_clone_unshallow_invalidates_cochange_cache_without_restart() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        let shallow = dir.path().join("shallow");
        fs::create_dir_all(source.join("src")).unwrap();
        git(&source, &["init", "-q"]);
        git(&source, &["config", "user.name", "OlemTest"]);
        git(&source, &["config", "user.email", "test@olem.dev"]);

        for rev in 0..6 {
            fs::write(source.join("schema.txt"), format!("revision {rev}\n")).unwrap();
            fs::write(
                source.join("src/cost.rs"),
                format!("pub fn cost() -> u8 {{ {rev} }}\n"),
            )
            .unwrap();
            git(&source, &["add", "."]);
            git(&source, &["commit", "-q", "-m", &format!("rev {rev}")]);
        }

        let src_url = format!("file://{}", source.display());
        git(
            dir.path(),
            &[
                "clone",
                "-q",
                "--depth=2",
                &src_url,
                shallow.to_str().unwrap(),
            ],
        );

        let before = compute_cochanges(&shallow, &["src/cost.rs".to_string()]).unwrap();
        assert!(
            before.is_empty(),
            "depth=2 shallow clone only has 2 commits (< min support 3), got {before:?}"
        );

        git(&shallow, &["fetch", "-q", "--unshallow"]);

        let after = compute_cochanges(&shallow, &["src/cost.rs".to_string()]).unwrap();
        assert_eq!(
            after.len(),
            1,
            "unshallow must invalidate co-change cache: {after:?}"
        );
        assert_eq!(after[0].co_file, "schema.txt");
        assert_eq!(after[0].support, 6);
        assert_eq!(after[0].total_target_commits, 6);
        assert!((after[0].confidence - 1.0).abs() < 1e-6);
    }
}
