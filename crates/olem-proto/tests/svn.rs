#[path = "../../test-support/svn.rs"]
mod test_svn;
use olem_proto::svn::{WorkingCopy, local_revision};
use std::fs;
use test_svn::{Fixture, run};

#[test]
fn svn_status_is_local_and_handles_mixed_revisions_changelists_and_moves() {
    let Some(f) = Fixture::new() else { return };
    let root = &f.root;
    let sub = root.join("trunk 空");
    fs::create_dir(&sub).unwrap();
    for name in ["a & b.rs", "old.rs", "props", "missing"] {
        fs::write(sub.join(name), "original").unwrap();
    }
    run(root, &["add", "trunk 空"]);
    run(root, &["commit", "-m", "seed"]);
    fs::write(sub.join("a & b.rs"), "updated").unwrap();
    run(&sub, &["commit", "-m", "child"]);
    fs::rename(&f.repo, f.tmp.path().join("offline")).unwrap();
    let wc = WorkingCopy::open(&sub).unwrap();
    assert_eq!(wc.prefix().unwrap(), "/trunk 空");
    assert_eq!(wc.base, 1);
    assert_eq!(local_revision(&sub).unwrap(), 2);
    fs::write(sub.join("a & b.rs"), "changed").unwrap();
    run(&sub, &["changelist", "pending", "a & b.rs"]);
    run(&sub, &["move", "old.rs", "new.rs"]);
    run(&sub, &["propset", "demo", "prop", "props"]);
    fs::remove_file(sub.join("missing")).unwrap();
    fs::create_dir(sub.join("extra")).unwrap();
    fs::write(sub.join("extra/added.rs"), "added").unwrap();
    let paths = olem_proto::git::detect_changed_files(&sub).unwrap();
    assert_eq!(
        olem_proto::discover_repo(&sub).worktree_root,
        olem_proto::normalize_canon_path(&sub)
    );
    assert_eq!(
        paths,
        [
            "a & b.rs",
            "extra/added.rs",
            "missing",
            "new.rs",
            "old.rs",
            "props"
        ]
    );
    let tracked = olem_proto::git::try_collect_tracked_rel_paths(&sub).unwrap();
    assert!(tracked.iter().any(|path| path == "a & b.rs"));
    assert!(tracked.iter().any(|path| path == "new.rs"));
    assert!(
        !tracked
            .iter()
            .any(|path| path == "old.rs" || path == "missing")
    );
    for dir in [sub.as_path(), f.tmp.path()] {
        assert!(
            olem_proto::git::detect_git_changed_files(dir)
                .unwrap()
                .is_empty()
        );
        assert!(
            olem_proto::git::try_collect_git_tracked_rel_paths(dir)
                .unwrap()
                .is_empty()
        );
    }
    let nested = olem_proto::git::detect_changed_files(f.tmp.path()).unwrap();
    assert_eq!(
        nested,
        paths
            .iter()
            .map(|p| format!("wc/trunk 空/{p}"))
            .collect::<Vec<_>>()
    );
    fs::create_dir(f.tmp.path().join(".git")).unwrap();
    assert!(olem_proto::discover_repo(f.tmp.path()).is_git_repo);
    assert!(!olem_proto::discover_repo(&sub).is_git_repo);
    assert_eq!(olem_proto::git::detect_changed_files(&sub).unwrap(), paths);
}
