use std::path::Path;
use std::process::{Command, ExitStatus};

// A hook can export another repository's worktree and index into the test process.
#[must_use]
#[track_caller]
pub fn run(root: &Path, args: &[&str]) -> ExitStatus {
    Command::new("git")
        .current_dir(root)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap_or_else(|e| panic!("git {args:?} in {root:?}: {e}"))
}
