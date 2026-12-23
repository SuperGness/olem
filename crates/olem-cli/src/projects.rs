//! Project discovery uses the local Olem index and explicit caller input only.
use anyhow::{Context, Result};
use olem_proto::{
    RepoIdentity, discover_repo,
    git::{ProjectRecord, project_index_dir},
    non_git_workspaces_root, try_normalize_canon_path,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

#[derive(Debug, clap::Args)]
pub struct GlobalArgs {
    /// Include all known projects instead of the current worktree.
    #[arg(long, conflicts_with = "root")]
    pub global: bool,
    /// Read a JSON array of extra absolute project roots for --global or gain --discover.
    #[arg(long)]
    pub projects_stdin: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectIssue {
    pub worktree_root: Option<PathBuf>,
    pub kind: &'static str,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Projects {
    pub repos: Vec<RepoIdentity>,
    pub issues: Vec<ProjectIssue>,
}

impl GlobalArgs {
    pub fn extra_paths(&self, discover: bool) -> Result<Vec<PathBuf>> {
        if !self.projects_stdin {
            return Ok(Vec::new());
        }
        anyhow::ensure!(
            self.global || discover,
            "--projects-stdin requires --global or gain --discover"
        );
        serde_json::from_reader(io::stdin().lock())
            .context("expected a JSON array of project paths on stdin")
    }
}

impl Projects {
    pub fn known(extra: Vec<PathBuf>) -> Self {
        Self::load(&project_index_dir(), &non_git_workspaces_root(), extra)
    }

    fn load(index: &Path, workspaces: &Path, extra: Vec<PathBuf>) -> Self {
        let mut projects = Self::default();
        let mut paths: BTreeSet<_> = extra.into_iter().collect();
        for (dir, non_git) in [(index, false), (workspaces, true)] {
            if let Err(error) = projects.read_index(dir, non_git, &mut paths) {
                projects.index_error(dir, error);
            }
        }
        let mut seen = BTreeSet::new();
        for path in paths {
            match project(&path) {
                Ok(repo) if seen.insert(repo.worktree_id.clone()) => projects.repos.push(repo),
                Ok(_) => (),
                Err(error) => projects.issues.push(ProjectIssue {
                    worktree_root: Some(path),
                    kind: "directory",
                    message: error.to_string(),
                }),
            }
        }
        projects
            .repos
            .sort_by(|a, b| a.worktree_root.cmp(&b.worktree_root));
        projects
    }

    fn read_index(
        &mut self,
        index: &Path,
        non_git: bool,
        paths: &mut BTreeSet<PathBuf>,
    ) -> io::Result<()> {
        let entries = match fs::read_dir(index) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        for entry in entries {
            let entry = entry?;
            let mut file = entry.path();
            if non_git {
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                file.push("workspace.json");
            } else if file.extension().is_none_or(|ext| ext != "json")
                || !entry.file_type()?.is_file()
            {
                continue;
            }
            match fs::read(&file)
                .and_then(|bytes| Ok(serde_json::from_slice::<ProjectRecord>(&bytes)?))
            {
                Ok(record) => {
                    paths.insert(record.worktree_root);
                }
                Err(error) if non_git && error.kind() == ErrorKind::NotFound => (),
                Err(error) => self.index_error(&file, error),
            }
        }
        Ok(())
    }

    fn index_error(&mut self, path: &Path, error: io::Error) {
        self.issues.push(ProjectIssue {
            worktree_root: None,
            kind: "index",
            message: format!("{}: {error}", path.display()),
        });
    }
}

fn project(path: &Path) -> Result<RepoIdentity> {
    anyhow::ensure!(path.is_absolute(), "expected an absolute project path");
    let root = try_normalize_canon_path(path)?;
    anyhow::ensure!(fs::metadata(&root)?.is_dir(), "not a directory");
    Ok(discover_repo(&root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_and_index_are_merged_without_creating_state() {
        let dir = tempfile::tempdir().unwrap();
        let index = dir.path().join("projects");
        let root = dir.path().join("workspace");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir(root.join("src")).unwrap();
        let workspaces = dir.path().join("workspaces");
        assert!(Projects::load(&index, &workspaces, vec![]).repos.is_empty());
        assert!(!index.exists());
        olem_proto::write_json_atomic(
            &index.join("ok.json"),
            &serde_json::json!({"worktree_root": root}),
        )
        .unwrap();
        fs::write(index.join("bad.json"), "{").unwrap();
        fs::write(index.join(".olem-tmp"), "{").unwrap();
        let list = Projects::load(
            &index,
            &workspaces,
            vec![root.join("src"), root.join("removed"), "relative".into()],
        );
        assert_eq!(list.repos.len(), 1);
        assert_eq!(
            list.repos[0].worktree_root,
            try_normalize_canon_path(&root).unwrap()
        );
        assert_eq!(list.issues.len(), 3);
        assert!(!root.join(".git/olem").exists());
    }
}
