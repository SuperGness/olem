use olem_proto::{DaemonDiscoveryRecord, RepoIdentity};
use olem_store::gain::{GainReader, LocalOlemGain, estimated_cost_usd};
use olem_store::projects::Project;
use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

#[derive(Debug)]
pub enum Reading {
    Measured(LocalOlemGain),
    Empty,
    Unavailable(String),
}

#[derive(Debug)]
pub struct Row {
    pub project: Project,
    pub repo: Option<RepoIdentity>,
    pub reading: Reading,
}

impl Row {
    pub fn name(&self) -> String {
        self.project
            .root
            .file_name()
            .unwrap_or(self.project.root.as_os_str())
            .to_string_lossy()
            .into_owned()
    }
    pub fn gain(&self) -> Option<&LocalOlemGain> {
        match &self.reading {
            Reading::Measured(gain) => Some(gain),
            _ => None,
        }
    }
}

#[derive(Default, Debug)]
pub struct Totals {
    pub covered: usize,
    pub empty: usize,
    pub bytes: u128,
    pub tokens: u128,
    pub duplicate: u128,
    pub folded: u128,
}

impl Totals {
    pub fn cost(&self) -> f64 {
        estimated_cost_usd(self.tokens)
    }
}

#[derive(Debug)]
pub struct Dashboard {
    pub rows: Vec<Row>,
    pub excluded: Vec<Project>,
    pub totals: Totals,
    pub checked_at: SystemTime,
}

impl Dashboard {
    pub fn read(projects: Vec<Project>) -> Self {
        let mut groups = HashMap::new();
        let mut seen = HashSet::new();
        let mut totals = Totals::default();
        let mut rows = Vec::new();
        let mut excluded = Vec::new();
        for project in projects {
            if !seen.insert(project.worktree_id.clone()) {
                continue;
            }
            if project.excluded {
                excluded.push(project);
                continue;
            }
            let repo = match project.resolve() {
                Ok(repo) => repo,
                Err(err) => {
                    rows.push(Row {
                        project,
                        repo: None,
                        reading: Reading::Unavailable(err.to_string()),
                    });
                    continue;
                }
            };
            groups
                .entry(repo.db_path())
                .or_insert_with(Vec::new)
                .push(rows.len());
            rows.push(Row {
                project,
                repo: Some(repo),
                reading: Reading::Empty,
            });
        }
        // Keep only one database open at a time, retaining the registry's display order.
        for (path, indices) in groups {
            let reader = GainReader::open(&path);
            for index in indices {
                let row = &mut rows[index];
                row.reading = match &reader {
                    Ok(Some(reader)) => match reader.read(&row.project.worktree_id) {
                        Ok(gain) if gain.event_count > 0 => Reading::Measured(gain),
                        Ok(_) => Reading::Empty,
                        Err(err) => Reading::Unavailable(format!("读取使用记录失败 · {err:#}")),
                    },
                    Ok(None) => Reading::Empty,
                    Err(err) => Reading::Unavailable(format!("打开数据库失败 · {err:#}")),
                };
                match &row.reading {
                    Reading::Measured(gain) => {
                        totals.covered += 1;
                        totals.bytes += u128::from(gain.total_saved_bytes);
                        totals.tokens += u128::from(gain.estimate().total_saved_tokens);
                        totals.duplicate += u128::from(gain.duplicate_read_saved_bytes);
                        totals.folded += u128::from(gain.log_saved_bytes);
                    }
                    Reading::Empty => totals.empty += 1,
                    Reading::Unavailable(_) => {}
                }
            }
        }
        Self {
            rows,
            excluded,
            totals,
            checked_at: SystemTime::now(),
        }
    }

    pub fn row(&self, id: &str) -> Option<&Row> {
        self.rows.iter().find(|row| row.project.worktree_id == id)
    }

    /// Does not open an IPC connection, so an idle daemon's deadline is unchanged.
    pub fn probe(&self) -> Processes {
        let mut seen = HashSet::new();
        let mut running = HashMap::new();
        for repo in self.rows.iter().filter_map(|row| row.repo.as_ref()) {
            if seen.insert(&repo.repo_id)
                && let Some(record) = repo.read_any_live_daemon_discovery()
            {
                running.insert(repo.repo_id.clone(), record);
            }
        }
        Processes {
            running,
            checked_at: SystemTime::now(),
        }
    }
}

#[derive(Debug)]
pub struct Processes {
    pub running: HashMap<String, DaemonDiscoveryRecord>,
    pub checked_at: SystemTime,
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use olem_proto::discover_repo;
    use olem_store::StoreHandle;
    use olem_store::projects::Registry;
    use std::fs;

    #[tokio::test]
    async fn aggregate_linked_worktrees_missing_and_excluded_projects() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("A");
        let linked = dir.path().join("B");
        let other = dir.path().join("C");
        let git_dir = root.join(".git/worktrees/b");
        fs::create_dir_all(&git_dir)?;
        fs::create_dir_all(root.join("src"))?;
        fs::create_dir_all(&linked)?;
        fs::create_dir_all(other.join(".git"))?;
        fs::write(git_dir.join("commondir"), "../..")?;
        fs::write(
            linked.join(".git"),
            format!("gitdir: {}", git_dir.display()),
        )?;
        let registry = Registry::open(&dir.path().join("data"))?;
        let a = registry.add(&root)?;
        let b = registry.add(&linked)?;
        let c = registry.add(&other)?;
        assert_eq!(registry.add(&root.join("src"))?, a);
        assert_ne!(a, b);
        let repo = discover_repo(&root);
        assert_eq!(repo.repo_id, discover_repo(&linked).repo_id);
        let store = StoreHandle::open(repo.db_path())?;
        store
            .record_telemetry(&a, "explore", 6_400_000, 0, 0, 0, "")
            .await?;
        store
            .record_telemetry(&b, "exec", 0, 2_500_000, 100_000, 0, "")
            .await?;
        let other_store = StoreHandle::open(discover_repo(&other).db_path())?;
        other_store
            .record_telemetry(&c, "explore", 0, 0, 0, 0, "")
            .await?;
        other_store.shutdown().await;
        drop(other_store);
        let all = Dashboard::read(registry.list()?);
        assert_eq!(all.totals.covered, 3);
        assert_eq!(all.rows.len(), 3);
        assert_eq!(
            (all.totals.bytes, all.totals.tokens, all.totals.cost()),
            (8_800_000, 2_200_000, 6.60)
        );
        fs::rename(&other, dir.path().join("moved"))?;
        let two = Dashboard::read(registry.list()?);
        assert_eq!(two.totals.covered, 2);
        assert!(matches!(
            two.row(&c).unwrap().reading,
            Reading::Unavailable(_)
        ));
        registry.exclude(&b, true)?;
        let one = Dashboard::read(registry.list()?);
        assert_eq!(one.totals.bytes, 6_400_000);
        assert_eq!(one.excluded.len(), 1);
        assert_eq!(one.totals.covered, 1);
        store.shutdown().await;
        Ok(())
    }
}
