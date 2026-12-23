use super::*;
use olem_cli::{doctor, projects::Projects};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub label: &'static str,
    pub result: Result<String, String>,
}

fn terminal() -> Result<String> {
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("powershell.exe");
        c.args(["-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $env:Path=[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User'); (Get-Command olem -ErrorAction Stop).Source"]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new(std::env::var_os("SHELL").unwrap_or_else(|| "/bin/zsh".into()));
        c.args(["-lic", "command -v olem"]);
        c
    };
    let output = discovery::run(&mut command, 10)?;
    ensure!(
        output.status.success(),
        "新终端找不到 olem，请确认 PATH 和 Shell 配置"
    );
    Ok(std::str::from_utf8(&output.stdout)?
        .lines()
        .last()
        .context("新终端未返回程序路径")?
        .trim()
        .to_owned())
}

fn check_terminal(binary: &Path) -> Result<String> {
    let actual = terminal()?;
    ensure!(
        discovery::resolve(Path::new(&actual))
            .is_ok_and(|p| p == olem_proto::normalize_canon_path(binary)),
        "终端使用的是 {actual}，请检查别名和 PATH 中的目录顺序。"
    );
    Ok("与所选 CLI 路径一致".into())
}

fn daemons(projects: Projects, version: &str) -> Result<doctor::GlobalHealth> {
    // 已发布的 CLI 不一定支持 doctor --global。直接复用只读探测，避免依赖外部命令格式。
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("无法启动守护进程检查")?;
    runtime.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(30),
            doctor::check_daemons(projects, version),
        )
        .await
        .context("守护进程检查超时，请稍后重试")
    })
}

// 项目索引会保留已删除的临时工作区。用户指定的目录、损坏的索引和权限错误仍逐项报告。
fn missing_projects(projects: &mut Projects, extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    projects.issues.retain(|issue| {
        if let Some(path) = &issue.worktree_root
            && path.is_absolute()
            && !extra.contains(path)
            && matches!(path.try_exists(), Ok(false))
        {
            missing.push(path.clone());
            return false;
        }
        true
    });
    missing
}

fn daemon_results(report: doctor::GlobalHealth) -> Vec<Diagnostic> {
    let mut items = vec![Diagnostic {
        label: "守护进程",
        result: Ok(if report.projects.is_empty() {
            "暂无可检查的项目".into()
        } else {
            format!(
                "已检查 {} 个工作树，{} 个守护进程正在运行",
                report.projects.len(),
                report.running_daemons
            )
        }),
    }];
    for issue in report.issues {
        items.push(Diagnostic {
            label: "项目索引",
            result: Err(match issue.worktree_root {
                Some(root) => format!("{} · {}", root.display(), issue.message),
                None => issue.message,
            }),
        });
    }
    for p in report.projects {
        let root = p.worktree_root.display();
        let (label, result) = if let Some(error) = p.daemon_error {
            ("连接失败", Err(format!("{root} · {error}")))
        } else if let Some(version) = p.daemon_version {
            if p.daemon_up_to_date {
                ("运行正常", Ok(format!("v{version} · {root}")))
            } else {
                (
                    "版本不符",
                    Err(format!("v{version} · {root} · 任务结束后请重连宿主")),
                )
            }
        } else {
            continue;
        };
        items.push(Diagnostic { label, result });
    }
    items
}

impl State {
    pub fn diagnose(&mut self, extra: Vec<PathBuf>) {
        self.diagnostics = vec![Diagnostic {
            label: "终端命令",
            result: check_terminal(&self.binary).map_err(|e| format!("{e:#}")),
        }];
        self.missing_projects.clear();
        let Some(version) = &self.active else { return };
        let mut projects = Projects::known(extra.clone());
        self.missing_projects = missing_projects(&mut projects, &extra);
        match daemons(projects, version) {
            Ok(report) => self.diagnostics.extend(daemon_results(report)),
            Err(e) => self.diagnostics.push(Diagnostic {
                label: "守护进程",
                result: Err(format!("{e:#}")),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_cli::projects::ProjectIssue;

    #[test]
    fn deleted_index_entries_are_grouped_without_hiding_explicit_or_invalid_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let deleted = tmp.path().join("deleted");
        let added = tmp.path().join("added");
        let mut projects = Projects::default();
        for path in [Some(deleted.clone()), Some(added.clone()), None] {
            projects.issues.push(ProjectIssue {
                kind: if path.is_some() { "directory" } else { "index" },
                worktree_root: path,
                message: "读取失败".into(),
            });
        }
        assert_eq!(
            missing_projects(&mut projects, std::slice::from_ref(&added)),
            [deleted]
        );
        assert_eq!(projects.issues.len(), 2);
        assert_eq!(projects.issues[0].worktree_root.as_ref(), Some(&added));
        assert_eq!(projects.issues[1].kind, "index");
    }
    #[test]
    fn daemon_checks_distinguish_idle_projects_and_partial_failures() {
        let idle = doctor::RepoDaemonHealth {
            is_git_repo: true,
            worktree_root: "idle".into(),
            daemon_running: false,
            daemon_pid: None,
            daemon_version: None,
            daemon_protocol_version: None,
            daemon_up_to_date: true,
            daemon_error: None,
        };
        let running = doctor::RepoDaemonHealth {
            worktree_root: "active".into(),
            daemon_running: true,
            daemon_pid: Some(12),
            daemon_version: Some("0.1.16".into()),
            ..idle.clone()
        };
        let checks = daemon_results(doctor::GlobalHealth {
            projects: vec![
                running.clone(),
                doctor::RepoDaemonHealth {
                    worktree_root: "linked".into(),
                    ..running
                },
                doctor::RepoDaemonHealth {
                    worktree_root: "offline".into(),
                    daemon_error: Some("连接失败".into()),
                    daemon_up_to_date: false,
                    ..idle.clone()
                },
                idle,
            ],
            running_daemons: 1,
            issues: vec![ProjectIssue {
                worktree_root: Some("removed".into()),
                kind: "directory",
                message: "目录不存在".into(),
            }],
        });
        assert!(checks[0].result.as_ref().unwrap().contains("1 个守护进程"));
        let errors: Vec<_> = checks
            .iter()
            .filter_map(|c| c.result.as_ref().err())
            .collect();
        assert_eq!(errors.len(), 2);
        assert!(errors[0].contains("removed"));
        assert!(errors[1].contains("offline"));
        assert_eq!(checks.len(), 5);
    }
}
