use anyhow::{Context, Result, bail, ensure};
use ignore::overrides::{Override, OverrideBuilder};
use olem_proto::{MissingRequiredFile, VerifyFileState, VerifyRequest, VerifyScope};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

const RULES_FILE: &str = "olem.verify.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    rules: Vec<RuleDefinition>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleDefinition {
    pub(crate) name: String,
    pub(crate) kind: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default = "default_cwd")]
    cwd: String,
    #[serde(default)]
    pub(crate) commands: Vec<String>,
    #[serde(default)]
    pub(crate) requires_env: Vec<String>,
    #[serde(default)]
    requires_files: Vec<String>,
    #[serde(default)]
    tests: Vec<String>,
}

fn default_cwd() -> String {
    ".".into()
}

#[derive(Debug)]
pub(crate) struct ConfiguredRule {
    pub(crate) definition: RuleDefinition,
    pub(crate) cwd: PathBuf,
    paths: Option<Override>,
    tests: Option<Override>,
}

impl ConfiguredRule {
    pub(crate) fn selected(&self, snapshot: &Path, request: &VerifyRequest) -> bool {
        let Some(paths) = &self.paths else {
            return true;
        };
        request.scope == VerifyScope::Full
            || request
                .changed_files
                .iter()
                .any(|path| paths.matched(snapshot.join(path), false).is_whitelist())
    }

    pub(crate) fn matched_tests<'a>(
        &self,
        snapshot: &Path,
        files: impl Iterator<Item = &'a str>,
    ) -> Vec<String> {
        let Some(tests) = &self.tests else {
            return Vec::new();
        };
        let mut matched = files
            .filter_map(|file| {
                let path = snapshot.join(file);
                let in_cwd = path.strip_prefix(&self.cwd).ok()?;
                tests.matched(&path, false).is_whitelist().then(|| {
                    let name = in_cwd.to_string_lossy();
                    if cfg!(windows) {
                        name.replace('\\', "/")
                    } else {
                        name.into_owned()
                    }
                })
            })
            .collect::<Vec<_>>();
        matched.sort();
        matched.dedup();
        matched
    }

    pub(crate) fn has_test_mapping(&self) -> bool {
        self.tests.is_some()
    }

    /// When a snapshot lacks a required file, inspect the workspace only to explain why.
    pub(crate) fn missing_files(
        &self,
        workspace: &Path,
        execution_root: &Path,
    ) -> Result<Vec<MissingRequiredFile>> {
        let local = workspace == execution_root;
        let mut missing = Vec::new();
        for path in &self.definition.requires_files {
            let state = required_file_state(execution_root, path)?;
            if state == VerifyFileState::Present {
                continue;
            }
            missing.push(MissingRequiredFile {
                path: path.clone(),
                workspace: if local {
                    state
                } else {
                    required_file_state(workspace, path)?
                },
                snapshot: (!local).then_some(state),
                git_ignored: None,
            });
        }
        Ok(missing)
    }
}

fn required_file_state(root: &Path, path: &str) -> Result<VerifyFileState> {
    use std::io::ErrorKind;
    let resolved = match olem_proto::try_normalize_canon_path(&root.join(path)) {
        Ok(resolved) => resolved,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(VerifyFileState::Missing),
        Err(err) if err.kind() == ErrorKind::NotADirectory => return Ok(VerifyFileState::NotFile),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("cannot resolve requires_files path {path:?}"));
        }
    };
    ensure!(
        resolved.starts_with(root),
        "requires_files path {path:?} resolves outside the verification root"
    );
    let metadata = fs::metadata(resolved)
        .with_context(|| format!("cannot inspect requires_files path {path:?}"))?;
    Ok(if metadata.is_file() {
        VerifyFileState::Present
    } else {
        VerifyFileState::NotFile
    })
}

fn mark_git_ignored(workspace: &Path, files: &mut [MissingRequiredFile]) -> Result<()> {
    let paths: Vec<_> = files
        .iter()
        .filter(|f| f.workspace == VerifyFileState::Present)
        .map(|f| f.path.as_str())
        .collect();
    if paths.is_empty() || !workspace.join(".git").try_exists()? {
        return Ok(());
    }
    let output = olem_proto::git::git_path_status(workspace, "check-ignore", &[], &paths)?;
    let ignored: HashSet<_> = output.split_terminator('\0').collect();
    for file in files
        .iter_mut()
        .filter(|f| f.workspace == VerifyFileState::Present)
    {
        file.git_ignored = Some(ignored.contains(file.path.as_str()));
    }
    Ok(())
}

pub(crate) fn diagnose_missing_requirements(
    workspace: &Path,
    env: &[String],
    files: &mut [MissingRequiredFile],
) -> String {
    let state = |state| match state {
        VerifyFileState::Present => "present",
        VerifyFileState::Missing => "missing",
        VerifyFileState::NotFile => "not a regular file",
    };
    let mut details: Vec<_> = env
        .iter()
        .map(|key| format!("missing required environment variable {key}"))
        .collect();
    let git_status = mark_git_ignored(workspace, files);
    for file in files.iter() {
        let mut detail = format!(
            "required file {:?} (workspace: {}",
            file.path,
            state(file.workspace)
        );
        if let Some(snapshot) = file.snapshot {
            detail.push_str(&format!(", snapshot: {}", state(snapshot)));
        }
        if file.git_ignored == Some(true) {
            detail.push_str(", git-ignored");
        }
        detail.push(')');
        details.push(detail);
    }
    if let Err(error) = git_status {
        details.push(format!("Git ignore status unavailable ({error})"));
    }
    let hint = if env.is_empty()
        && files
            .iter()
            .all(|f| f.workspace == VerifyFileState::Present)
    {
        "With explicit user approval for all commands, use `olem verify --local --rules` with the same scope and changed files. Writes persist."
    } else {
        "Provide the missing test prerequisites before retrying."
    };
    format!(
        "Verification environment incomplete: {}. {hint}",
        details.join(", ")
    )
}

/// Resolve the rules file and working directories within the selected verification root.
pub(crate) fn load(snapshot: &Path) -> Result<Vec<ConfiguredRule>> {
    let snapshot = olem_proto::try_normalize_canon_path(snapshot)
        .with_context(|| format!("cannot resolve frozen verification snapshot {snapshot:?}"))?;
    let path = snapshot.join(RULES_FILE);
    let metadata = fs::symlink_metadata(&path).with_context(|| {
        format!("rules are enabled but {RULES_FILE} is missing from the frozen snapshot")
    })?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "{RULES_FILE} must be a regular file inside the frozen snapshot"
    );
    let canonical_file = olem_proto::try_normalize_canon_path(&path)
        .with_context(|| format!("cannot resolve verification rules file {path:?}"))?;
    ensure!(
        canonical_file.starts_with(&snapshot),
        "{RULES_FILE} resolves outside the frozen snapshot"
    );
    ensure!(metadata.is_file(), "{RULES_FILE} must be a regular file");

    let source = fs::read_to_string(&canonical_file)
        .with_context(|| format!("cannot read verification rules file {canonical_file:?}"))?;
    let parsed: RulesFile =
        serde_json::from_str(&source).with_context(|| format!("invalid JSON in {RULES_FILE}"))?;
    ensure!(
        !parsed.rules.is_empty(),
        "{RULES_FILE} must contain at least one rule"
    );

    let mut names = HashSet::new();
    let mut configured = Vec::with_capacity(parsed.rules.len());
    for (index, mut definition) in parsed.rules.into_iter().enumerate() {
        let context = format!("{RULES_FILE}.rules[{index}]");
        ensure!(
            !definition.name.trim().is_empty(),
            "{context}.name must not be empty"
        );
        ensure!(
            names.insert(definition.name.clone()),
            "duplicate rule name {:?}",
            definition.name
        );
        ensure!(
            !definition.kind.trim().is_empty(),
            "{context}.kind must not be empty"
        );
        ensure!(
            !definition.commands.is_empty(),
            "{context}.commands must contain at least one command"
        );
        for key in &definition.requires_env {
            ensure!(
                !key.is_empty() && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
                "{context}.requires_env contains an invalid name {key:?}"
            );
        }
        for (command_index, command) in definition.commands.iter().enumerate() {
            ensure!(
                !command.trim().is_empty(),
                "{context}.commands[{command_index}] must not be empty"
            );
            if let Some((prefix, suffix)) = command.split_once("{tests}") {
                ensure!(
                    !definition.tests.is_empty(),
                    "{context}.commands[{command_index}] needs a tests mapping"
                );
                ensure!(
                    prefix.ends_with([' ', '\t'])
                        && (suffix.is_empty() || suffix.starts_with([' ', '\t']))
                        && !suffix.contains("{tests}")
                        && super::check_shell_syntax(prefix).valid
                        && (!cfg!(windows) || prefix.matches('"').count().is_multiple_of(2)),
                    "{context}.commands[{command_index}] must use {{tests}} as a single unquoted argument"
                );
            }
        }

        let cwd_rel = safe_relative_path(&definition.cwd, &format!("{context}.cwd"))?;
        let cwd_path = snapshot.join(&cwd_rel);
        let cwd = olem_proto::try_normalize_canon_path(&cwd_path).with_context(|| {
            format!("{context}.cwd does not exist in the frozen snapshot: {cwd_path:?}")
        })?;
        ensure!(
            cwd.starts_with(&snapshot),
            "{context}.cwd resolves outside the frozen snapshot"
        );
        ensure!(cwd.is_dir(), "{context}.cwd must name a directory");

        for (i, path) in definition.requires_files.iter_mut().enumerate() {
            let field = format!("{context}.requires_files[{i}]");
            let normalized = path.replace('\\', "/");
            ensure!(
                !normalized.contains('\0') && normalized.as_bytes().get(1) != Some(&b':'),
                "{field} must name a relative file"
            );
            let relative = safe_relative_path(&normalized, &field)?;
            ensure!(
                !relative.as_os_str().is_empty() && !normalized.ends_with('/'),
                "{field} must name a file"
            );
            *path = olem_proto::git::slash_path(&cwd.strip_prefix(&snapshot)?.join(relative));
        }

        let paths = build_matcher(&snapshot, &definition.paths)
            .with_context(|| format!("invalid {context}.paths"))?;
        let tests = build_matcher(&cwd, &definition.tests)
            .with_context(|| format!("invalid {context}.tests"))?;
        configured.push(ConfiguredRule {
            definition,
            cwd,
            paths,
            tests,
        });
    }
    Ok(configured)
}

fn build_matcher(root: &Path, patterns: &[String]) -> Result<Option<Override>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = OverrideBuilder::new(root);
    for pattern in patterns {
        let normalized = normalize_pattern(pattern)?;
        builder
            .add(&normalized)
            .with_context(|| format!("invalid glob pattern {pattern:?}"))?;
    }
    Ok(Some(builder.build()?))
}

fn normalize_pattern(pattern: &str) -> Result<String> {
    ensure!(!pattern.is_empty(), "glob pattern must not be empty");
    ensure!(
        !pattern.starts_with('!'),
        "negative glob patterns are not supported"
    );
    let normalized = pattern.replace('\\', "/");
    let path = Path::new(&normalized);
    ensure!(!path.is_absolute(), "glob patterns must be relative paths");
    for component in path.components() {
        ensure!(
            !matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ),
            "glob patterns must not escape their base directory"
        );
    }
    Ok(normalized)
}

pub(super) fn safe_relative_path(value: &str, field: &str) -> Result<PathBuf> {
    ensure!(!value.is_empty(), "{field} must not be empty");
    let path = Path::new(value);
    ensure!(!path.is_absolute(), "{field} must be relative");
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => relative.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("{field} must stay inside the verification root, got {value:?}")
            }
        }
    }
    Ok(relative)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn loads_subproject_rules_and_resolves_test_mapping() {
        let dir = tempdir().unwrap();
        let root = olem_proto::try_normalize_canon_path(dir.path()).unwrap();
        fs::create_dir_all(root.join("apps/api/src")).unwrap();
        fs::create_dir_all(root.join("apps/api/tests")).unwrap();
        fs::write(root.join("apps/api/src/lib.rs"), "pub fn api() {}").unwrap();
        fs::write(root.join("apps/api/tests/api.rs"), "#[test] fn api() {}").unwrap();
        fs::write(
            root.join(RULES_FILE),
            r#"{"rules":[{"name":"api","kind":"unit","paths":["apps/api/src/**"],"cwd":"apps/api","commands":["cargo test -- {tests}"],"tests":["tests/*.rs"]}]}"#,
        )
        .unwrap();

        let configured = load(&root).unwrap();
        let files = [
            "apps/api/src/lib.rs",
            "apps/api/tests/api.rs",
            "apps/other/tests/api.rs",
        ];
        let request = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["apps/api/src/lib.rs".into()],
            ..Default::default()
        };
        assert!(configured[0].selected(&root, &request));
        assert_eq!(
            configured[0].matched_tests(&root, files.into_iter()),
            ["tests/api.rs"]
        );
    }

    #[test]
    fn rejects_malformed_configuration_and_working_directory_escape() {
        let dir = tempdir().unwrap();
        let root = olem_proto::try_normalize_canon_path(dir.path()).unwrap();
        fs::write(root.join(RULES_FILE), "{").unwrap();
        assert!(
            load(&root)
                .unwrap_err()
                .to_string()
                .contains("invalid JSON")
        );

        fs::write(
            root.join(RULES_FILE),
            r#"{"rules":[{"name":"bad","kind":"unit","cwd":"../outside","commands":["true"]}]}"#,
        )
        .unwrap();
        assert!(
            load(&root)
                .unwrap_err()
                .to_string()
                .contains("must stay inside")
        );
    }

    #[test]
    fn requires_files_rejects_empty_and_escaping_paths() {
        let dir = tempdir().unwrap();
        for path in [
            "",
            ".",
            "../x",
            "sub/../x",
            "/etc/passwd",
            r"..\x",
            r"C:\x",
            r"\\host\x",
        ] {
            let config = serde_json::json!({"rules": [{
                "name": "x", "kind": "unit", "commands": ["echo ok"], "requires_files": [path]
            }]});
            fs::write(dir.path().join(RULES_FILE), config.to_string()).unwrap();
            let error = load(dir.path()).unwrap_err().to_string();
            assert!(
                error.contains("rules[0].requires_files[0]"),
                "{path:?}: {error}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn requires_files_rejects_links_outside_either_root() {
        let workspace = tempdir().unwrap();
        let snapshot = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("file"), "").unwrap();
        fs::write(
            snapshot.path().join(RULES_FILE),
            r#"{"rules":[{"name":"x","kind":"unit","commands":["echo ok"],"requires_files":["link/file"]}]}"#,
        ).unwrap();
        let rule = load(snapshot.path()).unwrap().remove(0);
        for root in [workspace.path(), snapshot.path()] {
            symlink(outside.path(), root.join("link")).unwrap();
            let error = rule
                .missing_files(workspace.path(), snapshot.path())
                .unwrap_err();
            assert!(error.to_string().contains("resolves outside"), "{error}");
            fs::remove_file(root.join("link")).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_rules_file_symlink_outside_snapshot() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(
            outside.path().join(RULES_FILE),
            r#"{"rules":[{"name":"x","kind":"unit","commands":["true"]}]}"#,
        )
        .unwrap();
        symlink(outside.path().join(RULES_FILE), dir.path().join(RULES_FILE)).unwrap();
        assert!(
            load(dir.path())
                .unwrap_err()
                .to_string()
                .contains("regular file")
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_working_directory_symlink_outside_snapshot() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        symlink(outside.path(), dir.path().join("external")).unwrap();
        fs::write(
            dir.path().join(RULES_FILE),
            r#"{"rules":[{"name":"x","kind":"unit","cwd":"external","commands":["true"]}]}"#,
        )
        .unwrap();
        assert!(
            load(dir.path())
                .unwrap_err()
                .to_string()
                .contains("resolves outside the frozen snapshot")
        );
    }
}
