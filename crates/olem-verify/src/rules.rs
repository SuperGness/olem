use anyhow::{Context, Result, bail, ensure};
use ignore::overrides::{Override, OverrideBuilder};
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
    pub(crate) fn path_matches(&self, snapshot: &Path, changed_files: &[String]) -> bool {
        let Some(paths) = &self.paths else {
            return true;
        };
        changed_files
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
    for (index, definition) in parsed.rules.into_iter().enumerate() {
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

        let cwd_rel = safe_relative_path(&definition.cwd, &context)?;
        let cwd_path = snapshot.join(&cwd_rel);
        let cwd = olem_proto::try_normalize_canon_path(&cwd_path).with_context(|| {
            format!("{context}.cwd does not exist in the frozen snapshot: {cwd_path:?}")
        })?;
        ensure!(
            cwd.starts_with(&snapshot),
            "{context}.cwd resolves outside the frozen snapshot"
        );
        ensure!(cwd.is_dir(), "{context}.cwd must name a directory");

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

fn safe_relative_path(value: &str, rule: &str) -> Result<PathBuf> {
    ensure!(!value.is_empty(), "{rule}.cwd must not be empty");
    let path = Path::new(value);
    ensure!(!path.is_absolute(), "{rule}.cwd must be relative");
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => relative.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("{rule}.cwd must stay inside the frozen snapshot, got {value:?}")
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
        assert!(configured[0].path_matches(&root, &["apps/api/src/lib.rs".into()]));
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
