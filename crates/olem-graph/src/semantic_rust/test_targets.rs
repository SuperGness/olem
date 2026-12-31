//! Resolve Cargo test selectors without starting a subprocess during impact analysis.
use super::{
    AUTO_TARGETS, normalize_cargo_rel_path, parent_rel_dir, parse_cargo_manifest, relative_to,
};
use anyhow::{Context, Result};
use olem_proto::{GrammarId, proc_exec::quote_shell_arg, read_regular_file, toml_fields};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

struct Target {
    entry: String,
    selector: String,
}

/// Cargo metadata can describe a prerequisite binary and libtest parallelism.
/// Never interpolate a command supplied by the repository.
#[derive(Default)]
struct TestSetup {
    build: Option<(String, String)>,
    build_features: Vec<String>,
    threads: Option<std::num::NonZeroUsize>,
}

fn test_setups(raw: &str) -> Result<HashMap<String, TestSetup>> {
    let mut setups = HashMap::<String, TestSetup>::new();
    if !raw.contains("metadata.olem.test.") {
        return Ok(setups);
    }
    for (section, field, value) in toml_fields::settings(raw) {
        let Some(target) = section.strip_prefix("package.metadata.olem.test.") else {
            continue;
        };
        let name = super::cargo_key(target);
        let setup = setups
            .entry(format!("--test {}", quote_shell_arg(&name)))
            .or_default();
        match field {
            "build-bin" => {
                let spec = toml_fields::string(value).context("build-bin must be a string")?;
                let (package, bin) = spec
                    .split_once(':')
                    .context("build-bin expects package:binary")?;
                for name in [package, bin] {
                    anyhow::ensure!(
                        !name.is_empty()
                            && !name.starts_with('-')
                            && name
                                .chars()
                                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_')),
                        "invalid Cargo name in {section}.build-bin"
                    );
                }
                setup.build = Some((package.to_owned(), bin.to_owned()));
            }
            "build-features" => {
                let features = toml_fields::array_items(value)
                    .map(|raw| {
                        let feature = toml_fields::string(raw)
                            .context("build-features items must be strings")?;
                        anyhow::ensure!(
                            !feature.is_empty()
                                && !feature.starts_with('-')
                                && feature
                                    .chars()
                                    .all(|c| { c.is_alphanumeric() || matches!(c, '-' | '_') }),
                            "invalid Cargo feature in {section}.build-features"
                        );
                        Ok(feature)
                    })
                    .collect::<Result<Vec<_>>>()?;
                anyhow::ensure!(
                    !features.is_empty(),
                    "{section}.build-features expects a nonempty array"
                );
                setup.build_features = features;
            }
            "test-threads" => {
                setup.threads = Some(value.parse().with_context(|| {
                    format!("{section}.test-threads expects a positive integer")
                })?)
            }
            _ => anyhow::bail!("unknown {section}.{field}"),
        }
    }
    Ok(setups)
}

pub(crate) struct Package {
    root: PathBuf,
    command: String,
    setups: HashMap<String, TestSetup>,
    targets: Vec<Target>,
    modules: HashMap<String, Modules>,
}

// Cargo recognizes both tests/name.rs and tests/name/main.rs (and equivalent
// paths for bins, examples and benches). Resolve submodules from these entries.
fn implicit_targets(root: &Path, dir: &str) -> Result<Vec<(String, String)>> {
    let mut targets = Vec::new();
    let entries = match std::fs::read_dir(root.join(dir)) {
        Ok(entries) => entries,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(targets);
        }
        Err(err) => return Err(err).with_context(|| format!("reading Cargo targets in {dir}")),
    };
    for entry in entries {
        let entry = entry?;
        let filename = entry.file_name();
        let Some(file) = filename.to_str().filter(|s| !s.starts_with('.')) else {
            continue;
        };
        if let Some(stem) = file.strip_suffix(".rs")
            && entry.path().is_file()
        {
            targets.push((stem.to_owned(), format!("{dir}{file}")));
        } else if entry.path().join("main.rs").is_file() {
            targets.push((file.to_owned(), format!("{dir}{file}/main.rs")));
        }
    }
    Ok(targets)
}

impl Package {
    pub(crate) fn load(worktree: &Path, path: &str) -> Result<Self> {
        let dir = parent_rel_dir(path);
        let root = worktree.join(dir);
        let raw = read_regular_file(&worktree.join(path))?;
        let raw = std::str::from_utf8(&raw)?;
        let manifest = parse_cargo_manifest(raw);
        let setups = test_setups(raw)?;
        let mut edition = manifest.workspace_edition.clone();
        if manifest.edition.is_none() && edition.is_none() && !manifest.targets.is_empty() {
            for ancestor in Path::new(dir).ancestors().skip(1) {
                let parent = worktree.join(ancestor).join("Cargo.toml");
                if parent.is_file() {
                    let raw = read_regular_file(&parent)?;
                    let workspace = parse_cargo_manifest(std::str::from_utf8(&raw)?);
                    if workspace.is_workspace {
                        edition = workspace.workspace_edition;
                        break;
                    }
                }
            }
        }
        let auto_targets = manifest.auto_targets(edition.as_deref());
        let name = manifest.package_name.context("missing package.name")?;
        let mut command = "cargo test".to_owned();
        // Workspace default-members need not include the package at its root.
        if !dir.is_empty() || manifest.is_workspace {
            command.push_str(&format!(" -p {}", quote_shell_arg(&name)));
        }
        let mut targets = Vec::new();
        if manifest.autolib || manifest.lib.is_some() {
            let path = manifest
                .lib
                .and_then(|t| t.path)
                .unwrap_or_else(|| "src/lib.rs".into());
            if let Some(entry) = normalize_cargo_rel_path(&root, "", &path)
                && root.join(&entry).is_file()
            {
                targets.push(Target {
                    entry,
                    selector: "--lib".into(),
                });
            }
        }
        for ((kind, _, dir), auto) in AUTO_TARGETS.into_iter().zip(auto_targets) {
            let declared = manifest.targets.iter().filter(|t| t.tag == kind);
            let mut implicit = Vec::new();
            if auto || declared.clone().any(|t| t.path.is_none()) {
                implicit = implicit_targets(&root, dir)?;
                if kind == "bin" && root.join("src/main.rs").is_file() {
                    implicit.push((name.clone(), "src/main.rs".to_owned()));
                }
            }
            // A declaration can rename a discovered file or replace a target's path.
            let mut add = |name: &str, entry: String| {
                targets.push(Target {
                    entry,
                    selector: format!("--{kind} {}", quote_shell_arg(name)),
                })
            };
            for target in declared {
                let Some(name) = target.name.as_deref() else {
                    continue;
                };
                let entry = match target.path.as_deref() {
                    Some(path) => normalize_cargo_rel_path(&root, "", path),
                    None => implicit
                        .iter()
                        .find(|(n, _)| n == name)
                        .map(|(_, p)| p.clone()),
                };
                implicit.retain(|(n, p)| n != name && Some(p) != entry.as_ref());
                if let Some(entry) = entry
                    && root.join(&entry).is_file()
                {
                    add(name, entry);
                }
            }
            if auto {
                for (name, entry) in implicit {
                    add(&name, entry);
                }
            }
        }
        Ok(Self {
            root,
            command,
            setups,
            targets,
            modules: HashMap::new(),
        })
    }

    pub(crate) fn command(&mut self, file: &str, inline: bool) -> Result<Option<String>> {
        if !self.root.join(file).is_file() {
            return Ok(None);
        }
        let render = |target: &Target, module: Option<&str>| {
            let setup = self.setups.get(&target.selector);
            let mut cmd = String::new();
            if let Some((package, bin)) = setup.and_then(|s| s.build.as_ref()) {
                cmd.push_str(&format!("cargo build -p {package} --bin {bin}"));
                if let Some(features) = setup
                    .map(|s| s.build_features.as_slice())
                    .filter(|features| !features.is_empty())
                {
                    cmd.push_str(" --features ");
                    cmd.push_str(&quote_shell_arg(&features.join(",")));
                }
                cmd.push_str(" && ");
            }
            cmd.push_str(&self.command);
            cmd.push(' ');
            cmd.push_str(&target.selector);
            if let Some(module) = module.filter(|_| !inline) {
                cmd.push(' ');
                cmd.push_str(&quote_shell_arg(&format!("{module}::")));
            }
            if let Some(threads) = setup.and_then(|s| s.threads) {
                cmd.push_str(&format!(" -- --test-threads={threads}"));
            }
            cmd
        };
        if let Some(target) = self.targets.iter().find(|t| t.entry == file) {
            return Ok(Some(render(target, None)));
        }
        let mut command = None;
        for target in &self.targets {
            let Some(module) = module_path(&self.root, &mut self.modules, &target.entry, file)?
            else {
                continue;
            };
            // A shared helper may belong to multiple binaries. Don't pick one arbitrarily.
            if command.is_some() {
                return Ok(None);
            }
            command = Some(render(target, Some(&module)));
        }
        Ok(command)
    }
}

#[derive(Default)]
struct Modules {
    names: HashSet<String>,
    paths: HashMap<String, String>,
}

impl Modules {
    fn load(root: &Path, entry: &str) -> Result<Self> {
        let raw =
            read_regular_file(&root.join(entry)).with_context(|| format!("reading {entry}"))?;
        let source = std::str::from_utf8(&raw)?;
        // Most crate roots declare modules before a much larger implementation.
        // No module can start past the last possible keyword. Only cut after a
        // complete top-level declaration, never inside a string, comment or body.
        let Some((at, _)) = source.rmatch_indices("mod").find(|&(i, _)| {
            !source.as_bytes()[i + 3..]
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        }) else {
            return Ok(Self::default());
        };
        let tree = source[at..]
            .find(';')
            .map(|n| at + n + 1)
            .filter(|&end| end < source.len() / 2)
            .and_then(|end| crate::parse_tree(GrammarId::Rust, &source[..end]))
            .filter(|tree| {
                let root = tree.root_node();
                !root.has_error()
                    && root
                        .named_descendant_for_byte_range(at, at + 3)
                        .is_some_and(|item| {
                            item.kind() == "mod_item" && item.parent() == Some(root)
                        })
            })
            .or_else(|| crate::parse_tree(GrammarId::Rust, source))
            .context("parsing Rust modules")?;
        let mut modules = Self::default();
        modules.collect(source, tree.root_node(), "");
        Ok(modules)
    }

    fn collect(&mut self, source: &str, node: tree_sitter::Node<'_>, prefix: &str) {
        let mut path = None;
        for item in node.named_children(&mut node.walk()) {
            if item.is_extra() {
                continue;
            }
            if item.kind() == "attribute_item" {
                if let Some(attr) = item.named_child(0)
                    && let Some(key) = attr.named_child(0)
                    && &source[key.byte_range()] == "path"
                    && let Some(value) = attr.child_by_field_name("value")
                {
                    path = toml_fields::string(&source[value.byte_range()]);
                }
                continue;
            }
            if item.kind() == "mod_item"
                && let Some(name) = item.child_by_field_name("name")
            {
                let name = format!(
                    "{prefix}{}",
                    source[name.byte_range()].trim_start_matches("r#")
                );
                if let Some(body) = item.child_by_field_name("body") {
                    self.collect(source, body, &format!("{name}/"));
                } else if let Some(custom) = path.take() {
                    self.paths.insert(format!("{prefix}{custom}"), name);
                } else {
                    self.names.insert(name);
                }
            }
            path = None;
        }
    }
}

// Follow only the module declarations on the way to this file. A matching
// directory alone does not mean Rust compiled the tests it contains.
fn module_path(
    root: &Path,
    cache: &mut HashMap<String, Modules>,
    entry: &str,
    file: &str,
) -> Result<Option<String>> {
    use std::collections::hash_map::Entry;
    let mut current = entry.to_owned();
    let mut dir = parent_rel_dir(entry);
    let mut prefix = String::new();
    while let Some(relative) = relative_to(file, dir) {
        let modules = match cache.entry(current.clone()) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(Modules::load(root, &current)?),
        };
        if let Some(name) =
            relative_to(file, parent_rel_dir(&current)).and_then(|path| modules.paths.get(path))
        {
            return Ok(Some(format!("{prefix}{name}").replace('/', "::")));
        }
        let stem = relative.strip_suffix(".rs").unwrap_or(relative);
        let name = stem.strip_suffix("/mod").unwrap_or(stem);
        if modules.names.contains(name) {
            return Ok(Some(format!("{prefix}{name}").replace('/', "::")));
        }
        let Some(parent) = relative
            .match_indices('/')
            .map(|(i, _)| &relative[..i])
            .find(|name| modules.names.contains(*name))
        else {
            break;
        };
        prefix.push_str(parent);
        prefix.push('/');
        dir = &file[..file.len() - relative.len() + parent.len()];
        current = format!("{dir}.rs");
        if !root.join(&current).is_file() {
            current = format!("{dir}/mod.rs");
            if !root.join(&current).is_file() {
                break;
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod setup_tests {
    use super::*;

    #[test]
    fn module_declarations_match_whole_file_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for declarations in [
            "mod first; #[path = \"custom.rs\"] pub mod second;",
            "mod first; mod nested { pub mod r#type; }",
            "mod first; mod /* comment ; */ last;",
            "mod first; mod\nsecond; // mod ignored;",
            "mod first; const TEXT: &str = r#\"mod skipped;\"#;",
            "mod first; fn local() { mod private; }",
            "mod first; macro_rules! def { () => {mod generated;}; }",
            "mod first; mod broken { mod last;",
            "pub fn model() {}",
        ] {
            let source = format!("{declarations}\n{}", "fn model() {}\n".repeat(32));
            std::fs::write(root.join("lib.rs"), &source).unwrap();
            let actual = Modules::load(root, "lib.rs").unwrap();
            let tree = crate::parse_tree(GrammarId::Rust, &source).unwrap();
            let mut reference = Modules::default();
            reference.collect(&source, tree.root_node(), "");
            assert_eq!(actual.names, reference.names, "{declarations}");
            assert_eq!(actual.paths, reference.paths, "{declarations}");
        }
    }

    #[test]
    fn setup_applies_only_to_the_named_test_and_preserves_filters() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let raw = "[package]\nname='example'\n[package.metadata.olem.test.client]\nbuild-bin='demo-cli:demo'\nbuild-features=['test-hooks']\ntest-threads=1\n";
        std::fs::write(root.join("Cargo.toml"), raw).unwrap();
        std::fs::create_dir_all(root.join("tests/client")).unwrap();
        std::fs::write(root.join("tests/client/main.rs"), "mod smoke;").unwrap();
        std::fs::write(root.join("tests/client/smoke.rs"), "").unwrap();
        std::fs::write(root.join("tests/other.rs"), "").unwrap();
        let mut pkg = Package::load(root, "Cargo.toml").unwrap();
        for (path, want) in [
            (
                "tests/client/main.rs",
                "cargo build -p demo-cli --bin demo --features test-hooks && cargo test --test client -- --test-threads=1",
            ),
            (
                "tests/client/smoke.rs",
                "cargo build -p demo-cli --bin demo --features test-hooks && cargo test --test client smoke:: -- --test-threads=1",
            ),
            ("tests/other.rs", "cargo test --test other"),
        ] {
            assert_eq!(pkg.command(path, false).unwrap().as_deref(), Some(want));
        }
        assert!(test_setups(&raw.replace("demo-cli:demo", "demo-cli:demo && other")).is_err());
        assert!(test_setups(&raw.replace("threads=1", "threads=0")).is_err());
        assert!(test_setups(&raw.replace("test-hooks", "bad feature")).is_err());
    }
}
