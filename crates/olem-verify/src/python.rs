use super::{SandboxSpec, VerifyPlan, VerifySubPlan};
use anyhow::{Context, Result};
use olem_graph::parse_tree;
use olem_proto::proc_exec::quote_shell_arg;
use olem_proto::{GrammarId, TempDirGuard, VerifyRequest, VerifyScope};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };
const RUNNER_DIR: &str = "OLEM_UNITTEST_DIR";
const RUNNER_PATH: &str = if cfg!(windows) {
    r#""%OLEM_UNITTEST_DIR%\unittest_runner.py""#
} else {
    r#""$OLEM_UNITTEST_DIR/unittest_runner.py""#
};

fn venv_program(root: &Path, env: &BTreeMap<String, String>, name: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) {
        format!("Scripts/{name}.exe")
    } else {
        format!("bin/{name}")
    };
    let active = env.get("VIRTUAL_ENV").map(PathBuf::from).or_else(|| {
        if env.contains_key("PATH") {
            None
        } else {
            std::env::var_os("VIRTUAL_ENV").map(PathBuf::from)
        }
    });
    [root.join(".venv"), root.join("venv")]
        .into_iter()
        .chain(active)
        .map(|dir| dir.join(&exe))
        .find(|path| path.is_file())
}

fn python_command(root: &Path, request: &VerifyRequest) -> String {
    venv_program(root, &request.client_env, "python")
        .map(|path| quote_shell_arg(&path.to_string_lossy()))
        .unwrap_or_else(|| PYTHON.to_owned())
}

fn pytest_command(root: &Path, request: &VerifyRequest) -> String {
    if let Some(exe) = venv_program(root, &request.client_env, "pytest") {
        return quote_shell_arg(&exe.to_string_lossy());
    }
    let path = request
        .client_env
        .get("PATH")
        .map(std::ffi::OsString::from)
        .or_else(|| std::env::var_os("PATH"));
    let names: &[&str] = if cfg!(windows) {
        &["pytest.exe", "pytest.cmd", "pytest.bat", "pytest"]
    } else {
        &["pytest"]
    };
    if path.is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| names.iter().any(|name| dir.join(name).is_file()))
    }) {
        "pytest".into()
    } else {
        // A module-only installation still works. A missing pytest must
        // surface as a command failure, never a successful partial unittest run.
        format!("{} -m pytest", python_command(root, request))
    }
}

#[derive(Default)]
struct Discovery {
    load_tests: bool,
    pytest: bool,
}

fn discovery(source: &str) -> Discovery {
    // TestCase methods alone do not imply pytest. Inspect module-level
    // definitions, including decorated and async functions, without importing.
    if !source.lines().any(|line| {
        line.starts_with("def ") || line.starts_with("async def ") || line.starts_with("class Test")
    }) {
        return Discovery::default();
    }
    let Some(tree) = parse_tree(GrammarId::Python, source) else {
        return Discovery::default();
    };
    let mut cursor = tree.walk();
    let mut discovery = Discovery::default();
    for node in tree.root_node().named_children(&mut cursor) {
        let def = node.child_by_field_name("definition").unwrap_or(node);
        let Some(name) = def.child_by_field_name("name") else {
            continue;
        };
        let name = &source[name.byte_range()];
        if def.kind() == "function_definition" && name == "load_tests" {
            discovery.load_tests = true;
        }
        discovery.pytest |= match def.kind() {
            "function_definition" => name.starts_with("test"),
            "class_definition" => {
                name.starts_with("Test")
                    && def.child_by_field_name("superclasses").is_none_or(|args| {
                        args.named_child_count() == 0 || &source[args.byte_range()] == "(object)"
                    })
                    && source[def.byte_range()].contains("def test")
            }
            _ => false,
        };
    }
    discovery
}

pub(super) fn plan(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    paths: &[Cow<'_, str>],
    outside_subprojects: bool,
) -> Result<Vec<VerifySubPlan>> {
    let mut discovered = Vec::new();
    let mut packages = HashSet::new();
    let mut configured = work_root.join("pytest.ini").is_file();
    let pyproject = work_root.join("pyproject.toml");
    if pyproject.is_file() {
        let toml = fs::read_to_string(&pyproject)
            .with_context(|| format!("reading {}", pyproject.display()))?;
        configured |= olem_proto::toml_fields::split(&toml, b'\n')
            .any(|line| matches!(line, "[tool.pytest]" | "[tool.pytest.ini_options]"));
    }
    for path in paths {
        let name = path.rsplit('/').next().unwrap();
        if name == "conftest.py" {
            configured = true;
        }
        let package = path.strip_suffix("/__init__.py");
        if package.is_none() && !is_python_unittest_filename(name) {
            continue;
        }
        let source =
            fs::read(work_root.join(path.as_ref())).with_context(|| format!("reading {path}"))?;
        let info = discovery(&String::from_utf8_lossy(&source));
        if let Some(dir) = package {
            // A package can register its whole suite from __init__.py.
            if !info.load_tests {
                continue;
            }
            packages.insert(dir);
        }
        discovered.push((path.to_string(), info));
    }
    let has_hooks = discovered.iter().any(|(_, info)| info.load_tests);
    let mut unit = Vec::new();
    let mut pytest = Vec::new();
    let mut shared = Vec::new();
    for (path, info) in discovered {
        let in_hook = info.load_tests
            || path
                .match_indices('/')
                .any(|(i, _)| packages.contains(&path[..i]));
        if in_hook {
            if info.pytest && !path.ends_with("/__init__.py") {
                shared.push(path.clone());
            }
            unit.push(path);
        } else if configured || info.pytest {
            pytest.push(path);
        } else {
            unit.push(path);
        }
    }
    // pytest handles ordinary TestCases itself, but ignores the load_tests
    // protocol. Keep hook-owned suites intact and collect their free functions
    // separately without running the same TestCase twice.
    if !has_hooks && !pytest.is_empty() {
        pytest.append(&mut unit);
    }
    let mut steps = Vec::new();
    if !unit.is_empty() {
        steps.push(plan_unittest(orig_root, work_root, request, &unit));
    }
    if !pytest.is_empty() || (configured && !outside_subprojects && !has_hooks) {
        let restrict = outside_subprojects
            || has_hooks
            || (!configured
                && pytest.iter().any(|file| {
                    let name = file.rsplit('/').next().unwrap();
                    !name.starts_with("test_") && !name.ends_with("_test.py")
                }));
        steps.push(plan_pytest(
            orig_root,
            work_root,
            request,
            restrict.then_some(&pytest),
            false,
        ));
    }
    if !shared.is_empty() {
        steps.push(plan_pytest(
            orig_root,
            work_root,
            request,
            Some(&shared),
            true,
        ));
    }
    Ok(steps)
}

fn is_python_unittest_filename(name: &str) -> bool {
    name.ends_with(".py")
        && !matches!(name, "__init__.py" | "conftest.py" | "setup.py")
        && (name.starts_with("test") || name.ends_with("_test.py"))
}

fn collect_python_affected_tests_in(
    work_root: &Path,
    changed_files: &[String],
    discovered: Option<&[String]>,
) -> BTreeSet<String> {
    let known = discovered.map(|files| files.iter().map(String::as_str).collect::<HashSet<_>>());
    let exists = |path: &str| {
        known.as_ref().map_or_else(
            || work_root.join(path).is_file(),
            |files| files.contains(path),
        )
    };
    let mut targets = BTreeSet::new();
    let mut anywhere = HashSet::new();
    for file in changed_files {
        let path = file.trim_start_matches("./");
        let (parent, base) = path.rsplit_once('/').unwrap_or(("", path));
        let Some(stem) = base.strip_suffix(".py") else {
            continue;
        };
        if is_python_unittest_filename(base) && exists(path) {
            targets.insert(path.to_owned());
            continue;
        }
        if stem.is_empty() || stem == "__init__" {
            continue;
        }
        let mut names = vec![format!("test{stem}.py")];
        let conventional = [format!("test_{stem}.py"), format!("{stem}_test.py")];
        if discovered.is_some() {
            anywhere.extend(conventional);
        } else {
            names.extend(conventional);
        }
        let stripped = parent.strip_prefix("src/").unwrap_or(parent);
        let mirrored = format!("tests/{stripped}");
        for dir in ["", "tests", parent, &mirrored] {
            if dir == "tests/" {
                continue;
            }
            for name in &names {
                let candidate = if dir.is_empty() {
                    name.clone()
                } else {
                    format!("{dir}/{name}")
                };
                if exists(&candidate) {
                    targets.insert(candidate);
                }
            }
        }
    }
    if let Some(files) = discovered {
        targets.extend(
            files
                .iter()
                .filter(|path| anywhere.contains(path.rsplit('/').next().unwrap()))
                .cloned(),
        );
    }
    targets
}

pub(super) fn plan_pytest(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    files: Option<&[String]>,
    functions_only: bool,
) -> VerifySubPlan {
    let exe = pytest_command(orig_root, request);
    let command = |files: &[String]| {
        let mut cmd = format!("{exe} -q");
        if functions_only {
            cmd.push_str(" -p no:unittest");
        }
        for file in files {
            cmd.push(' ');
            cmd.push_str(&quote_shell_arg(file));
        }
        cmd
    };
    let full = command(files.unwrap_or_default());
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let targets: Vec<_> =
            collect_python_affected_tests_in(work_root, &request.changed_files, files)
                .into_iter()
                .collect();
        if !targets.is_empty() && files.is_none_or(|all| targets.len() < all.len()) {
            let mut plan = VerifySubPlan::with_fallback(
                "pytest",
                vec![command(&targets)],
                vec![full],
                format!(
                    "detected Python project; running pytest for {} affected test file(s)",
                    targets.len()
                ),
            );
            plan.uncovered_scope.push(
                "other pytest files outside affected selection were not verified (run scope=\"full\" for complete coverage)".into(),
            );
            return plan;
        }
    }
    VerifySubPlan::simple(
        "pytest",
        vec![full],
        "detected Python test project; running pytest",
    )
}

fn plan_unittest(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    discovered: &[String],
) -> VerifySubPlan {
    let py = python_command(orig_root, request);
    let mut lists = Vec::new();
    let mut command = |files: &[String]| {
        let args = files
            .iter()
            .map(|s| quote_shell_arg(s))
            .collect::<Vec<_>>()
            .join(" ");
        // Keep the command well below the cmd.exe limit, even with quoted paths.
        if files.len() > 64 || args.len() > 4096 || args.contains(['\n', '\r']) {
            let data = serde_json::to_vec(files).expect("serializing Python test paths");
            let name = format!("targets-{}.json", &blake3::hash(&data).to_hex()[..16]);
            let cmd = format!("{py} -B {RUNNER_PATH} --targets-file {name}");
            lists.push((name, data));
            cmd
        } else {
            format!("{py} -B {RUNNER_PATH} {args}")
        }
    };
    let full = command(discovered);
    let mut plan = VerifySubPlan::simple(
        "unittest",
        vec![full],
        format!(
            "detected {} Python unittest file(s) across test*.py and *_test.py",
            discovered.len()
        ),
    );
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let targets: Vec<_> =
            collect_python_affected_tests_in(work_root, &request.changed_files, Some(discovered))
                .into_iter()
                .collect();
        if !targets.is_empty() && targets.len() < discovered.len() {
            plan.fallback_commands = std::mem::replace(&mut plan.commands, vec![command(&targets)]);
            plan.selection_rationale = format!(
                "detected Python unittest files; running {} affected test file(s)",
                targets.len()
            );
            plan.uncovered_scope.push(format!(
                "{} other Python unittest file(s) outside affected selection (run scope=\"full\" for complete coverage)",
                discovered.len() - targets.len()
            ));
        }
    }
    plan.python_target_lists = lists;
    plan
}

pub(super) fn prepare(
    plan: &VerifyPlan,
    orig_root: &Path,
    target_dir: &Path,
    sandbox: &mut SandboxSpec,
) -> Result<Option<TempDirGuard>> {
    let mut runner = None;
    for sub in &plan.subplans {
        if !matches!(sub.toolchain.as_str(), "unittest" | "pytest") {
            continue;
        }
        let root = sub.work_subdir.as_ref().map(|dir| orig_root.join(dir));
        allow_environment(
            sandbox,
            root.as_deref().unwrap_or(orig_root),
            &sub.toolchain,
        );
        if sub.toolchain != "unittest" {
            continue;
        }
        // Plan IDs stay deterministic. Only execution creates private files,
        // kept alive through any fallback and mutation runs.
        if runner.is_none() {
            let dir = TempDirGuard::new_in(target_dir, "olem-unittest")?;
            fs::write(
                dir.path().join("unittest_runner.py"),
                include_bytes!("unittest_runner.py"),
            )?;
            sandbox
                .client_env
                .insert(RUNNER_DIR.into(), dir.path().to_string_lossy().into_owned());
            runner = Some(dir);
        }
        let dir = runner.as_ref().unwrap().path();
        for (name, data) in &sub.python_target_lists {
            fs::write(dir.join(name), data)
                .with_context(|| format!("writing unittest targets {name}"))?;
        }
    }
    Ok(runner)
}

// Virtual environments are dependencies, excluded from the source snapshot.
// Only grant read access to the selected environment, never the source tree.
pub(super) fn allow_environment(spec: &mut SandboxSpec, root: &Path, toolchain: &str) {
    let program = |name| venv_program(root, &spec.client_env, name);
    let exe = match toolchain {
        "pytest" => program("pytest").or_else(|| program("python")),
        "unittest" => program("python"),
        _ => return,
    };
    let Some(dir) = exe.as_deref().and_then(Path::parent).and_then(Path::parent) else {
        return;
    };
    if !dir.join("pyvenv.cfg").is_file() {
        return;
    }
    spec.allow_read_directory(dir);
}
