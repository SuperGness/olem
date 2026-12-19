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

const BIN: &str = if cfg!(windows) { "Scripts" } else { "bin" };

fn executable(bin: &Path, name: &str) -> PathBuf {
    bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

// All entry points use the same search order: project, workspace, caller.
fn venv_bins(
    project: &Path,
    workspace: &Path,
    env: &BTreeMap<String, String>,
) -> impl Iterator<Item = PathBuf> + use<> {
    let active = env.get("VIRTUAL_ENV").map(PathBuf::from).or_else(|| {
        if env.contains_key("PATH") {
            None
        } else {
            std::env::var_os("VIRTUAL_ENV").map(PathBuf::from)
        }
    });
    let local = |dir: &Path| [dir.join(".venv"), dir.join("venv")];
    local(project)
        .into_iter()
        .chain(
            (workspace != project)
                .then(|| local(workspace))
                .into_iter()
                .flatten(),
        )
        .chain(active.filter(|path| path.is_absolute()))
        .map(|dir| dir.join(BIN))
}

fn venv_bin(project: &Path, workspace: &Path, request: &VerifyRequest) -> Option<PathBuf> {
    venv_bins(project, workspace, &request.client_env)
        .find(|bin| executable(bin, "python").is_file() || executable(bin, "pytest").is_file())
}

fn program(bin: &Path, name: &str) -> String {
    let exe = executable(bin, name);
    if name == "pytest" && !exe.is_file() {
        // Never mix the project's interpreter with another environment's pytest.
        return format!("{} -m pytest", program(bin, "python"));
    }
    let exe = if name == "python3" && !exe.is_file() {
        executable(bin, "python")
    } else {
        exe
    };
    quote_shell_arg(&exe.to_string_lossy())
}

fn python_command(root: &Path, request: &VerifyRequest) -> String {
    venv_bin(
        root,
        request.worktree_root.as_deref().unwrap_or(root),
        request,
    )
    .map(|bin| program(&bin, "python"))
    .unwrap_or_else(|| PYTHON.to_owned())
}

fn pytest_command(root: &Path, request: &VerifyRequest) -> String {
    if let Some(bin) = venv_bin(
        root,
        request.worktree_root.as_deref().unwrap_or(root),
        request,
    ) {
        return program(&bin, "pytest");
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
        format!("{PYTHON} -m pytest")
    }
}

// Only resolve literal executable names. Paths in arguments, script bodies and
// comments are relative to the snapshot and must stay byte-for-byte unchanged.
fn unquote(word: &str, windows: bool) -> &str {
    let quote = if !windows && word.starts_with('\'') {
        '\''
    } else {
        '"'
    };
    word.strip_prefix(quote)
        .and_then(|s| s.strip_suffix(quote))
        .unwrap_or(word)
}

// Olem and Python's shlex.quote use different literal escapes for an
// apostrophe inside a single-quoted path. Do not evaluate shell expansions.
fn literal_path(word: &str) -> Cow<'_, Path> {
    let path = unquote(word, cfg!(windows));
    if cfg!(unix) && word.starts_with('\'') && path.contains('\'') {
        return Cow::Owned(path.replace(r#"'\''"#, "'").replace(r#"'"'"'"#, "'").into());
    }
    Cow::Borrowed(Path::new(path))
}

const PROGRAMS: [&str; 3] = ["python", "python3", "pytest"];

fn python_name(word: &str, windows: bool) -> Option<(&'static str, Option<&'static str>)> {
    let word = unquote(word, windows);
    let normalized;
    let word = if windows {
        normalized = word.replace('\\', "/").to_ascii_lowercase();
        normalized.strip_suffix(".exe").unwrap_or(&normalized)
    } else {
        word
    };
    let (name, dir) = match word.rsplit_once('/') {
        None => (word, None),
        Some((path, name)) => {
            let path = path.strip_prefix("./").unwrap_or(path);
            let dir = match (windows, path) {
                (false, ".venv/bin") | (true, ".venv/scripts") => ".venv",
                (false, "venv/bin") | (true, "venv/scripts") => "venv",
                _ => return None,
            };
            (name, Some(dir))
        }
    };
    Some((PROGRAMS.into_iter().find(|&exe| name == exe)?, dir))
}

#[cfg(any(windows, test))]
fn cmd_programs(command: &str) -> Vec<std::ops::Range<usize>> {
    // cmd.exe uses double quotes and caret escapes, not Bash quoting.
    let mut ranges = Vec::new();
    let mut start = None;
    let mut quoted = false;
    let mut next = true;
    let mut chars = command.char_indices();
    while let Some((i, ch)) = chars.next() {
        if !quoted && matches!(ch, '&' | '|' | '(' | ')' | '<' | '>' | ' ' | '\t') {
            if let Some(from) = start.take() {
                ranges.push(from..i);
            }
            if matches!(ch, '&' | '|' | '(') {
                next = true;
            }
            continue;
        }
        if next {
            start = Some(i);
            next = false;
        }
        if ch == '"' {
            quoted = !quoted;
        } else if ch == '^' && !quoted {
            chars.next();
        }
    }
    if let Some(from) = start {
        ranges.push(from..command.len());
    }
    ranges
}

#[cfg(windows)]
use cmd_programs as shell_programs;

#[cfg(not(windows))]
fn shell_programs(command: &str) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    if let Some(tree) = parse_tree(GrammarId::Bash, command) {
        olem_graph::outline::walk_preorder(tree.root_node(), |node, _| {
            if node.kind() == "command"
                && let Some(name) = node.child_by_field_name("name")
            {
                let mut cursor = node.walk();
                let override_env = node.named_children(&mut cursor).any(|part| {
                    part.kind() == "variable_assignment"
                        && part.child_by_field_name("name").is_some_and(|key| {
                            matches!(&command[key.byte_range()], "PATH" | "VIRTUAL_ENV")
                        })
                });
                if !override_env {
                    ranges.push(name.byte_range());
                }
                return false;
            }
            !matches!(node.kind(), "function_definition" | "heredoc_body")
        });
    }
    ranges
}

// Limit how many summaries can be credited. A name in a path, argument or
// printed test output does not imply a second invocation. For custom wrappers
// keep the existing single-summary behavior.
pub(super) fn test_invocations(command: &str, runner: &str) -> usize {
    let mut count = 0;
    for range in shell_programs(command) {
        let path = literal_path(&command[range.clone()]);
        let Some(name) = path.file_stem().and_then(|n| n.to_str()) else {
            continue;
        };
        if runner == "pytest" && name.eq_ignore_ascii_case("pytest") {
            count += 1;
        } else if name.eq_ignore_ascii_case("python") || name.eq_ignore_ascii_case("python3") {
            let mut args = command[range.end..].split_whitespace();
            for arg in args.by_ref() {
                if arg == "-m" {
                    count += usize::from(args.next() == Some(runner));
                    break;
                }
                if !arg.starts_with('-') || matches!(arg, "-c" | "--" | "-") {
                    break;
                }
            }
        }
    }
    count.max(1)
}

// Follow literal "cd dir && ..." chains inside the workspace. A computed
// directory or an unsuccessful cd cannot safely select an interpreter.
fn visit_programs(
    root: &Path,
    command: &str,
    mut visit: impl FnMut(&Path, std::ops::Range<usize>),
) {
    let names = shell_programs(command);
    let mut cwd = root.to_path_buf();
    for (i, range) in names.iter().enumerate() {
        let word = &command[range.clone()];
        if word != "cd" && !(cfg!(windows) && word.eq_ignore_ascii_case("cd")) {
            visit(&cwd, range.clone());
            continue;
        }
        let Some(next) = names.get(i + 1) else { break };
        let Some(arg) = command[range.end..next.start].trim_end().strip_suffix("&&") else {
            break;
        };
        let arg = arg.trim();
        let arg = if cfg!(windows) {
            arg.split_once(char::is_whitespace)
                .filter(|(flag, _)| flag.eq_ignore_ascii_case("/d"))
                .map_or(arg, |(_, dir)| dir)
        } else {
            arg.strip_prefix("-- ").unwrap_or(arg)
        };
        let path = literal_path(arg.trim());
        if path.is_absolute() {
            break;
        }
        let Ok(next) = olem_proto::try_normalize_canon_path(&cwd.join(path)) else {
            break;
        };
        if !next.starts_with(root) {
            break;
        }
        cwd = next;
    }
}

// A caller can name another project's interpreter without changing directory.
// Resolve the bin directory, never the executable symlink to the base Python.
fn workspace_program(root: &Path, cwd: &Path, word: &str) -> Option<(PathBuf, &'static str)> {
    let path = literal_path(word);
    let (name, _) = python_name(path.file_name()?.to_str()?, cfg!(windows))?;
    let dir = path.parent()?;
    if !olem_proto::paths_eq_platform(Path::new(dir.file_name()?), Path::new(BIN)) {
        return None;
    }
    let bin = olem_proto::try_normalize_canon_path(&cwd.join(dir)).ok()?;
    (bin.starts_with(root)
        && bin.parent()?.join("pyvenv.cfg").is_file()
        && executable(&bin, name).is_file())
    .then_some((bin, name))
}

pub(super) fn explicit_commands(root: &Path, request: &VerifyRequest) -> Vec<String> {
    let mut commands = request.commands.clone();
    for cmd in &mut commands {
        let mut edits = Vec::new();
        visit_programs(root, cmd, |cwd, range| {
            let word = &cmd[range.clone()];
            let selected = match python_name(word, cfg!(windows)) {
                Some((name, None)) => venv_bin(cwd, root, request).map(|bin| (bin, name)),
                Some((name, Some(dir))) => {
                    let bin = cwd.join(dir).join(BIN);
                    executable(&bin, name).is_file().then_some((bin, name))
                }
                None => workspace_program(root, cwd, word),
            };
            if let Some((bin, name)) = selected {
                edits.push((range, program(&bin, name)));
            }
        });
        for (range, resolved) in edits.into_iter().rev() {
            cmd.replace_range(range, &resolved);
        }
    }
    commands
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
        if !matches!(
            sub.toolchain.as_str(),
            "unittest" | "pytest" | "custom-shell"
        ) {
            continue;
        }
        allow_environment(sandbox, &sub.exec_dir(orig_root), orig_root, &sub.commands);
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

// Virtual environments stay out of the source snapshot. Only grant read access
// to environments selected by an actual verification command.
pub(super) fn allow_environment(
    spec: &mut SandboxSpec,
    root: &Path,
    workspace: &Path,
    commands: &[String],
) {
    for cmd in commands {
        visit_programs(root, cmd, |cwd, range| {
            let word = &cmd[range];
            let bin = venv_bins(cwd, workspace, &spec.client_env)
                .find(|bin| is_program(word, bin))
                .or_else(|| workspace_program(workspace, cwd, word).map(|(bin, _)| bin));
            if let Some(bin) = bin
                && !spec.python_bins.contains(&bin)
                && bin.parent().unwrap().join("pyvenv.cfg").is_file()
            {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                spec.allow_read_directory(bin.parent().unwrap());
                spec.python_bins.push(bin);
            }
        });
    }
}

fn is_program(word: &str, bin: &Path) -> bool {
    let path = literal_path(word);
    PROGRAMS.iter().any(|name| {
        let exe = executable(bin, name);
        olem_proto::paths_eq_platform(&path, &exe)
            || (cfg!(windows) && word == quote_shell_arg(&exe.to_string_lossy()))
    })
}

// Scope activation to the executable, so a later command in the same shell
// does not inherit the previous project's PATH.
#[cfg(not(windows))]
pub(super) fn activate<'a>(spec: &SandboxSpec, command: &'a str) -> Cow<'a, str> {
    let mut out = Cow::Borrowed(command);
    if !spec.python_bins.is_empty() {
        for range in shell_programs(command).into_iter().rev() {
            let Some(bin) = spec
                .python_bins
                .iter()
                .find(|bin| is_program(&command[range.clone()], bin))
            else {
                continue;
            };
            let venv = quote_shell_arg(&bin.parent().unwrap().to_string_lossy());
            let bin = quote_shell_arg(&bin.to_string_lossy());
            out.to_mut().insert_str(
                range.start,
                &format!(r#"VIRTUAL_ENV={venv} PATH={bin}:"$PATH" "#),
            );
        }
    }
    out
}

#[cfg(windows)]
pub(super) fn activate<'a>(
    spec: &SandboxSpec,
    command: &'a str,
    proc: &mut tokio::process::Command,
) -> Result<Cow<'a, str>> {
    let mut out = Cow::Borrowed(command);
    if spec.python_bins.is_empty() {
        return Ok(out);
    }
    let programs = cmd_programs(command);
    let selected = |word: &str| spec.python_bins.iter().find(|bin| is_program(word, bin));
    // cmd.exe has no per-command environment assignments. Keep shell operators
    // in the original shell and forward the program's argv without a second
    // shell parse. Only the child inherits the selected environment.
    let [single] = programs.as_slice() else {
        const LAUNCH: &str = concat!(
            r#" -I -S -c "import os,subprocess,sys; "#,
            "d=os.path.dirname(sys.argv[1]); os.environ['VIRTUAL_ENV']=os.path.dirname(d); ",
            "os.environ['PATH']=d+os.pathsep+os.environ.get('PATH',''); ",
            r#"sys.exit(subprocess.call(sys.argv[1:]))" "#,
        );
        for range in programs.into_iter().rev() {
            if let Some(bin) = selected(&command[range.clone()]) {
                let python = program(bin, "python");
                out.to_mut()
                    .insert_str(range.start, &format!("{python}{LAUNCH}"));
            }
        }
        return Ok(out);
    };
    let Some(bin) = selected(&command[single.clone()]) else {
        return Ok(out);
    };
    let path = spec
        .client_env
        .get("PATH")
        .map(std::ffi::OsString::from)
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();
    let dirs = std::env::split_paths(&path).filter(|dir| dir != bin);
    let path = std::env::join_paths(std::iter::once(bin.clone()).chain(dirs))
        .with_context(|| format!("preparing Python PATH for {}", bin.display()))?;
    proc.env("VIRTUAL_ENV", bin.parent().unwrap())
        .env("PATH", path);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_paths_are_recognized_only_in_program_position() {
        let cmd = r#"echo ".venv\Scripts\python.exe && pytest" && ".\.venv\Scripts\pytest.exe" -q || VENV/Scripts/Python.EXE -m unittest & python.exe -V"#;
        let programs: Vec<_> = cmd_programs(cmd)
            .into_iter()
            .filter_map(|range| python_name(&cmd[range], true))
            .collect();
        assert_eq!(
            programs,
            [
                ("pytest", Some(".venv")),
                ("python", Some("venv")),
                ("python", None)
            ]
        );
        assert_eq!(python_name(r#""C:\My Tools\python.exe""#, true), None);
        assert_eq!(python_name(r".\.venv\Scripts\..\custom.exe", true), None);
        assert_eq!(python_name("pytest.exe", true), Some(("pytest", None)));
        assert_eq!(python_name("python.exe", false), None);
        assert_eq!(python_name("./python", false), None);
    }

    #[cfg(unix)]
    #[test]
    fn only_shell_programs_are_resolved_and_environment_overrides_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project's tests");
        let bin = root.join(".venv/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(root.join(".venv/pyvenv.cfg"), "").unwrap();
        fs::write(bin.join("python"), "").unwrap();
        let unchanged = [
            r#"echo ".venv/bin/python" 'pytest' # python"#,
            "cat <<EOF\npython\nEOF",
            "PATH=/usr/bin python -V",
            "VIRTUAL_ENV=/other python -V",
            "/usr/bin/python -V",
            "venv/bin/python -V",
            "./python -V",
            "other --command 'python -m pytest'",
        ];
        let req = VerifyRequest {
            commands: unchanged
                .iter()
                .copied()
                .chain([
                    r#"printf 'pytest' && python -c "print('.venv/bin/python')""#,
                    "DEBUG=1 '.venv/bin/python' -V",
                ])
                .map(str::to_owned)
                .collect(),
            ..Default::default()
        };
        let resolved = explicit_commands(&root, &req);
        assert_eq!(resolved[..unchanged.len()], unchanged);
        let exe = quote_shell_arg(&bin.join("python").to_string_lossy());
        assert!(is_program(&exe, &bin));
        let shlex = exe.replace(r#"'\''"#, r#"'"'"'"#);
        assert!(is_program(&shlex, &bin));
        assert_eq!(
            resolved[unchanged.len()],
            format!(r#"printf 'pytest' && {exe} -c "print('.venv/bin/python')""#)
        );
        assert_eq!(resolved.last().unwrap(), &format!("DEBUG=1 {exe} -V"));
    }
}
