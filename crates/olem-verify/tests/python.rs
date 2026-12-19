use olem_proto::{VerifiedCoverage, VerifyRequest, VerifyResponse, VerifyScope};
use olem_verify::run_verify;
use std::fs;
use std::path::Path;
use tempfile::{TempDir, tempdir};

fn project(files: &[(&str, &str)]) -> TempDir {
    let dir = tempdir().unwrap();
    for (name, body) in files {
        let path = dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    dir
}

async fn verify(root: &Path, changes: &[&str]) -> VerifyResponse {
    let req = VerifyRequest {
        scope: if changes.is_empty() {
            VerifyScope::Full
        } else {
            VerifyScope::Affected
        },
        changed_files: changes.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    run_verify(root, &req, None).await.unwrap()
}

const GOOD: &str = "import unittest\nclass Good(unittest.TestCase):\n    def test_ok(self): pass\n";

#[tokio::test]
async fn spawn_and_deferred_imports_use_real_names_in_separate_roots() {
    let test = r#"import multiprocessing, unittest
from pathlib import Path
from helper import value

def worker(queue):
    from helper import value
    queue.put((__name__, value))

class Proc(unittest.TestCase):
    def test_spawn(self):
        from late import expected
        self.assertEqual(value, expected)
        self.assertEqual(value, Path(__file__).parent.name)
        ctx = multiprocessing.get_context("spawn")
        q = ctx.Queue()
        p = ctx.Process(target=worker, args=(q,))
        p.start()
        p.join(10)
        self.assertEqual(p.exitcode, 0)
        self.assertEqual(q.get(timeout=2), ("test_proc", expected))
"#;
    let dir = project(&[
        ("a/test_proc.py", test),
        ("a/helper.py", "value = 'a'"),
        ("a/late.py", "expected = 'a'"),
        ("b/test_proc.py", test),
        ("b/helper.py", "value = 'b'"),
        ("b/late.py", "expected = 'b'"),
    ]);
    let result = verify(dir.path(), &[]).await;
    assert!(result.passed, "{}", result.output);
    assert_eq!(result.executed_test_count, Some(2));
    assert_eq!(result.verified_scope, VerifiedCoverage::FullSuite);

    fs::write(dir.path().join("b/helper.py"), "value = 'broken'").unwrap();
    let result = verify(dir.path(), &[]).await;
    assert!(!result.passed, "{}", result.output);
    assert!(result.output.contains("broken"), "{}", result.output);
    assert_eq!(result.executed_test_count, Some(2));
}

#[tokio::test]
async fn imports_do_not_repeat_initialization_and_skip_is_not_an_error() {
    let dir = project(&[
        (
            "tests/test_a.py",
            "from pathlib import Path\nPath('registered').touch(exist_ok=False)\n",
        ),
        ("tests/test_b.py", "import test_a\n"),
        ("tests/test_ok.py", GOOD),
        ("service/pkg/__init__.py", ""),
        (
            "service/pkg/test_skip.py",
            "import unittest\nraise unittest.SkipTest('optional')",
        ),
        ("service/pkg/helper.py", "value = 7"),
        (
            "service/pkg/test_relative.py",
            "from .helper import value\nassert value == 7",
        ),
    ]);
    let result = verify(dir.path(), &[]).await;
    assert!(result.passed, "{}", result.output);
    assert_eq!(result.executed_test_count, Some(1));
    assert!(result.output.contains("optional"), "{}", result.output);
}

#[tokio::test]
async fn count_only_started_cases_and_ignore_summaries_printed_by_tests() {
    let dir = project(&[
        (
            "test_noise.py",
            r#"import unittest
print("Ran 120 tests in 0.000s")
class Skipped(unittest.TestCase):
    @unittest.skip("optional")
    def test_skip(self): pass
"#,
        ),
        (
            "test_class.py",
            r#"import unittest
class SkippedClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raise unittest.SkipTest("optional class")
    def test_one(self): pass
"#,
        ),
    ]);
    let empty = verify(dir.path(), &[]).await;
    assert!(
        !empty.passed && empty.zero_tests_executed,
        "{}",
        empty.output
    );
    assert_eq!(empty.executed_test_count, Some(0));
    fs::write(dir.path().join("test_good.py"), GOOD).unwrap();
    let result = verify(dir.path(), &[]).await;
    assert!(result.passed, "{}", result.output);
    assert_eq!(result.executed_test_count, Some(1));
}

#[tokio::test]
async fn same_function_name_in_two_modules_keeps_both_checks() {
    let first = r#"import unittest
def check(): pass
def load_tests(loader, tests, pattern):
    return unittest.TestSuite([unittest.FunctionTestCase(check)])
"#;
    let second = first.replace("pass", "raise AssertionError('second check')");
    let dir = project(&[("tests/test_a.py", first), ("tests/test_b.py", &second)]);
    let result = verify(dir.path(), &[]).await;
    assert!(
        !result.passed && result.output.contains("second check"),
        "{}",
        result.output
    );
    assert_eq!(result.executed_test_count, Some(2));
}

#[tokio::test]
async fn package_discovery_honors_load_tests_and_custom_suites() {
    let dir = project(&[
        ("test_other.py", GOOD),
        (
            "tests/__init__.py",
            r#"from . import cases
def load_tests(loader, tests, pattern):
    return loader.loadTestsFromModule(cases)
"#,
        ),
        (
            "tests/cases.py",
            r#"import unittest
class Case(unittest.TestCase):
    def __init__(self, value=1):
        super().__init__('runTest')
        self.value = value
    def runTest(self):
        self.assertGreater(self.value, self.minimum)
class Fixture(unittest.TestSuite):
    def run(self, result, debug=False):
        Case.minimum = 0
        return super().run(result, debug)
def load_tests(loader, tests, pattern):
    return Fixture([Case(1), Case(-1)])
"#,
        ),
    ]);
    let result = verify(dir.path(), &[]).await;
    assert!(
        !result.passed && result.output.contains("-1 not greater than 0"),
        "{}",
        result.output
    );
    assert_eq!(result.executed_test_count, Some(3));
    fs::write(
        dir.path().join("tests/test_ignored.py"),
        "raise AssertionError('duplicate discovery')",
    )
    .unwrap();
    let selected = verify(dir.path(), &["tests/test_ignored.py"]).await;
    assert!(
        !selected.passed && selected.output.contains("-1 not greater than 0"),
        "{}",
        selected.output
    );
    assert_eq!(selected.executed_test_count, Some(2));
}

#[tokio::test]
async fn selected_non_identifier_files_and_namespace_packages_are_not_lost() {
    let dir = project(&[
        ("tests/test_good.py", GOOD),
        ("tests/test-with-dash.py", GOOD),
        (
            "tests/test-skip.py",
            "import unittest\nraise unittest.SkipTest('optional')",
        ),
        ("tests/helper.py", "value = 7"),
        (
            "tests/test_relative.py",
            "from .helper import value\nimport unittest\nclass T(unittest.TestCase):\n    def test_it(self): self.assertEqual(value, 7)",
        ),
    ]);
    let result = verify(dir.path(), &[]).await;
    assert!(result.passed, "{}", result.output);
    assert_eq!(result.executed_test_count, Some(3), "{}", result.output);
}

#[tokio::test]
async fn mentioning_the_pytest_cache_does_not_replace_unittest() {
    let dir = project(&[
        (
            "pyproject.toml",
            "[tool.ruff]\nexclude = ['.pytest_cache']\n",
        ),
        ("tests/test_sample.py", GOOD),
    ]);
    let result = verify(dir.path(), &[]).await;
    assert_eq!(result.toolchain, "unittest");
    assert!(result.passed, "{}", result.output);
}

#[tokio::test]
async fn mixed_pytest_and_unittest_cannot_silently_drop_a_function() {
    let dir = project(&[(
        "test_both.py",
        &format!("{GOOD}\ndef test_business(): assert False\n"),
    )]);
    for configured in [false, true] {
        if configured {
            fs::write(dir.path().join("pytest.ini"), "[pytest]\n").unwrap();
        }
        let result = verify(dir.path(), &[]).await;
        assert_eq!(result.toolchain, "pytest");
        assert!(!result.passed, "{}", result.output);
        assert_eq!(result.verified_scope, VerifiedCoverage::Uncovered);
        if result.output.contains("No module named pytest") {
            assert_eq!(result.executed_test_count, None);
        } else {
            assert_eq!(result.executed_test_count, Some(2), "{}", result.output);
            assert!(result.output.contains("test_business"), "{}", result.output);
        }
    }
}

#[tokio::test]
async fn pytest_functions_and_unittest_hooks_can_coexist_in_the_same_project_and_file() {
    let dir = project(&[
        (
            "test_mix.py",
            r#"import unittest
from pathlib import Path
class Example(unittest.TestCase):
    def test_once(self):
        Path('only_once').touch(exist_ok=False)
def load_tests(loader, tests, pattern):
    return tests
def test_business():
    assert False
"#,
        ),
        (
            "legacy/__init__.py",
            "from . import cases\ndef load_tests(loader, tests, pattern): return loader.loadTestsFromModule(cases)",
        ),
        (
            "legacy/cases.py",
            "import unittest\nclass Case(unittest.TestCase):\n    def test_other(self): self.fail('package hook ran')",
        ),
    ]);
    let result = verify(dir.path(), &[]).await;
    assert_eq!(result.toolchain, "unittest+pytest");
    assert!(
        !result.passed && result.output.contains("package hook ran"),
        "{}",
        result.output
    );
    assert_eq!(result.executed_targets.len(), 2);
    assert!(result.executed_targets[1].contains("-p no:unittest"));
    if result.output.contains("No module named pytest") {
        assert_eq!(result.executed_test_count, Some(2));
    } else {
        assert_eq!(result.executed_test_count, Some(3), "{}", result.output);
        assert!(result.output.contains("test_business"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn local_pytest_is_used_for_the_filter_and_its_empty_collection_fallback() {
    use std::os::unix::fs::PermissionsExt;
    let dir = project(&[
        ("pytest.ini", "[pytest]\n"),
        ("test_util.py", "def helper(): pass"),
        ("test_real.py", "def test_real(): pass"),
        (".venv/pyvenv.cfg", ""),
        (
            ".venv/bin/pytest",
            r#"#!/bin/sh
if [ "$*" = "-q test_util.py" ]; then
    exit 5
fi
[ "$*" = "-q" ] || exit 2
echo '1 passed in 0.01s'
"#,
        ),
    ]);
    fs::set_permissions(
        dir.path().join(".venv/bin/pytest"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let result = verify(dir.path(), &["test_util.py"]).await;
    assert!(result.passed, "{}", result.output);
    assert_eq!(result.executed_test_count, Some(1));
    assert_eq!(result.executed_targets.len(), 2);
    assert!(
        result
            .executed_targets
            .iter()
            .all(|cmd| cmd.contains(".venv/bin/pytest"))
    );
    assert_eq!(result.verified_scope, VerifiedCoverage::FullSuite);
}
