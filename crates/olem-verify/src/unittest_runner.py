"""Run Olem's selected files with unittest's package and suite semantics."""

import ast
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest


class SelectedLoader(unittest.TestLoader):
    def __init__(self, base, files):
        super().__init__()
        self.base = Path(base)
        self.selected = set()
        for file in files:
            path = Path(file)
            if path.name == "__init__.py":
                path = path.parent
            while path != self.base:
                self.selected.add(str(path))
                path = path.parent
        self.classes = set()
        self.in_hook = False

    def _find_test_path(self, full_path, pattern, *args, **kwargs):
        # Restrict discovery before unittest imports unrelated packages. A
        # package's load_tests hook controls its own recursive discovery.
        if not self.in_hook:
            if full_path not in self.selected:
                return None, False
            path = Path(full_path)
            if path.is_file() and not unittest.loader.VALID_MODULE_NAME.match(path.name):
                # unittest filters these names before _match_path. Importlib
                # can still import e.g. test-with-dash.py by its actual stem.
                name = self._get_name_from_path(full_path)
                try:
                    if "." in path.stem:
                        spec = importlib.util.spec_from_file_location(name, path)
                        module = importlib.util.module_from_spec(spec)
                        sys.modules[name] = module
                        spec.loader.exec_module(module)
                    else:
                        module = importlib.import_module(name)
                except unittest.SkipTest as reason:
                    skipped = unittest.skip(str(reason))(lambda: None)
                    return self.suiteClass([unittest.FunctionTestCase(skipped)]), False
                return self.loadTestsFromModule(module, pattern=pattern), False
        return super()._find_test_path(full_path, pattern, *args, **kwargs)

    def _get_name_from_path(self, path):
        # A namespace package has no __init__.py. An explicit relative
        # import in a loose test needs the qualified name on the first import
        # and on re-import by a spawned interpreter.
        file = Path(path)
        if file.parent == self.base and self.base != Path.cwd() and file.suffix == ".py":
            source = file.read_bytes()
            if b"from ." in source and any(
                isinstance(node, ast.ImportFrom) and node.level
                for node in ast.walk(ast.parse(source, filename=path))
            ):
                return ".".join(file.relative_to(Path.cwd()).with_suffix("").parts)
        return super()._get_name_from_path(path)

    def _match_path(self, path, full_path, pattern):
        # The planner already selected both test*.py and *_test.py.
        return not self.in_hook or super()._match_path(path, full_path, pattern)

    def loadTestsFromModule(self, module, *, pattern=None):
        if self.in_hook or not hasattr(module, "load_tests"):
            return super().loadTestsFromModule(module, pattern=pattern)
        self.in_hook = True
        try:
            return super().loadTestsFromModule(module, pattern=pattern)
        finally:
            self.in_hook = False

    def loadTestsFromTestCase(self, cls):
        # Re-exported classes refer to the same object. Custom suites may
        # intentionally contain multiple instances with the same test id.
        if not self.in_hook:
            if id(cls) in self.classes:
                return self.suiteClass()
            self.classes.add(id(cls))
        return super().loadTestsFromTestCase(cls)


class Result(unittest.TextTestResult):
    current = None
    executed = 0

    def startTest(self, test):
        self.current = test
        self.executed += 1
        super().startTest(test)

    def addSkip(self, test, reason):
        # A skipped setUpClass or setUpModule has no matching startTest.
        if test is self.current:
            self.executed -= 1
        super().addSkip(test, reason)


def run_group(base, files):
    root = Path.cwd()
    sys.path[:1] = [base, str(root), str(root / "src")]
    loader = SelectedLoader(base, files)
    suite = loader.discover(base)
    result = unittest.TextTestRunner(verbosity=2, resultclass=Result).run(suite)
    print(f"[olem_unittest] executed={result.executed}", file=sys.stderr)
    return 0 if result.wasSuccessful() else 1


def main(args):
    if args == ["--group"]:
        return run_group(*json.load(sys.stdin.buffer))
    if args[0] == "--targets-file":
        with Path(__file__).with_name(args[1]).open(encoding="utf-8") as stream:
            args = json.load(stream)

    # Keep the entire contiguous package chain, even below a non-package
    # project directory. spawn inherits this import root and the real names.
    root = Path.cwd()
    groups = {}
    for name in args:
        path = root / name
        base = path.parent
        while base != root and (base / "__init__.py").is_file():
            base = base.parent
        groups.setdefault(str(base), []).append(str(path))

    if len(groups) == 1:
        return run_group(*next(iter(groups.items())))
    # Separate interpreters prevent identical import names (including helper
    # modules imported by tests) from sharing sys.modules across roots.
    failed = False
    for group in groups.items():
        print(f"[olem_unittest] {Path(group[0]).relative_to(root)}/", file=sys.stderr)
        child = subprocess.run(
            [sys.executable, "-B", __file__, "--group"],
            input=json.dumps(group).encode("utf-8"),
        )
        failed |= child.returncode != 0
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
