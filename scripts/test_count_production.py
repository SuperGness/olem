"""运行 python -B scripts/test_count_production.py。"""

import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('count-production.py')
count = runpy.run_path(str(SCRIPT))['count']


class ProductionLines(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.write('Cargo.toml', '[workspace]\nmembers = ["crates/olem-desktop"]')
        self.crate = 'crates/olem-desktop/'
        self.write(self.crate + 'Cargo.toml', '[package]\nname = "olem-desktop"')
        self.write('npm/olem/package.json', '{"files": ["bin/", "scripts/"]}')
        self.write('npm/magpie/package.json', '{"files": ["index.mjs", "lib", "page/boot.js", "ui"]}')
        for path in ('install.sh', 'uninstall.sh', 'install.ps1', 'uninstall.ps1',
                     'scripts/render-homebrew-formula.mjs', 'scripts/package-desktop.py'):
            self.write(path, '')

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def src(self, name, text):
        self.write(self.crate + 'src/' + name, text)

    def report(self):
        result = count(self.root)
        self.assertEqual(result['parse_errors'], [])
        self.assertEqual(result['total'], sum(result['groups'].values()))
        self.assertEqual(result['total'], sum(result['files'].values()))
        return result

    def test_cfg_and_attributes(self):
        self.src('lib.rs', '''
#[cfg(all(unix, /* 条件顺序不固定 */ test))]
fn helper() {}
#[cfg(all(test, any(windows, unix)))]
mod fixtures { fn helper() {} }
#[cfg(any(all(test, unix), all(windows, test)))]
fn other() {}
#[cfg(not(not(test)))]
fn double_negative() {}
#[allow(dead_code)]
// 中间有注释
#[tokio::test(flavor = "current_thread")]
#[ignore]
async fn smoke() {}
#[test] fn unit() {} pub fn same_line() {}
#[bench] fn benchmark() {}
#[cfg(not(test))]
fn non_test() {}
#[cfg(any(test, windows))]
pub fn shared() {}
#[cfg(all(unix, not(test)))]
pub fn unix() {}
#[cfg(feature = "test")]
fn feature() {}
''')
        self.assertEqual(self.report()['total'], 9)

    def test_conditional_attribute_keeps_the_declaration(self):
        self.src('lib.rs', '''
#[cfg_attr(test, allow(dead_code))]
pub fn shared() {}
mod fixture {
    #![cfg(test)]
    fn setup() {}
}
''')
        self.assertEqual(self.report()['total'], 1)

    def test_module_tree_and_cargo_targets(self):
        self.src('lib.rs', '''
#[cfg(test)]
mod hook_tests;
#[cfg(all(unix, test))]
#[path = "support.rs"]
mod renamed;
#[cfg(test)]
mod suite { mod helper; }
mod related_tests;
#[cfg(any(windows, test))]
#[path = "windows.rs"]
mod shared;
mod outer { mod nested; }
''')
        self.src('hook_tests.rs', 'use super::*;\nfn helper() {}\n#[test] fn t() {}')
        self.src('support.rs', 'mod child;\nfn helper() {}')
        self.src('support/child.rs', 'fn helper() {}')
        self.src('suite/helper.rs', 'pub fn hi() {}')
        self.src('related_tests.rs', 'pub mod test_targets;')
        self.src('related_tests/test_targets.rs', 'pub fn find() {}')
        self.src('windows.rs', 'pub fn run() {}')
        self.src('outer/nested/mod.rs', 'pub fn run() {}')
        self.src('main.rs', 'fn main() {}')
        self.src('bin/preview.rs', 'fn main() {}')
        self.src('bin/server/main.rs', 'fn main() {}')
        self.src('bin/check.rs', '#![cfg(test)]\nfn main() {}')
        self.write(self.crate + 'build.rs', 'fn main() {}')
        for folder in ('tests', 'examples', 'benches', 'target'):
            self.write(self.crate + folder + '/main.rs', 'fn main() {}')
        report = self.report()
        self.assertEqual(report['groups']['olem-desktop'], 13)
        for file in ('hook_tests.rs', 'support.rs', 'support/child.rs', 'suite/helper.rs'):
            self.assertIn(self.crate + 'src/' + file, report['excluded'])
        self.assertEqual(report['files'][self.crate + 'src/bin/preview.rs'], 1)
        self.assertEqual(report['files'][self.crate + 'src/bin/server/main.rs'], 1)

    def test_comments_strings_and_adjacent_items(self):
        self.src('lib.rs', '''
/* 头部
   /* 内层 */ */ pub fn keep() {} /* 注释 */
const EXAMPLE: &str = r#"
#[cfg(test)] mod fake;
// 字符串内容
"#;
#[cfg(test)] mod tests {
    /* 跨行
       注释 */
    #[test] fn it_works() {}
} fn after() {}
// 末尾注释
'''.replace('\n', '\r\n'))
        self.assertEqual(self.report()['total'], 6)

    def test_conditional_fields_and_branches(self):
        self.src('lib.rs', '''
struct Service {
    #[cfg(test)]
    fixture: String,
    value: u8,
}
fn run() {
    if cfg!(test) {
        return;
    }
    #[cfg(test)]
    let helper = false;
    use_service();
}
''')
        self.assertEqual(self.report()['total'], 6)

    def test_package_files_and_embedded_programs(self):
        self.write('npm/olem/bin/olem.cjs', '#!/usr/bin/env node\nrequire("x") // 入口')
        self.write('npm/olem/scripts/install.cjs', '/* 说明 */ install();')
        self.write('npm/magpie/index.mjs', 'export const url = "https://example.org";')
        self.write('npm/magpie/lib/server.mjs', 'export function start() {}')
        self.write('npm/magpie/page/boot.js', '/* a */ boot(); /* b */')
        self.write('npm/magpie/ui/index.html', '<!-- a -->\n<div></div> <!-- b -->')
        self.write('npm/magpie/ui/style.css', '/* a\n * b */ body { color: red }')
        self.write('npm/magpie/ui/generated.js', '// @generated\nstart()')
        for name in ('dev.js', 'test/browser.mjs', 'lib/a.test.mjs', 'lib/node_modules/x.js',
                     'ui/dist/app.js', 'page/hidden.js'):
            self.write('npm/magpie/' + name, 'unexpected()')
        self.src('pi-rewrite.ts', '// header\nexport const mode: string = "x"')
        self.src('unittest_runner.py', '# header\nprint("#")')
        report = self.report()
        self.assertEqual(report['groups']['npm/olem'], 3)
        self.assertEqual(report['groups']['npm/magpie'], 5)
        self.assertEqual(report['groups']['olem-desktop'], 2)
        self.assertEqual(report['excluded']['npm/magpie/ui/generated.js'], 'generated')

    def test_installer_and_desktop_packaging(self):
        self.write('install.ps1', '<#\nheader\n#>\n$x = "#x" # comment\n')
        self.write('uninstall.sh', """#!/bin/sh
# header
awk '
  # comment
  {print $1}
'
python3 - <<'PY'
# comment
print("# value")
PY
""")
        self.write('scripts/package-desktop.py', '# header\npackage()')
        self.write(self.crate + 'packaging/windows.nsi', '''
; header
# header
Name "Name #; /*" ; comment
/* block
   comment */ SectionEnd
''')
        report = self.report()
        self.assertEqual(report['groups']['installers'], 8)
        self.assertEqual(report['groups']['desktop-packaging'], 3)

    def test_formula_template_and_generated_output(self):
        self.write('Formula/olem.rb', '# Auto-generated by scripts/render-homebrew-formula.mjs\nclass Olem < Formula\nend')
        self.write('scripts/render-homebrew-formula.mjs', '''
const formula = `# typed: false
# Auto-generated by scripts/render-homebrew-formula.mjs
class Olem < Formula
  version "${version}"
  test do
    assert true
  end
end
`;
''')
        report = self.report()
        self.assertEqual(report['groups']['Formula'], 5)
        self.assertEqual(report['excluded']['Formula/olem.rb'], 'generated')

    def test_syntax_errors_are_reported_with_locations(self):
        self.src('lib.rs', 'fn broken( {')
        self.write('npm/magpie/index.mjs', 'const invalid = ;')
        result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--strict', str(self.root)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        for path in ('crates/olem-desktop/src/lib.rs', 'npm/magpie/index.mjs'):
            self.assertIn(path + ':1:', result.stderr)
            self.assertTrue(any(error.startswith(path + ':1:') for error in report['parse_errors']))


if __name__ == '__main__':
    unittest.main()
