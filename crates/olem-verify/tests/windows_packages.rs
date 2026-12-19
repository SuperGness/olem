#![cfg(windows)]
use olem_proto::VerifyRequest;
use olem_verify::run_verify;
use std::{fs, path::Path, process::Command};

fn install(root: &Path, packages: &[&str]) {
    fs::create_dir_all(root).unwrap();
    let status = Command::new("python")
        .args(["-m", "venv", ".venv"])
        .current_dir(root)
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new(root.join(".venv/Scripts/python.exe"))
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "pytest==8.4.2",
            "qrcode==8.2",
        ])
        .args(packages)
        .current_dir(root)
        .status()
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
async fn account_identity_and_pytest_follow_project_switches() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("account & identity");
    let api = root.join("sub project");
    install(&root, &["telethon==1.42.0"]);
    install(&api, &[]);
    for (folder, role) in [(&root, "root"), (&api, "sub")] {
        fs::write(folder.join("role.txt"), role).unwrap();
        fs::write(folder.join(".venv/role.txt"), role).unwrap();
        fs::write(folder.join("test_account_identity.py"),r#"from pathlib import Path
import os, sys, shutil, importlib.util, unittest, subprocess
import qrcode, pytest

class TestAccountIdentity(unittest.TestCase):
    def test_account_identity(self):
        env = Path(sys.prefix)
        role = Path(__file__).with_name('role.txt').read_text()
        self.assertEqual((env / 'role.txt').read_text(), role)
        self.assertTrue(env.samefile(os.environ['VIRTUAL_ENV']))
        self.assertTrue(Path(qrcode.__file__).is_relative_to(env))
        self.assertTrue(Path(pytest.__file__).is_relative_to(env))
        self.assertFalse(Path('.venv').exists())
        if role == 'root':
            from telethon.tl.types import User
            self.assertEqual(User(id=235,first_name='Ada').first_name, 'Ada')
        else:
            self.assertIsNone(importlib.util.find_spec('telethon'))
        child = subprocess.check_output([shutil.which('python'),'-c','import sys,qrcode; print(sys.prefix)'],text=True).strip()
        self.assertTrue(env.samefile(child))
        nested = subprocess.check_output(['cmd.exe','/d','/c','python','-c','import sys,qrcode; print(sys.prefix)'],text=True).strip()
        self.assertTrue(env.samefile(nested))
    def test_qrcode(self):
        qr = qrcode.QRCode()
        qr.add_data('example')
        qr.make(fit=True)
        self.assertGreater(len(qr.get_matrix()),1)
"#).unwrap();
        if role == "root" {
            let result = run_verify(&root, &VerifyRequest::default(), None)
                .await
                .unwrap();
            println!(
                "default verify passed={} actual={:?}",
                result.passed, result.executed_test_count
            );
            assert!(
                result.passed && result.snapshot_isolated,
                "{}",
                result.output
            );
            assert_eq!(result.executed_test_count, Some(2), "{}", result.output);
        }
    }
    let absolute = format!(
        r#""{}" -q "sub project\test_account_identity.py" && python -m pytest -q test_account_identity.py"#,
        api.join(".venv/Scripts/pytest.exe").display()
    );
    for (command, count) in [
        (absolute.as_str(), 4),
        (
            r#"python -m pytest -q test_account_identity.py && "sub project\.venv\Scripts\pytest.exe" -q "sub project\test_account_identity.py""#,
            4,
        ),
        (r"python.exe -m unittest test_account_identity.py", 2),
        (
            r".venv\Scripts\python.exe -m unittest test_account_identity.py",
            2,
        ),
        (r".\.venv\Scripts\pytest.exe -q test_account_identity.py", 2),
        (
            r#"python -m unittest test_account_identity.py && cd "sub project" && python -m unittest test_account_identity.py && cd .. && python -m unittest test_account_identity.py"#,
            6,
        ),
        (
            r#"pytest.exe -q test_account_identity.py && cd /d "sub project" && .venv\Scripts\pytest.exe -q test_account_identity.py && cd .. && python.exe -m pytest -q test_account_identity.py"#,
            6,
        ),
        (
            r#"python -m pytest -q test_account_identity.py && cd "sub project" && python.exe -m unittest test_account_identity.py"#,
            4,
        ),
    ] {
        let req = VerifyRequest {
            commands: vec![command.to_owned()],
            ..Default::default()
        };
        let result = run_verify(&root, &req, None).await.unwrap();
        println!(
            "command={command} passed={} actual={:?} expected={count}",
            result.passed, result.executed_test_count
        );
        assert!(
            result.passed && result.snapshot_isolated,
            "{}",
            result.output
        );
        assert_eq!(result.executed_test_count, Some(count), "{}", result.output);
    }

    fs::write(
        api.join("test_inactive.py"),
        "import pytest\n@pytest.mark.skip(reason='disabled')\ndef test_ignored(): pass\n",
    )
    .unwrap();
    for command in [
        r#"pytest -q test_account_identity.py && cd "sub project" && pytest -q test_inactive.py"#,
        r#"cd "sub project" && pytest -q test_inactive.py && cd .. && pytest -q test_account_identity.py"#,
        r#"python -m unittest test_account_identity.py && cd "sub project" && pytest -q test_inactive.py"#,
        r#"pytest -q test_account_identity.py && cd "sub project" && pytest -q -k does_not_exist test_account_identity.py"#,
    ] {
        let req = VerifyRequest {
            commands: vec![command.to_owned()],
            ..Default::default()
        };
        let result = run_verify(&root, &req, None).await.unwrap();
        println!(
            "empty stage={command} passed={} actual={:?} empty={}",
            result.passed, result.executed_test_count, result.zero_tests_executed
        );
        assert!(
            !result.passed && result.zero_tests_executed,
            "{}",
            result.output
        );
        assert_eq!(result.executed_test_count, Some(2), "{}", result.output);
    }
}

#[tokio::test]
async fn mixed_python_versions_match_native_activation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let other = root.join("worker 313");
    let probe = r#"import json, os, shutil, subprocess, sys
from pathlib import Path
imported = Path(sys.prefix)
child = 'import sys; print(sys.prefix)'
def prefix(args):
    return subprocess.check_output(args, text=True).strip()
def version():
    return '.'.join(map(str, sys.version_info[:2]))
assert version() == sys.argv[1], (version(), sys.argv[1])
assert imported.samefile(os.environ['VIRTUAL_ENV'])
assert (imported / 'version.txt').read_text() == version()
assert imported.samefile(prefix([shutil.which("python"), "-c", child]))
assert imported.samefile(prefix([sys.executable, "-c", child]))
assert imported.samefile(prefix(['cmd.exe','/d','/c','python','-c',child]))
# Windows may search the parent executable directory before PATH. Compare
# a bare CreateProcess lookup against the same interpreter activated natively.
bare = prefix(["python", "-c", child])
if sys.argv[2] == 'native':
    print(bare)
else:
    assert not Path('.venv').exists()
    assert os.path.samefile(bare, (imported / 'bare.txt').read_text())
    print('checked ' + version())
"#;
    for (folder, variable, ver) in [(root, "PYTHON311", "3.11"), (&other, "PYTHON313", "3.13")] {
        fs::create_dir_all(folder).unwrap();
        let base = std::env::var_os(variable).expect("setup-python output");
        assert!(
            Command::new(base)
                .args(["-m", "venv", "--without-pip", ".venv"])
                .current_dir(folder)
                .status()
                .unwrap()
                .success()
        );
        let env = folder.join(".venv").canonicalize().unwrap();
        let env = olem_proto::strip_windows_verbatim_prefix(env);
        let bin = env.join("Scripts");
        fs::write(folder.join("check.py"), probe).unwrap();
        fs::write(env.join("version.txt"), ver).unwrap();
        let ambient = std::env::var_os("PATH").unwrap();
        let path = std::env::join_paths(
            std::iter::once(bin.clone()).chain(std::env::split_paths(&ambient)),
        )
        .unwrap();
        let local = Command::new(bin.join("python.exe"))
            .env("VIRTUAL_ENV", &env)
            .env("PATH", path)
            .args(["check.py", ver, "native"])
            .current_dir(folder)
            .output()
            .unwrap();
        assert!(
            local.status.success(),
            "{}",
            String::from_utf8_lossy(&local.stderr)
        );
        let raw_child = String::from_utf8(local.stdout).unwrap();
        println!(
            "native {ver} bare subprocess in venv: {}",
            Path::new(raw_child.trim()).canonicalize().unwrap() == env.canonicalize().unwrap()
        );
        fs::write(env.join("bare.txt"), raw_child.trim()).unwrap();
    }
    for command in [
        r#"python check.py 3.11 test && cd "worker 313" && python check.py 3.13 test && cd .. && python check.py 3.11 test"#,
        r#""worker 313\.venv\Scripts\python.exe" check.py 3.13 test && .venv\Scripts\python.exe check.py 3.11 test"#,
    ] {
        let request = VerifyRequest {
            commands: vec![command.to_owned()],
            ..Default::default()
        };
        let result = run_verify(root, &request, None).await.unwrap();
        println!("mixed versions {command} passed={}", result.passed);
        assert!(
            result.passed && result.snapshot_isolated,
            "{}",
            result.output
        );
    }
}
