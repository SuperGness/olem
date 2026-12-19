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
