"""Exercise the actual preview's installer without touching user PATH or host settings."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

from shared import VERSION, sha256


def smoke(source, temp):
    home = temp / "测试 用户"
    home.mkdir()
    windows = sys.platform == "win32"
    if windows:
        with zipfile.ZipFile(next(source.glob("*-preview.zip"))) as z:
            z.extractall(temp)
        bundled = temp / "Olem/engine"
        desktop = temp / "Olem/OlemDesktop.exe"
        binary = "olem.exe"
    else:
        bundled = source / "Olem.app/Contents/Resources/engine"
        desktop = source / "Olem.app/Contents/MacOS/OlemDesktop"
        binary = "olem"
    engine = temp / "本地 资源"
    shutil.copytree(bundled, engine)
    checksum = next(engine.glob("*.sha256"))
    archive = checksum.with_suffix("")
    dest = home / "bin"
    exe = dest / binary
    env = {k: v for k, v in os.environ.items() if not k.startswith("OLEM_")}
    env.update(HOME=str(home), USERPROFILE=str(home), LOCALAPPDATA=str(home / "Local"),
               APPDATA=str(home / "Roaming"), OLEM_NO_PATH_UPDATE="1", OLEM_NON_INTERACTIVE="1")
    # Even a renamed copy must terminate immediately on a CLI probe, without
    # opening a window, creating a database, or reporting an engine version.
    env["OLEM_DESKTOP_DIR"] = str(home / "desktop-data")
    output = subprocess.check_output([desktop, "--version"], env=env, cwd=home, timeout=10)
    if output.strip() != f"Olem Desktop {VERSION}".encode() or (home / "desktop-data").exists():
        raise RuntimeError("The desktop program did not handle a CLI probe safely")

    def install(version, expected):
        if windows:
            args = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                    "RemoteSigned", "-File", engine / "install.ps1", "-NoSetup", "-NewOnly",
                    "-Version", version, "-InstallDir", dest, "-FromArchive", archive]
        else:
            args = ["/bin/sh", engine / "install.sh", "--no-setup", "--new-only",
                    "--version", version, "--install-dir", dest, "--from-archive", archive]
        result = subprocess.run(args, cwd=home, env=env, capture_output=True, timeout=120)
        if (result.returncode == 0) != expected:
            raise RuntimeError(f"Unexpected installer result {result.stdout!r} {result.stderr!r}")

    original = checksum.read_bytes()
    checksum.unlink()
    install(VERSION, False)
    checksum.write_text("0" * 64, encoding="ascii")
    install(VERSION, False)
    checksum.write_bytes(original)
    install("999.0.0", False)
    if exe.exists():
        raise RuntimeError("Bad checksum or version created an engine")
    install(VERSION, True)
    version = subprocess.check_output([exe, "--version"], env=env, cwd=home).decode().strip()
    if version != f"olem {VERSION}":
        raise RuntimeError(f"Installed version mismatch: {version}")
    exe.write_bytes(b"keep this file")
    before = sha256(exe)
    install(VERSION, False)
    if sha256(exe) != before:
        raise RuntimeError("Existing installation was replaced")
    if any((home / path).exists() for path in (".claude", ".claude.json", ".codex", ".gemini", ".dsh", ".pi")):
        raise RuntimeError("Installer modified a host")
    print("Desktop identity, offline setup, checksum, version, no-overwrite and host isolation checks passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        smoke(Path(sys.argv[1]).absolute(), Path(work))
