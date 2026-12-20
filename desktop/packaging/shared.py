"""Files shared by the two desktop packages. No publishing or changes to the CLI release."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tomllib
from urllib.parse import urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[2]
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
NOTICES = ("LICENSE", "THIRD_PARTY_NOTICES.md")


def build_version(version):
    # Use positive major numbers even during 0.x. The user-facing version is unchanged.
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"Expected a stable version, got {version}")
    major, minor, patch = map(int, version.split("."))
    if major >= 9999 or max(minor, patch) > 99:
        raise ValueError("Check CFBundleVersion limits before releasing this version")
    return f"{major + 1}.{minor}.{patch}"


BUILD = build_version(VERSION)


def required(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"Set {name} for a signed release")
    return value


def update_base():
    url = required("UPDATE_BASE_URL").rstrip("/")
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.query or parts.fragment or any(c.isspace() for c in url)):
        raise ValueError("UPDATE_BASE_URL must be an HTTPS directory without credentials or query")
    return url


def run(*command, capture=False, cwd=ROOT):
    result = subprocess.run(command, cwd=cwd, check=True,
                            stdout=subprocess.PIPE if capture else None)
    if capture:
        return result.stdout.decode("utf-8").strip()


def sha256(file):
    with file.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def checksum(file):
    file.with_name(file.name + ".sha256").write_text(
        f"{sha256(file)}  {file.name}\n", encoding="ascii"
    )


def stage_engine(resources, binary, target):
    """Bundle one native executable. Nothing installed here is run in place."""
    windows = "windows" in target
    script = "install.ps1" if windows else "install.sh"
    suffix = "zip" if windows else "tar.gz"
    engine = resources / "engine"
    engine.mkdir(parents=True)
    for name in NOTICES:
        shutil.copyfile(ROOT / name, resources / name)
    shutil.copyfile(ROOT / script, engine / script)
    archive = engine / f"olem-v{VERSION}-{target}.{suffix}"
    if windows:
        with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
            z.write(binary, "olem.exe")
    else:
        with tarfile.open(archive, "x:gz") as tar:
            tar.add(binary, "olem", recursive=False)
    checksum(archive)
    return archive
