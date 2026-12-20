"""Build a native preview or a signed desktop distribution. Requires Python 3.11+."""
import argparse
import os
from pathlib import Path
import sys
import tempfile

import macos
from shared import ROOT, VERSION, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", action="store_true", help="require signing and updates")
    parser.add_argument("--out", type=Path, help="new directory for verified artifacts")
    parser.add_argument("--windows-gnu", action="store_true", help="cross-build a portable x64 preview")
    args = parser.parse_args()
    if args.release and args.windows_gnu:
        parser.error("Windows releases require native MSVC and the Windows SDK")
    if args.windows_gnu:
        target = "x86_64-pc-windows-gnu"
    else:
        target = run("rustc", "-vV", capture=True).split("host: ")[1].splitlines()[0]
    if target == "aarch64-apple-darwin" and sys.platform == "darwin":
        packager = macos
    elif args.windows_gnu or (target == "x86_64-pc-windows-msvc" and sys.platform == "win32"):
        import windows
        packager = windows
    else:
        parser.error(f"Unsupported desktop target {target}")
    mode = "signed" if args.release else "preview"
    dest = (args.out or ROOT / "dist/desktop" / f"{mode}-{target}").absolute()
    if dest.exists():
        parser.error(f"Choose an unused output directory with --out. Already exists: {dest}")
    settings = packager.credentials() if args.release else None
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Never leave half-written update feeds in the output directory.
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        work = Path(temp)
        result = work / "verified"
        result.mkdir()
        target_dir = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
        flags = ["--target", target] if args.windows_gnu else []
        run("cargo", "build", "--release", "--locked", "-p", "olem-cli", "-p", "olem-desktop", *flags)
        run("cargo", "run", "--locked", "-p", "olem-desktop", "--example", "icons",
            "--", work / "icons")
        binaries = target_dir / target / "release" if flags else target_dir / "release"
        suffix = ".exe" if "windows" in target else ""
        cli = binaries / f"olem{suffix}"
        if cli.stat().st_size >= 30_000_000:
            raise ValueError("Engine exceeds the CLI size limit")
        if not flags:
            if run(cli, "--version", capture=True) != f"olem {VERSION}":
                raise ValueError("Unexpected CLI version")
            run(cli, "audit-licenses", "--workspace-root", ROOT)
        packager.package(work, binaries, result, target, settings)
        result.rename(dest)
    print(f"Olem desktop {VERSION} ({mode}) -> {dest}")


if __name__ == "__main__":
    main()
