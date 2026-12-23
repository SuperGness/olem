"""Build Olem Desktop packages locally. Requires Python 3.11+, Rust and hdiutil or NSIS."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / 'crates/olem-desktop'
VERSION = tomllib.loads((DESKTOP / 'Cargo.toml').read_text())['package']['version']
DIST = ROOT / 'dist/desktop'


def run(*args, cwd=ROOT):
    subprocess.run(args, cwd=cwd, check=True)


def resources(folder):
    shutil.copyfile(ROOT / 'LICENSE', folder / 'LICENSE')
    notices = ROOT / 'THIRD_PARTY_NOTICES.md'
    icons = DESKTOP / 'assets/hosts/NOTICE.md'
    (folder / notices.name).write_bytes(notices.read_bytes() + b'\n\n' + icons.read_bytes())


def dmg(stage, binary, output):
    volume = stage / 'volume'
    bundle = volume / 'Olem Desktop.app'
    contents = bundle / 'Contents'
    exe = contents / 'MacOS'
    assets = contents / 'Resources'
    exe.mkdir(parents=True)
    assets.mkdir()
    shutil.copy2(binary, exe / 'olem-desktop')
    shutil.copyfile(stage / 'Olem.icns', assets / 'Olem.icns')
    resources(assets)
    metadata = dict(CFBundleName='Olem Desktop', CFBundleDisplayName='Olem Desktop',
                    CFBundleIdentifier='com.supergness.olem.desktop', CFBundlePackageType='APPL',
                    CFBundleVersion=VERSION, CFBundleShortVersionString=VERSION,
                    CFBundleExecutable='olem-desktop', CFBundleIconFile='Olem.icns',
                    NSHighResolutionCapable=True, NSPrincipalClass='NSApplication')
    (contents / 'Info.plist').write_bytes(plistlib.dumps(metadata))
    (volume / 'Applications').symlink_to('/Applications')
    run('codesign', '--force', '--sign', '-', bundle)
    run('codesign', '--verify', '--strict', bundle)
    run('hdiutil', 'create', '-ov', '-format', 'UDZO', '-volname', 'Olem Desktop', '-srcfolder', volume, output)
    run('hdiutil', 'verify', output)


def windows_icon(stage, target):
    # 安装包、快捷方式和资源管理器中的程序文件共用同一组图标。
    (stage / 'icon.rc').write_text('1 ICON "Olem.ico"\n', encoding='ascii')
    if target.endswith('-msvc'):
        rc = shutil.which('rc.exe')
        if not rc:
            sdk = Path(os.environ['ProgramFiles(x86)']) / 'Windows Kits/10/bin'
            rc = max(sdk.glob('10.*/x64/rc.exe'), default=None)
        if not rc:
            raise FileNotFoundError('Windows SDK rc.exe is required to package the desktop icon')
        run(rc, '/nologo', '/fo', 'icon.res', 'icon.rc', cwd=stage)
        return stage / 'icon.res'
    arch = target.split('-')[0]
    windres = os.environ.get('WINDRES', f'{arch}-w64-mingw32-windres')
    run(windres, '-i', 'icon.rc', '-O', 'coff', '-o', 'icon.o', cwd=stage)
    return stage / 'icon.o'


def installer(stage, binary, output):
    resources(stage)
    shutil.copy2(binary, stage / 'olem-desktop.exe')
    shutil.copyfile(DESKTOP / 'packaging/windows.nsi', stage / 'windows.nsi')
    flag = '/' if os.name == 'nt' else '-'
    run('makensis', f'{flag}DVERSION={VERSION}', f'{flag}DOUT={output}', 'windows.nsi', cwd=stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', help='Rust target triple')
    args = parser.parse_args()
    target = args.target
    if not (target.endswith('-apple-darwin') or '-pc-windows-' in target):
        parser.error('Only macOS and Windows packages are supported')
    if os.getenv('GITHUB_REF_TYPE') == 'tag' and os.getenv('GITHUB_REF_NAME') != f'desktop-v{VERSION}':
        parser.error('Desktop tag must match the desktop crate version')
    mac = target.endswith('-apple-darwin')
    DIST.mkdir(exist_ok=True, parents=True)
    args = ['--locked', '--release', '--target', target, '-p', 'olem-desktop', '--bin', 'olem-desktop']
    binary = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / target / 'release' / ('olem-desktop' if mac else 'olem-desktop.exe')
    output = DIST / (f'olem-desktop-v{VERSION}-{target}' + ('.dmg' if mac else '-setup.exe'))
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        run('cargo', 'run', '--quiet', '--locked', '-p', 'olem-desktop', '--example', 'icons', '--', stage)
        if mac:
            run('cargo', 'build', *args)
            dmg(stage, binary, output)
        else:
            flags = ['-C', f'link-arg={windows_icon(stage, target)}']
            if target.endswith('-windows-gnullvm'):
                # Avoid a runtime dependency on LLVM-MinGW's libunwind.dll.
                flags.extend(['-C', 'target-feature=+crt-static', '-C', 'link-arg=-static'])
            run('cargo', 'rustc', *args, '--', *flags)
            installer(stage, binary, output)
    with output.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    output.with_name(output.name + '.sha256').write_text(f'{digest}  {output.name}\n', encoding='ascii')
    print(output)


if __name__ == '__main__':
    main()
