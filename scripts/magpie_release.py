#!/usr/bin/env python3
"""Build the Magpie ZIP from the npm tarball. Publication is a separate CI step."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / 'npm/magpie'
NAME = '@olemer/magpie'
REGISTRY = 'https://registry.npmjs.org/@olemer%2fmagpie'
FILES = {
    'LICENSE', 'README.md', 'package.json', 'index.mjs',
    'lib/cli.mjs', 'lib/hosts.mjs', 'lib/library.mjs', 'lib/manager.mjs', 'lib/migration.mjs', 'lib/server.mjs',
    'page/boot.js', 'page/icon.svg', 'page/index.html',
    'ui/app.js', 'ui/index.html', 'ui/style.css',
}


def stable(version):
    if not re.fullmatch(r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}', version):
        raise ValueError(f'Expected a stable Magpie version X.Y.Z, got {version!r}')
    return tuple(map(int, version.split('.')))


def metadata():
    directory = json.loads((ROOT / 'magpie-plugin.json').read_bytes())['path']
    pkg = json.loads((PLUGIN / 'package.json').read_bytes())
    lock = json.loads((PLUGIN / 'package-lock.json').read_bytes())
    version = pkg['version']
    stable(version)
    if directory != 'npm/magpie' or pkg['repository'] != {
        'type': 'git', 'url': 'git+https://github.com/SuperGness/olem.git', 'directory': directory,
    }:
        raise ValueError('Magpie discovery requires the plugin directory and the npm repository to agree')
    if any(p['name'] != NAME or p['version'] != version for p in (pkg, lock, lock['packages'][''])):
        raise ValueError('Update both package.json and package-lock.json with npm version')
    card = pkg['magpie']
    if not {'magpie-plugin', 'magpie-page'} <= set(pkg['keywords']) or card['name'] != 'Olem':
        raise ValueError('Missing Magpie store name or keywords')
    for language in ('zh', 'en'):
        text = card['summary'][language]
        if not text.strip() or not text.isprintable() or len(text.encode()) > 300:
            raise ValueError(f'Invalid Magpie summary for {language}')
    icon = (PLUGIN / card['page']['icon']).read_bytes()
    if card['icon'] != 'data:image/svg+xml;base64,' + base64.b64encode(icon).decode():
        raise ValueError('The Magpie store icon must match the packaged page icon')
    if pkg['main'] != './index.mjs' or card['page']['file'] != 'page/index.html':
        raise ValueError('Unexpected Magpie service or page entry point')
    return version


def read_package(path):
    files = {}
    with tarfile.open(path, 'r:gz') as archive:
        for entry in archive:
            name = entry.name.removeprefix('package/')
            if not entry.isfile() or name == entry.name or name not in FILES or name in files:
                raise ValueError(f'Unexpected npm entry {entry.name}')
            files[name] = archive.extractfile(entry).read()
    if files.keys() != FILES:
        raise ValueError(f'Missing npm files {sorted(FILES - files.keys())}')
    return files


def registry_metadata():
    request = Request(REGISTRY, headers={'Accept': 'application/vnd.npm.install-v1+json'})
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        if error.code == 404:
            return None
        raise


def should_publish(info, version, tgz):
    if info is None:
        return True
    existing = info['versions'].get(version)
    if existing is not None:
        integrity = 'sha512-' + base64.b64encode(hashlib.sha512(tgz.read_bytes()).digest()).decode()
        if existing['dist']['integrity'] != integrity:
            raise ValueError(f'{NAME}@{version} has different contents on npm. Bump the plugin version.')
        return False
    latest = info['dist-tags']['latest']
    if stable(version) <= stable(latest):
        raise ValueError(f'Refusing to move npm latest from {latest} back to {version}')
    return True


def build(out, check_npm=False):
    version = metadata()
    folder = f'olem-magpie-{version}'
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as directory:
        stage = Path(directory).resolve()
        npm = shutil.which('npm')
        if not npm:
            raise RuntimeError('npm is needed to package the plugin')
        subprocess.run([npm, 'pack', '--loglevel=error', '--pack-destination', str(stage)], cwd=PLUGIN, check=True)
        tgz = stage / f'olemer-magpie-{version}.tgz'
        files = read_package(tgz)
        for name, body in files.items():
            source = ROOT / name if name == 'LICENSE' else PLUGIN / name
            if source.read_bytes() != body:
                raise ValueError(f'Packed file differs from source: {name}')
        publish = check_npm and should_publish(registry_metadata(), version, tgz)
        archive = stage / f'{folder}.zip'
        with zipfile.ZipFile(archive, 'w') as bundle:
            for name in sorted(files):
                # ZIP 的时间和权限固定，避免把构建机器的文件属性带进安装包。
                entry = zipfile.ZipInfo(f'{folder}/{name}')
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                bundle.writestr(entry, files[name], compress_type=zipfile.ZIP_DEFLATED)
        for package in (tgz, archive):
            sha = hashlib.sha256(package.read_bytes()).hexdigest()
            (stage / f'{package.name}.sha256').write_bytes(f'{sha}  {package.name}\n'.encode())
            print(f'{sha}  {package.name}')
        for file in stage.iterdir():
            file.replace(out / file.name)
    return version, publish


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, default=ROOT / 'dist/magpie')
    parser.add_argument('--check-npm', action='store_true', help='Check availability without publishing')
    parser.add_argument('--github-output', type=Path)
    args = parser.parse_args()
    version, publish = build(args.out_dir, args.check_npm)
    if args.check_npm:
        print(f'{NAME}@{version}: ' + ('new version' if publish else 'already published, verified'))
    if args.github_output:
        with args.github_output.open('a', encoding='utf-8') as output:
            print(f'version={version}', file=output)
            print(f'publish={str(publish).lower()}', file=output)
