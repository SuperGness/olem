import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
import zipfile

import magpie_release as release


class MagpieRelease(unittest.TestCase):
    def test_artifacts_match_the_npm_package_and_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            version, publish = release.build(out)
            self.assertFalse(publish)
            tgz = out / f'olemer-magpie-{version}.tgz'
            archive = out / f'olem-magpie-{version}.zip'
            for file in (tgz, archive):
                sha = hashlib.sha256(file.read_bytes()).hexdigest()
                self.assertEqual((out / (file.name + '.sha256')).read_bytes(), f'{sha}  {file.name}\n'.encode())
            with zipfile.ZipFile(archive) as bundle:
                self.assertIsNone(bundle.testzip())
                self.assertEqual(len(bundle.namelist()), len(release.FILES))
                for name, data in release.read_package(tgz).items():
                    self.assertEqual(bundle.read(f'{archive.stem}/{name}'), data)
            self.assertNotIn('.npmrc', release.FILES)
            self.assertFalse(any(name.startswith(('test/', 'node_modules/')) for name in release.FILES))

    def test_published_version_can_only_be_retried_with_identical_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            tgz = Path(tmp) / 'plugin.tgz'
            tgz.write_bytes(b'published package')
            sri = 'sha512-' + base64.b64encode(hashlib.sha512(tgz.read_bytes()).digest()).decode()
            info = {'versions': {'0.1.9': {'dist': {'integrity': sri}}}, 'dist-tags': {'latest': '0.1.9'}}
            self.assertTrue(release.should_publish(None, '0.1.0', tgz))
            self.assertTrue(release.should_publish(info, '0.1.10', tgz))
            self.assertFalse(release.should_publish(info, '0.1.9', tgz))
            with self.assertRaisesRegex(ValueError, 'back to'):
                release.should_publish(info, '0.1.8', tgz)
            tgz.write_bytes(b'different')
            with self.assertRaisesRegex(ValueError, 'different contents'):
                release.should_publish(info, '0.1.9', tgz)

    def test_registry_errors_are_not_missing_versions(self):
        for status in (404, 401, 403, 429, 503):
            error = HTTPError(release.REGISTRY, status, 'test', {}, None)
            with self.subTest(status=status), patch('magpie_release.urlopen', side_effect=error):
                if status == 404:
                    self.assertIsNone(release.registry_metadata())
                else:
                    with self.assertRaises(HTTPError):
                        release.registry_metadata()

    def test_release_tags_and_filenames_only_accept_stable_versions(self):
        for version in ('../etc', '1.2', '1.2.3-beta', '01.2.3', '1.2.3\npublish=true'):
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.stable(version)


if __name__ == '__main__':
    unittest.main()
