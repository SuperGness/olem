"""Cross-platform tests for package identity, update gates and bundled archives."""
import os
from pathlib import Path
import plistlib
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

import macos
import windows
from shared import BUILD, VERSION, build_version, sha256, stage_engine, update_base

URL = "https://updates.example.org/desktop"


class Packages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "fixture"
        self.file.write_bytes(b"test data")
        self.mac = macos.Release("Apple", "notary", URL, "public", self.file)
        self.win = windows.Release("thumbprint", "CN=Olem, O=One & Two", URL)

    def test_numeric_version_order(self):
        versions = ["0.1.9", "0.1.10", "0.2.0", "1.0.0"]
        mapped = [tuple(map(int, build_version(s).split("."))) for s in versions]
        self.assertEqual(mapped, sorted(set(mapped)))
        self.assertGreater(mapped[0][0], 0)
        with self.assertRaises(ValueError):
            build_version("0.1.2-beta")

    def test_desktop_cannot_shadow_cli_on_case_insensitive_paths(self):
        executable = plistlib.loads(macos.plist(None))["CFBundleExecutable"]
        self.assertNotEqual(executable.casefold(), "olem")
        xml = ET.fromstring(windows.manifest(self.win.publisher))
        desktop = xml.find(".//{*}Application").get("Executable")
        self.assertNotEqual(desktop.casefold(), "olem.exe")
        self.assertEqual(desktop, executable + ".exe")
        work = self.root / "work"
        result = self.root / "result"
        for directory in (work, result):
            directory.mkdir()
        (self.root / "olem.exe").write_bytes(b"engine")
        (self.root / "olem-desktop.exe").write_bytes(b"desktop")
        windows.package(work, self.root, result, "x86_64-pc-windows-gnu", None)
        with zipfile.ZipFile(next(result.glob("*.zip"))) as archive:
            self.assertEqual(archive.read("Olem/" + desktop), b"desktop")
            self.assertNotIn("olem/olem.exe", [name.casefold() for name in archive.namelist()])

    def test_credentials_and_update_directory(self):
        with patch.dict(os.environ, {}, clear=True):
            for platform in (macos, windows):
                with self.assertRaises(ValueError):
                    platform.credentials()
            for url in ["file:///tmp", "http://example.org", "https://secret@host", URL + "?k=1"]:
                os.environ["UPDATE_BASE_URL"] = url
                with self.assertRaises(ValueError):
                    update_base()

    def test_sparkle_metadata(self):
        self.assertFalse(any(k.startswith("SU") for k in plistlib.loads(macos.plist(None))))
        info = plistlib.loads(macos.plist(self.mac))
        for key in ["SUEnableAutomaticChecks", "SUAutomaticallyUpdate", "SURequireSignedFeed",
                    "SUVerifyUpdateBeforeExtraction", "SURequireFeedBundleIdentifier"]:
            self.assertTrue(info[key])
        self.assertEqual(info["SUFeedURL"], URL + "/appcast.xml")
        self.assertEqual(info["SUSignedFeedFailureExpirationInterval"], 0)
        root = ET.fromstring(macos.feed(self.file, URL, "signature"))
        ns = "{" + macos.NS + "}"
        self.assertEqual(root.findtext(f"channel/{ns}bundleIdentifier"), info["CFBundleIdentifier"])
        self.assertEqual(root.findtext(f"channel/item/{ns}version"), info["CFBundleVersion"])
        enclosure = root.find("channel/item/enclosure")
        self.assertEqual(enclosure.get("url"), f"{URL}/fixture")
        self.assertEqual(enclosure.get("length"), str(self.file.stat().st_size))
        self.assertEqual(enclosure.get(ns + "edSignature"), "signature")

    def test_msix_matches_app_installer_and_keeps_real_user_paths(self):
        package = ET.fromstring(windows.manifest(self.win.publisher))
        updates = ET.fromstring(windows.installer(self.win, Path("Olem.msix")))
        self.assertEqual(updates.get("Version"), BUILD + ".0")
        identity = package.find(f"{{{windows.MANIFEST}}}Identity")
        main = updates.find(f"{{{windows.INSTALLER}}}MainPackage")
        for field in ("Name", "Publisher", "ProcessorArchitecture", "Version"):
            self.assertEqual(identity.get(field), main.get(field))
        self.assertEqual(identity.get("Publisher"), self.win.publisher)
        self.assertEqual(main.get("Uri"), URL + "/Olem.msix")
        self.assertIsNotNone(updates.find(".//{*}AutomaticBackgroundTask"))
        self.assertIsNotNone(updates.find(".//{*}OnLaunch"))
        caps = {cap.get("Name") for cap in package.findall(f".//{{{windows.RESCAP}}}Capability")}
        self.assertEqual(caps, {"unvirtualizedResources", "runFullTrust"})
        for prop in ("FileSystemWriteVirtualization", "RegistryWriteVirtualization"):
            self.assertEqual(package.findtext(f".//{{{windows.DESKTOP}}}{prop}"), "disabled")

    def test_bundled_archive_names_and_contents(self):
        for target in ("aarch64-apple-darwin", "x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu"):
            directory = self.root / target
            archive = stage_engine(directory, self.file, target)
            self.assertEqual(archive.parent, directory / "engine")
            self.assertTrue(archive.name.startswith(f"olem-v{VERSION}-{target}."))
            self.assertEqual(Path(str(archive) + ".sha256").read_text().split()[0], sha256(archive))
            if "windows" in target:
                with zipfile.ZipFile(archive) as z:
                    self.assertEqual(z.namelist(), ["olem.exe"])
                    self.assertEqual(z.read("olem.exe"), self.file.read_bytes())
            else:
                with tarfile.open(archive) as tar:
                    self.assertEqual(tar.getnames(), ["olem"])
                    self.assertEqual(tar.extractfile("olem").read(), self.file.read_bytes())


if __name__ == "__main__":
    unittest.main()
