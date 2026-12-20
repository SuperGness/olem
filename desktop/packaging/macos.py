"""Apple Silicon bundle, Developer ID distribution, notarization and Sparkle."""
import base64
from dataclasses import dataclass
from email.utils import formatdate
import os
from pathlib import Path
import plistlib
import shutil
import xml.etree.ElementTree as ET

from shared import BUILD, VERSION, checksum, required, run, sha256, stage_engine, update_base

APP_ID = "com.supergness.olem"
EXECUTABLE = "OlemDesktop"
MIN_OS = "13.0"
SPARKLE = "2.11.0"
ARCHIVE_HASH = "34940e60a4f8a0b1c3bcbb8a6ecc15a0708b55d0b667e9a3bfc732df354bb89e"
LICENSE_HASH = "389a4e4e9a32f059775b13a06e25a591445ba229d2838d26dd3e7c0c45127cfe"
NS = "http://www.andymatuschak.org/xml-namespaces/sparkle"


@dataclass(frozen=True)
class Release:
    identity: str
    profile: str
    base: str
    public: str
    key_file: Path


def credentials():
    identity = required("APPLE_SIGN_IDENTITY")
    if not identity.startswith("Developer ID Application: "):
        raise ValueError("APPLE_SIGN_IDENTITY must be a Developer ID Application identity")
    key = Path(required("SPARKLE_PRIVATE_KEY_FILE")).resolve(strict=True)
    public = required("SPARKLE_PUBLIC_KEY")
    if not key.is_file() or len(base64.b64decode(public, validate=True)) != 32:
        raise ValueError("Invalid Sparkle signing configuration")
    return Release(identity, required("APPLE_NOTARY_PROFILE"), update_base(), public, key)


def plist(release):
    info = dict(CFBundleName="Olem", CFBundleDisplayName="Olem", CFBundleExecutable=EXECUTABLE,
                CFBundleIdentifier=APP_ID, CFBundleShortVersionString=VERSION,
                CFBundleVersion=BUILD, CFBundlePackageType="APPL", CFBundleIconFile="Olem.icns",
                NSHighResolutionCapable=True, LSMinimumSystemVersion=MIN_OS,
                CFBundleDevelopmentRegion="zh_CN", LSApplicationCategoryType="public.app-category.developer-tools")
    if release:
        info.update(SUFeedURL=f"{release.base}/appcast.xml", SUPublicEDKey=release.public,
                    SUEnableAutomaticChecks=True, SUAutomaticallyUpdate=True,
                    SUVerifyUpdateBeforeExtraction=True, SURequireSignedFeed=True,
                    SURequireFeedBundleIdentifier=True, SUSignedFeedFailureExpirationInterval=0)
    return plistlib.dumps(info)


def sign(item, release):
    flags = ["--options", "runtime", "--timestamp", "--sign", release.identity] if release else ["--sign", "-"]
    run("codesign", "--force", *flags, item)
    run("codesign", "--verify", "--deep", "--strict", item)


def notarize(file, release, staple=False):
    run("xcrun", "notarytool", "submit", file, "--keychain-profile", release.profile, "--wait")
    if staple:
        run("xcrun", "stapler", "staple", file)
        run("xcrun", "stapler", "validate", file)


def sparkle(work, contents, release):
    directory = work / "sparkle"
    directory.mkdir()
    if "SPARKLE_ARCHIVE" in os.environ:
        archive = Path(required("SPARKLE_ARCHIVE")).resolve(strict=True)
    else:
        archive = work / "Sparkle.tar.xz"
        url = f"https://github.com/sparkle-project/Sparkle/releases/download/{SPARKLE}/Sparkle-{SPARKLE}.tar.xz"
        run("curl", "--fail", "--location", "--proto", "=https", "--retry", "3", "-o", archive, url)
    if sha256(archive) != ARCHIVE_HASH:
        raise ValueError("Sparkle archive checksum mismatch")
    run("tar", "-xJf", archive, "-C", directory)
    if sha256(directory / "LICENSE") != LICENSE_HASH:
        raise ValueError("Review Sparkle's license before bundling this framework")
    shutil.copyfile(directory / "LICENSE", contents / "Resources/Sparkle-LICENSE")
    framework = contents / "Frameworks/Sparkle.framework"
    run("ditto", directory / "Sparkle.framework", framework)
    for name in ("XPCServices/Downloader.xpc", "XPCServices/Installer.xpc", "Updater.app", "Autoupdate"):
        sign(framework / "Versions/B" / name, release)
    sign(framework, release)
    return directory / "bin/sign_update"


def feed(dmg, base, signature):
    ET.register_namespace("sparkle", NS)
    rss = ET.Element("rss", version="2.0")
    channel = ET.SubElement(rss, "channel")
    ET.SubElement(channel, "title").text = "Olem"
    ET.SubElement(channel, f"{{{NS}}}bundleIdentifier").text = APP_ID
    item = ET.SubElement(channel, "item")
    ET.SubElement(item, "title").text = f"Olem {VERSION}"
    ET.SubElement(item, "pubDate").text = formatdate(usegmt=True)
    for key, value in (("version", BUILD), ("shortVersionString", VERSION), ("minimumSystemVersion", MIN_OS)):
        ET.SubElement(item, f"{{{NS}}}{key}").text = value
    enclosure = ET.SubElement(item, "enclosure", url=f"{base}/{dmg.name}",
                              length=str(dmg.stat().st_size), type="application/octet-stream")
    enclosure.set(f"{{{NS}}}edSignature", signature)
    ET.indent(rss)
    return ET.tostring(rss, encoding="utf-8", xml_declaration=True)


def signed_feed(tool, dmg, release):
    args = [tool, "--ed-key-file", release.key_file]
    signature = run(*args, "-p", dmg, capture=True)
    run(*args, "--verify", dmg, signature)
    # Check that the key embedded in the app can actually accept this update.
    run("xcrun", "swift", Path(__file__).with_name("verify.swift"), dmg, signature, release.public)
    xml = dmg.parent / "appcast.xml"
    xml.write_bytes(feed(dmg, release.base, signature))
    run(*args, xml)
    run(*args, "--verify", xml)


def package(work, binaries, result, target, release):
    image = work / "image"
    app = image / "Olem.app"
    contents = app / "Contents"
    resources = contents / "Resources"
    (contents / "MacOS").mkdir(parents=True)
    shutil.copy2(binaries / "olem-desktop", contents / "MacOS" / EXECUTABLE)
    cli = work / "olem"
    shutil.copy2(binaries / "olem", cli)
    sign(cli, release)
    if release:
        run("ditto", "-c", "-k", cli, work / "engine.zip")
        notarize(work / "engine.zip", release)
    stage_engine(resources, cli, target)
    icons = work / "Olem.iconset"
    icons.mkdir()
    for size in (16, 32, 128, 256, 512):
        for factor, suffix in ((1, ""), (2, "@2x")):
            shutil.copyfile(work / f"icons/{size * factor}.png", icons / f"icon_{size}x{size}{suffix}.png")
    run("iconutil", "-c", "icns", icons, "-o", resources / "Olem.icns")
    (contents / "Info.plist").write_bytes(plist(release))
    tool = sparkle(work, contents, release) if release else None
    sign(app, release)
    if release:
        run("ditto", "-c", "-k", "--keepParent", app, work / "app.zip")
        notarize(work / "app.zip", release)
        run("xcrun", "stapler", "staple", app)
        run("xcrun", "stapler", "validate", app)
        run("spctl", "--assess", "--type", "execute", app)
    (image / "Applications").symlink_to("/Applications", target_is_directory=True)
    marker = "" if release else "-preview"
    dmg = result / f"Olem-desktop-{VERSION}-macos-arm64{marker}.dmg"
    run("hdiutil", "create", "-volname", "Olem", "-srcfolder", image, "-format", "UDZO", dmg)
    if release:
        run("codesign", "--sign", release.identity, "--timestamp", dmg)
        notarize(dmg, release, staple=True)
        run("codesign", "--verify", "--strict", dmg)
    run("hdiutil", "verify", dmg)
    if release:
        signed_feed(tool, dmg, release)
    else:
        app.rename(result / "Olem.app")
    checksum(dmg)
