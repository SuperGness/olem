"""Portable x64 preview, native MSIX and App Installer updates."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET
import zipfile

from shared import BUILD, VERSION, checksum, required, run, stage_engine, update_base

NAME = "SuperGness.Olem"
EXECUTABLE = "OlemDesktop.exe"
MSIX_VERSION = BUILD + ".0"
MANIFEST = "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
UAP = "http://schemas.microsoft.com/appx/manifest/uap/windows10"
DESKTOP = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/6"
RESCAP = "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
INSTALLER = "http://schemas.microsoft.com/appx/appinstaller/2018"
TIMESTAMP = "http://timestamp.digicert.com"


@dataclass(frozen=True)
class Release:
    thumbprint: str
    publisher: str
    base: str


def powershell(script):
    return run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
               "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + script,
               capture=True)


def credentials():
    cert = required("WINDOWS_CERT_THUMBPRINT")
    if not re.fullmatch(r"[a-fA-F0-9]{40}", cert):
        raise ValueError("Expected the signing certificate's 40-character thumbprint")
    publisher = powershell(f"(Get-Item -LiteralPath 'Cert:\\CurrentUser\\My\\{cert}' -ErrorAction Stop).Subject")
    if not publisher:
        raise ValueError("Code signing certificate not found")
    return Release(cert, publisher, update_base())


def sdk_tool(name):
    tool = shutil.which(name)
    if tool:
        return tool
    kits = Path(os.environ["ProgramFiles(x86)"]) / "Windows Kits/10/bin"
    options = list(kits.glob(f"10.0.*/x64/{name}"))
    if not options:
        raise ValueError(f"{name} requires the Windows SDK")
    return max(options, key=lambda p: tuple(map(int, p.parent.parent.name.split("."))))


def manifest(publisher):
    for prefix, uri in [("", MANIFEST), ("uap", UAP), ("rescap", RESCAP), ("desktop6", DESKTOP)]:
        ET.register_namespace(prefix, uri)
    package = ET.Element(f"{{{MANIFEST}}}Package", IgnorableNamespaces="uap rescap desktop6")
    ET.SubElement(package, "Identity", Name=NAME, Publisher=publisher,
                  Version=MSIX_VERSION, ProcessorArchitecture="x64")
    props = ET.SubElement(package, "Properties")
    ET.SubElement(props, "DisplayName").text = "Olem"
    ET.SubElement(props, "PublisherDisplayName").text = "SuperGness"
    ET.SubElement(props, "Logo").text = r"Assets\50.png"
    # The independent CLI and host processes must see the real user PATH and AppData.
    for field in ("RegistryWriteVirtualization", "FileSystemWriteVirtualization"):
        ET.SubElement(props, f"{{{DESKTOP}}}{field}").text = "disabled"
    deps = ET.SubElement(package, "Dependencies")
    ET.SubElement(deps, "TargetDeviceFamily", Name="Windows.Desktop",
                  MinVersion="10.0.19041.0", MaxVersionTested="10.0.26100.0")
    ET.SubElement(ET.SubElement(package, "Resources"), "Resource", Language="zh-CN")
    apps = ET.SubElement(package, "Applications")
    app = ET.SubElement(apps, "Application", Id="Olem", Executable=EXECUTABLE,
                        EntryPoint="Windows.FullTrustApplication")
    ET.SubElement(app, f"{{{UAP}}}VisualElements", DisplayName="Olem", Description="Olem Desktop",
                  Square150x150Logo=r"Assets\150.png", Square44x44Logo=r"Assets\44.png",
                  BackgroundColor="transparent")
    caps = ET.SubElement(package, "Capabilities")
    for capability in ("runFullTrust", "unvirtualizedResources"):
        ET.SubElement(caps, f"{{{RESCAP}}}Capability", Name=capability)
    ET.indent(package)
    return ET.tostring(package, encoding="utf-8", xml_declaration=True)


def installer(release, msix):
    root = ET.Element("AppInstaller", xmlns=INSTALLER, Uri=f"{release.base}/Olem.appinstaller",
                      Version=MSIX_VERSION)
    ET.SubElement(root, "MainPackage", Name=NAME, Version=MSIX_VERSION,
                  Publisher=release.publisher, ProcessorArchitecture="x64",
                  Uri=f"{release.base}/{msix.name}")
    updates = ET.SubElement(root, "UpdateSettings")
    ET.SubElement(updates, "OnLaunch", HoursBetweenUpdateChecks="4")
    ET.SubElement(updates, "AutomaticBackgroundTask")
    ET.indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def sign(path, release):
    tool = sdk_tool("signtool.exe")
    run(tool, "sign", "/fd", "SHA256", "/sha1", release.thumbprint, "/tr", TIMESTAMP, "/td", "SHA256", path)
    run(tool, "verify", "/pa", path)


def sign_script(path, release):
    # Windows PowerShell 5.1 expects a BOM for UTF-8 scripts with non-ASCII text.
    path.write_text(path.read_text(encoding="utf-8-sig"), encoding="utf-8-sig")
    literal = str(path).replace("'", "''")
    status = powershell(
        f"$cert = Get-Item -LiteralPath 'Cert:\\CurrentUser\\My\\{release.thumbprint}' -ErrorAction Stop; "
        f"(Set-AuthenticodeSignature -LiteralPath '{literal}' -Certificate $cert "
        f"-HashAlgorithm SHA256 -TimestampServer '{TIMESTAMP}' -ErrorAction Stop).Status.ToString()"
    )
    if status != "Valid":
        raise ValueError(f"Invalid installer signature: {status}")


def package(work, binaries, result, target, release):
    stage = work / "Olem"
    stage.mkdir()
    cli = work / "olem.exe"
    shutil.copyfile(binaries / "olem.exe", cli)
    shutil.copyfile(binaries / "olem-desktop.exe", stage / EXECUTABLE)
    if release:
        sign(cli, release)
        sign(stage / EXECUTABLE, release)
    stage_engine(stage, cli, target)
    stem = f"Olem-desktop-{VERSION}-windows-x64"
    if not release:
        preview = result / f"{stem}-preview.zip"
        with zipfile.ZipFile(preview, "x", zipfile.ZIP_DEFLATED) as z:
            for file in sorted(stage.rglob("*")):
                if file.is_file():
                    z.write(file, file.relative_to(work))
        with zipfile.ZipFile(preview) as z:
            if z.testzip() is not None:
                raise ValueError("Portable archive verification failed")
        checksum(preview)
    # Native CI also runs MakeAppx validation. No unsigned MSIX goes to the output folder.
    if target.endswith("-msvc"):
        if release:
            sign_script(stage / "engine/install.ps1", release)
        (stage / "Assets").mkdir()
        for size in (44, 50, 150):
            shutil.copyfile(work / f"icons/{size}.png", stage / f"Assets/{size}.png")
        publisher = release.publisher if release else "CN=Olem Preview"
        (stage / "AppxManifest.xml").write_bytes(manifest(publisher))
        msix = (result if release else work) / f"{stem}.msix"
        run(sdk_tool("makeappx.exe"), "pack", "/d", stage, "/p", msix)
        if release:
            sign(msix, release)
            checksum(msix)
            (result / "Olem.appinstaller").write_bytes(installer(release, msix))
