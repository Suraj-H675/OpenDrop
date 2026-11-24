"""Prepare and inspect a disposable D166 MSIX candidate using stdlib only."""

from __future__ import annotations

import argparse
import copy
import hashlib
import shutil
import sys
import zipfile
from pathlib import Path
import xml.etree.ElementTree as ET
from xml.dom import minidom
from xml.parsers.expat import ExpatError


HERE = Path(__file__).resolve().parent
CANDIDATE = HERE / "PrivateDiscovery.experimental.xml"
FOUNDATION = "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
UAP = "http://schemas.microsoft.com/appx/manifest/uap/windows10"
COM = "http://schemas.microsoft.com/appx/manifest/com/windows10"
DESKTOP2 = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/2"
DESKTOP4 = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/4"
DESKTOP5 = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/5"
RESTRICTED = (
    "http://schemas.microsoft.com/appx/manifest/foundation/windows10/"
    "restrictedcapabilities"
)
PAYLOAD = (
    "OpenDrop.Windows.exe",
    "OpenDropExplorer.dll",
    "Assets/StoreLogo.png",
    "Assets/Square150x150Logo.png",
    "Assets/Square44x44Logo.png",
)
PACKAGE_METADATA = ("AppxBlockMap.xml", "[Content_Types].xml")
APP_EXTENSIONS = {
    "windows.shareTarget",
    "windows.comServer",
    "windows.fileExplorerContextMenus",
}

for prefix, namespace in (
    ("", FOUNDATION),
    ("uap", UAP),
    ("com", COM),
    ("desktop2", DESKTOP2),
    ("desktop4", DESKTOP4),
    ("desktop5", DESKTOP5),
    ("rescap", RESTRICTED),
):
    ET.register_namespace(prefix, namespace)


def q(namespace: str, local: str) -> str:
    return f"{{{namespace}}}{local}"


def verify_candidate(fragment: ET.Element) -> None:
    if fragment.tag != q(DESKTOP2, "Extension"):
        raise ValueError("Wrong MSIX extension namespace")
    if fragment.attrib != {"Category": "windows.firewallRules"}:
        raise ValueError("Not the reviewed Windows firewall extension")
    groups = list(fragment)
    if len(groups) != 1 or groups[0].tag != q(DESKTOP2, "FirewallRules"):
        raise ValueError("Expected exactly one firewall group")
    if groups[0].attrib != {"Executable": "OpenDrop.Windows.exe"}:
        raise ValueError("Firewall exception must belong to the app executable")
    rules = list(groups[0])
    if len(rules) != 1 or rules[0].tag != q(DESKTOP2, "Rule"):
        raise ValueError("Expected exactly one explicit discovery rule")
    if rules[0].attrib != {
        "Direction": "in",
        "IPProtocol": "UDP",
        "LocalPortMin": "43992",
        "LocalPortMax": "43992",
        "Profile": "private",
    } or list(rules[0]):
        raise ValueError("Protocol/port/profile exceeds discovery-only candidate")


def verify_current_package_is_unchanged(manifest: ET.Element) -> None:
    if manifest.tag != q(FOUNDATION, "Package"):
        raise ValueError("Not an MSIX package manifest")
    identity = manifest.find(q(FOUNDATION, "Identity"))
    if (
        identity is None
        or identity.get("Name") != "org.opendrop.OpenDrop"
        or identity.get("ProcessorArchitecture") != "x64"
    ):
        raise ValueError("Windows app identity or architecture unexpected")
    apps = manifest.findall(
        f"./{q(FOUNDATION, 'Applications')}/{q(FOUNDATION, 'Application')}"
    )
    if len(apps) != 1 or apps[0].get("Executable") != "OpenDrop.Windows.exe":
        raise ValueError("Windows app executable unexpected")
    extensions = apps[0].find(q(FOUNDATION, "Extensions"))
    categories = {
        node.get("Category") for node in (extensions if extensions is not None else ())
    }
    if categories != APP_EXTENSIONS:
        raise ValueError("Windows app registrations changed")
    if not manifest.findall(f".//{q(RESTRICTED, 'Capability')}[@Name='runFullTrust']"):
        raise ValueError("Windows packaging lacks required full-trust declaration")
    if any(node.get("Category") == "windows.firewallRules" for node in manifest.iter()):
        raise ValueError("Firewall rule was enabled in the shipping manifest")


def add_candidate_to_manifest(
    manifest: ET.Element, fragment: ET.Element | None = None
) -> ET.Element:
    verify_current_package_is_unchanged(manifest)
    if fragment is None:
        fragment = ET.parse(CANDIDATE).getroot()
    verify_candidate(fragment)

    ignorable = manifest.get("IgnorableNamespaces", "").split()
    if "desktop2" not in ignorable:
        ignorable.append("desktop2")
    manifest.set("IgnorableNamespaces", " ".join(ignorable))

    extensions = manifest.findall(q(FOUNDATION, "Extensions"))
    if len(extensions) > 1:
        raise ValueError("Multiple package-level Extensions elements")
    if extensions:
        package_extensions = extensions[0]
    else:
        package_extensions = ET.Element(q(FOUNDATION, "Extensions"))
        capabilities = manifest.find(q(FOUNDATION, "Capabilities"))
        if capabilities is None:
            manifest.append(package_extensions)
        else:
            manifest.insert(list(manifest).index(capabilities), package_extensions)
    package_extensions.append(copy.deepcopy(fragment))
    verify_packaged_manifest(manifest)
    return manifest


def verify_packaged_manifest(manifest: ET.Element) -> None:
    if manifest.tag != q(FOUNDATION, "Package"):
        raise ValueError("Not an MSIX package manifest")
    identity = manifest.find(q(FOUNDATION, "Identity"))
    if (
        identity is None
        or identity.get("Name") != "org.opendrop.OpenDrop"
        or identity.get("ProcessorArchitecture") != "x64"
    ):
        raise ValueError("Unexpected package identity or architecture")
    apps = manifest.findall(
        f"./{q(FOUNDATION, 'Applications')}/{q(FOUNDATION, 'Application')}"
    )
    if len(apps) != 1 or apps[0].get("Executable") != "OpenDrop.Windows.exe":
        raise ValueError("Unexpected package application executable")
    app_extensions = apps[0].find(q(FOUNDATION, "Extensions"))
    if {
        node.get("Category")
        for node in (app_extensions if app_extensions is not None else ())
    } != APP_EXTENSIONS:
        raise ValueError("Share Target or Explorer registrations changed")

    package_extensions = manifest.findall(q(FOUNDATION, "Extensions"))
    if len(package_extensions) != 1:
        raise ValueError("Expected one package-level Extensions element")
    firewall_extensions = [
        node
        for node in package_extensions[0]
        if node.get("Category") == "windows.firewallRules"
    ]
    if len(firewall_extensions) != 1:
        raise ValueError("Expected one package-level firewall extension")
    verify_candidate(firewall_extensions[0])
    if firewall_extensions[0][0].get("Executable") != apps[0].get("Executable"):
        raise ValueError("Firewall rule is not associated with the app executable")
    if sum(
        node.get("Category") == "windows.firewallRules"
        for node in manifest.iter()
    ) != 1:
        raise ValueError("Firewall extension is not package-scoped exactly once")
    if len(manifest.findall(f".//{q(DESKTOP2, 'Rule')}")) != 1:
        raise ValueError("Unexpected additional desktop2 firewall rule")
    if "desktop2" not in manifest.get("IgnorableNamespaces", "").split():
        raise ValueError("desktop2 namespace is not declared ignorable")


def manifest_shape(node: ET.Element) -> tuple:
    return (
        node.tag, sorted(node.attrib.items()), (node.text or "").strip(),
        tuple(manifest_shape(child) for child in node),
    )


def verify_manifest_delta(source: Path, candidate: Path) -> None:
    expected = add_candidate_to_manifest(ET.parse(source).getroot())
    actual = ET.parse(candidate).getroot()
    verify_packaged_manifest(actual)
    if manifest_shape(expected) != manifest_shape(actual):
        raise ValueError("Candidate manifest differs beyond the exact firewall extension")


def write_staged_manifest(source: Path, destination: Path) -> None:
    # Preserve SDK-generated prefixes and declarations, including prefixes
    # referenced only by IgnorableNamespaces or other attribute values.
    document = minidom.parse(str(source))
    root = document.documentElement
    if root.hasAttribute("xmlns:desktop2") and root.getAttribute("xmlns:desktop2") != DESKTOP2:
        raise ValueError("Conflicting desktop2 namespace")
    root.setAttribute("xmlns:desktop2", DESKTOP2)
    ignorable = root.getAttribute("IgnorableNamespaces").split()
    if "desktop2" not in ignorable:
        ignorable.append("desktop2")
    root.setAttribute("IgnorableNamespaces", " ".join(ignorable))
    extensions = [
        node for node in root.childNodes
        if node.nodeType == node.ELEMENT_NODE
        and node.namespaceURI == FOUNDATION and node.localName == "Extensions"
    ]
    if len(extensions) > 1:
        raise ValueError("Multiple package-level Extensions elements")
    if extensions:
        container = extensions[0]
    else:
        name = f"{root.prefix}:Extensions" if root.prefix else "Extensions"
        container = document.createElementNS(FOUNDATION, name)
        capabilities = next((
            node for node in root.childNodes
            if node.nodeType == node.ELEMENT_NODE
            and node.namespaceURI == FOUNDATION and node.localName == "Capabilities"
        ), None)
        root.insertBefore(container, capabilities)
    fragment = minidom.parse(str(CANDIDATE)).documentElement
    container.appendChild(document.importNode(fragment, deep=True))
    destination.write_bytes(document.toxml(encoding="utf-8"))
    verify_manifest_delta(source, destination)


def prepare_staging(source_dir: Path, staging_dir: Path) -> None:
    source_dir = source_dir.resolve()
    staging_dir = staging_dir.resolve()
    if not source_dir.is_dir() or source_dir == staging_dir:
        raise ValueError("Source must be an unpacked package directory")
    if staging_dir.exists():
        raise ValueError("Disposable staging directory already exists")
    temporary_dir = staging_dir.with_name(f".{staging_dir.name}.preparing")
    if temporary_dir.exists():
        raise ValueError("Disposable staging preparation is already present")
    if any(
        path.name.casefold() == "appxsignature.p7x" for path in source_dir.iterdir()
    ):
        raise ValueError("Source package unexpectedly contains a signature")

    source_manifest = source_dir / "AppxManifest.xml"
    if not source_manifest.is_file():
        raise ValueError("Unpacked source package manifest is missing")
    tree = ET.parse(source_manifest)
    verify_current_package_is_unchanged(tree.getroot())
    for relative in PAYLOAD:
        payload = source_dir / relative
        if not payload.is_file() or payload.stat().st_size == 0:
            raise ValueError(f"Real build payload is missing or empty: {relative}")

    try:
        staging_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source_dir, temporary_dir)
        for name in PACKAGE_METADATA:
            metadata = temporary_dir / name
            if metadata.exists():
                if not metadata.is_file():
                    raise ValueError(f"Unexpected package metadata path: {name}")
                metadata.unlink()

        original_extensions = tree.getroot().find(q(FOUNDATION, "Extensions"))
        print("Baseline package extension categories:", [
            node.get("Category") for node in
            (original_extensions if original_extensions is not None else ())
        ])
        write_staged_manifest(source_manifest, temporary_dir / "AppxManifest.xml")
        for relative in PAYLOAD:
            payload = temporary_dir / relative
            if not payload.is_file() or payload.stat().st_size == 0:
                raise ValueError(f"Staged build payload is missing or empty: {relative}")
        temporary_dir.rename(staging_dir)
    except Exception:
        if temporary_dir.exists():
            shutil.rmtree(temporary_dir)
        raise


def verify_packed_package(package: Path, unpacked_dir: Path, source_dir: Path) -> str:
    package = package.resolve()
    unpacked_dir = unpacked_dir.resolve()
    if not package.is_file() or package.stat().st_size == 0:
        raise ValueError("MakeAppx candidate package is missing or empty")
    if not unpacked_dir.is_dir():
        raise ValueError("MakeAppx candidate unpack directory is missing")
    with zipfile.ZipFile(package) as archive:
        entries = archive.namelist()
        if any(name.casefold() == "appxsignature.p7x" for name in entries):
            raise ValueError("Candidate package is signed")
        for name in ("AppxManifest.xml", "AppxBlockMap.xml", "[Content_Types].xml"):
            if entries.count(name) != 1:
                raise ValueError(f"MakeAppx package metadata is missing: {name}")
        for relative in ("AppxManifest.xml", *PAYLOAD):
            if entries.count(relative) != 1:
                raise ValueError(f"Expected exactly one package entry: {relative}")
            packaged = archive.read(relative)
            extracted = (unpacked_dir / relative).read_bytes()
            if packaged != extracted:
                raise ValueError(f"Package and unpacked file differ: {relative}")

    manifest_path = unpacked_dir / "AppxManifest.xml"
    if not manifest_path.is_file():
        raise ValueError("MakeAppx unpacked manifest is missing")
    verify_manifest_delta(source_dir / "AppxManifest.xml", manifest_path)
    for relative in PAYLOAD:
        payload = unpacked_dir / relative
        if not payload.is_file() or payload.stat().st_size == 0:
            raise ValueError(f"MakeAppx package payload is missing or empty: {relative}")
        if payload.read_bytes() != (source_dir / relative).read_bytes():
            raise ValueError(f"Candidate changed baseline payload: {relative}")

    digest = hashlib.sha256()
    with package.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--source-dir", type=Path, required=True)
    prepare.add_argument("--staging-dir", type=Path, required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("--package", type=Path, required=True)
    verify.add_argument("--unpacked-dir", type=Path, required=True)
    verify.add_argument("--source-dir", type=Path, required=True)
    args = parser.parse_args()

    try:
        if args.command == "prepare":
            prepare_staging(args.source_dir, args.staging_dir)
            print(f"Disposable staging prepared: {args.staging_dir}")
        else:
            digest = verify_packed_package(args.package, args.unpacked_dir, args.source_dir)
            print(f"Unsigned D166 candidate MSIX: {args.package.stat().st_size} bytes")
            print(f"SHA-256: {digest}")
            print("Package-level rule verified: OpenDrop.Windows.exe, inbound UDP 43992, Private only")
            print("Baseline manifest and inspected payload preserved except exact firewall declaration; signature absent")
    except (OSError, ET.ParseError, ExpatError, ValueError, zipfile.BadZipFile) as error:
        print(f"D166 package validation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
