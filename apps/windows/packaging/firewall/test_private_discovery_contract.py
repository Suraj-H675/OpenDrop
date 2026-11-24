"""D166 candidate and staging checks, not a Windows OS or MakeAppx test.

Run: python3 -m unittest discover -s apps/windows/packaging/firewall -p 'test_*.py' -v

Tests use temporary copies only. The hosted workflow separately runs MakeAppx
against the real unsigned app payload. Nothing installs a package or changes
Windows Firewall.
"""

from __future__ import annotations

import copy
import pathlib
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET
from xml.dom import minidom

from d166_makeappx import (
    FOUNDATION,
    DESKTOP2,
    PAYLOAD,
    add_candidate_to_manifest,
    prepare_staging,
    q,
    verify_candidate,
    verify_current_package_is_unchanged,
    verify_packaged_manifest,
    verify_manifest_delta,
    verify_packed_package,
)


HERE = pathlib.Path(__file__).resolve().parent
MANIFEST = HERE.parent / "Package.appxmanifest"
PROJECT = HERE.parent.parent / "OpenDrop.Windows" / "OpenDrop.Windows.csproj"
CANDIDATE = HERE / "PrivateDiscovery.experimental.xml"


def candidate_covers_profile(fragment: ET.Element, active_profile: str) -> bool:
    """Model only the documented MSIX Profile selector, NOT effective OS policy."""
    verify_candidate(fragment)
    if active_profile not in {"private", "public", "domain"}:
        raise ValueError("Unknown Windows network profile")
    return fragment[0][0].get("Profile") == active_profile


class SourceOnlyManifestContract(unittest.TestCase):
    def setUp(self) -> None:
        self.fragment = ET.parse(CANDIDATE).getroot()

    def test_candidate_matches_exact_scoped_private_udp_discovery(self) -> None:
        verify_candidate(self.fragment)

    def test_existing_release_manifest_does_not_ship_firewall_rule(self) -> None:
        manifest = ET.parse(MANIFEST).getroot()
        verify_current_package_is_unchanged(manifest)
        project = ET.parse(PROJECT).getroot()
        self.assertEqual(
            [node.get("Include") for node in project.iter("AppxManifest")],
            [r"$(MSBuildThisFileDirectory)..\packaging\Package.appxmanifest"],
        )
        self.assertNotIn("PrivateDiscovery.experimental.xml", PROJECT.read_text())

    def test_memory_only_package_level_integration_preserves_entry_points(self) -> None:
        original = ET.parse(MANIFEST).getroot()
        package = copy.deepcopy(original)
        old_ignorable = package.get("IgnorableNamespaces", "")
        add_candidate_to_manifest(package, copy.deepcopy(self.fragment))
        applications = package.find(q(FOUNDATION, "Applications"))
        self.assertIsNotNone(applications)
        app = applications.find(q(FOUNDATION, "Application"))
        self.assertIsNotNone(app)
        extensions = app.find(q(FOUNDATION, "Extensions"))
        self.assertIsNotNone(extensions)
        existing = {x.get("Category") for x in extensions}
        self.assertEqual(
            existing,
            {
                "windows.shareTarget",
                "windows.comServer",
                "windows.fileExplorerContextMenus",
            },
        )
        root_extensions = package.find(q(FOUNDATION, "Extensions"))
        self.assertIsNotNone(root_extensions)
        verify_packaged_manifest(package)
        self.assertEqual(len(extensions), 3)
        self.assertEqual(len(root_extensions), 1)
        self.assertEqual(root_extensions[0].get("Category"), "windows.firewallRules")
        self.assertIn("desktop2", package.get("IgnorableNamespaces", "").split())
        self.assertEqual(original.get("IgnorableNamespaces"), old_ignorable)
        self.assertEqual(len([
            x for x in extensions if x.get("Category") == "windows.firewallRules"
        ]), 0)
        # This is an IN-MEMORY XML structure only. It does not prove Windows
        # SDK schema validation, installation, effective rules or their scope.
        self.assertNotIn("windows.firewallRules", MANIFEST.read_text())

    def test_disposable_staging_copies_payload_and_prepares_package_rule(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source = root / "source"
            staging = root / "staging"
            source.mkdir()
            (source / "AppxManifest.xml").write_bytes(MANIFEST.read_bytes())
            for relative in PAYLOAD:
                payload = source / relative
                payload.parent.mkdir(parents=True, exist_ok=True)
                payload.write_bytes(b"fixture payload only")
            (source / "AppxBlockMap.xml").write_text("generated metadata")
            (source / "[Content_Types].xml").write_text("generated metadata")

            prepare_staging(source, staging)

            self.assertFalse((staging / "AppxBlockMap.xml").exists())
            self.assertFalse((staging / "[Content_Types].xml").exists())
            for relative in PAYLOAD:
                self.assertEqual((staging / relative).read_bytes(), b"fixture payload only")
            staged = ET.parse(staging / "AppxManifest.xml").getroot()
            verify_packaged_manifest(staged)
            document = minidom.parse(str(staging / "AppxManifest.xml"))
            self.assertEqual(document.documentElement.getAttribute("xmlns:desktop2"), DESKTOP2)

    def test_generated_package_extensions_and_namespace_declarations_survive(self) -> None:
        # Synthetic SDK-like fixture: a pre-existing package extension and an
        # ignorable prefix that is not used in an element name.
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source = root / "source"
            staging = root / "staging"
            source.mkdir()
            original = MANIFEST.read_text().replace(
                'IgnorableNamespaces="uap com desktop4 desktop5 rescap"',
                'xmlns:extra="urn:fixture:extra" IgnorableNamespaces="uap com desktop4 desktop5 rescap extra"',
            ).replace(
                "<Capabilities>",
                '<Extensions><uap:Extension Category="windows.publisherCacheFolders">'
                '<uap:PublisherCacheFolders /></uap:Extension></Extensions><Capabilities>',
            )
            baseline = source / "AppxManifest.xml"
            baseline.write_text(original, encoding="utf-8")
            for relative in PAYLOAD:
                payload = source / relative
                payload.parent.mkdir(parents=True, exist_ok=True)
                payload.write_bytes(b"fixture payload only")
            prepare_staging(source, staging)
            candidate = staging / "AppxManifest.xml"
            verify_manifest_delta(baseline, candidate)
            self.assertIn('xmlns:extra="urn:fixture:extra"', candidate.read_text())
            self.assertEqual(baseline.read_text(), original)
            tree = ET.parse(candidate)
            package_extensions = tree.getroot().find(q(FOUNDATION, "Extensions"))
            self.assertEqual(len(package_extensions), 2)
            package_extensions.remove(package_extensions[0])
            tree.write(candidate, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "differs beyond"):
                verify_manifest_delta(baseline, candidate)

    def test_packed_package_verification_rejects_a_signature(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            unpacked = root / "unpacked"
            unpacked.mkdir()
            source = root / "source"
            source.mkdir()
            (source / "AppxManifest.xml").write_bytes(MANIFEST.read_bytes())
            (unpacked / "AppxManifest.xml").write_bytes(MANIFEST.read_bytes())
            manifest = ET.parse(unpacked / "AppxManifest.xml")
            add_candidate_to_manifest(manifest.getroot(), copy.deepcopy(self.fragment))
            manifest.write(unpacked / "AppxManifest.xml", encoding="utf-8", xml_declaration=True)
            for relative in PAYLOAD:
                payload = unpacked / relative
                payload.parent.mkdir(parents=True, exist_ok=True)
                payload.write_bytes(b"fixture payload only")
                baseline = source / relative
                baseline.parent.mkdir(parents=True, exist_ok=True)
                baseline.write_bytes(payload.read_bytes())

            package = root / "candidate.msix"
            with zipfile.ZipFile(package, "w") as archive:
                archive.write(unpacked / "AppxManifest.xml", "AppxManifest.xml")
                for name in ("AppxBlockMap.xml", "[Content_Types].xml"):
                    archive.writestr(name, "metadata")
                for relative in PAYLOAD:
                    archive.write(unpacked / relative, relative)
            self.assertEqual(len(verify_packed_package(package, unpacked, source)), 64)

            signed_package = root / "signed.msix"
            with zipfile.ZipFile(signed_package, "w") as archive:
                archive.writestr("AppxSignature.p7x", "signature fixture")
            with self.assertRaisesRegex(ValueError, "signed"):
                verify_packed_package(signed_package, unpacked, source)

    def test_reject_broader_rules_and_malicious_manifest_changes(self) -> None:
        def wrong(group: str, value: str) -> ET.Element:
            item = copy.deepcopy(self.fragment)
            if group == "extension":
                item.set("Category", value)
            elif group == "executable":
                item[0].set("Executable", value)
            elif group == "extra-rule":
                item[0].append(copy.deepcopy(item[0][0]))
            elif group == "extra-attribute":
                item[0][0].set("RemoteAddress", value)
            else:
                item[0][0].set(group, value)
            return item

        mutation_cases = [
            ("extension", "windows.startupTask"),
            ("executable", "AnyOtherApp.exe"),
            ("extra-rule", "duplicate"),
            ("extra-attribute", "*"),  # Unsupported by MSIX Rule schema
            ("Direction", "out"),
            ("IPProtocol", "TCP"),
            ("LocalPortMin", "1"),
            ("LocalPortMax", "65535"),
            ("LocalPortMin", "43991"),
            ("Profile", "public"),
            ("Profile", "all"),
            ("Profile", "domainAndPrivate"),
        ]
        for key, value in mutation_cases:
            with self.subTest(key=key, value=value):
                with self.assertRaises(ValueError):
                    verify_candidate(wrong(key, value))

    def test_private_only_does_not_cover_public_hotspot(self) -> None:
        """A Windows hotspot may be Public: do not pretend Private covers it."""
        self.assertTrue(candidate_covers_profile(self.fragment, "private"))
        self.assertFalse(candidate_covers_profile(self.fragment, "public"))
        self.assertFalse(candidate_covers_profile(self.fragment, "domain"))
        with self.assertRaises(ValueError):
            candidate_covers_profile(self.fragment, "unknown")


if __name__ == "__main__":
    unittest.main()
