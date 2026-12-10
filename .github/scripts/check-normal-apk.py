"""Inspect a freshly built normal APK and the merged manifest decoded by apkanalyzer."""
import argparse
from collections import Counter
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile


def require(value, message):
    if not value:
        raise ValueError(message)


def check(apk, manifest):
    android = "{http://schemas.android.com/apk/res/android}"
    pkg = "org.opendrop.app"
    root = ET.parse(manifest).getroot()
    require(root.get("package") == pkg, "not the normal package")
    sdk = root.find("uses-sdk")
    require(sdk is not None and (sdk.get(android + "minSdkVersion"),
            sdk.get(android + "targetSdkVersion")) == ("26", "35"), "unexpected SDK range")
    perms = [p.get(android + "name") for p in root if p.tag.startswith("uses-permission")]
    require(sorted(perms) == ["android.permission.ACCESS_NETWORK_STATE",
                              "android.permission.INTERNET"], "unexpected permissions")
    require(root.find("instrumentation") is None, "instrumentation in app package")
    app = root.find("application")
    require(app is not None and app.get(android + "debuggable") == "true" and
            app.get(android + "testOnly") != "true" and
            app.get(android + "allowBackup") == "false" and
            app.get(android + "usesCleartextTraffic") == "false", "unexpected application policy")
    components = [c for c in app if c.tag in {"provider", "receiver", "service", "activity", "activity-alias"}]
    require(Counter(c.tag for c in components) == {"activity": 1, "provider": 1}, "unexpected manifest components")
    activity = next(c for c in components if c.tag == "activity")
    provider = next(c for c in components if c.tag == "provider")
    require(provider.attrib == {
        android + "name": pkg + ".AndroidAppReceivedFilesProvider",
        android + "authorities": pkg + ".received",
        android + "exported": "true",
        android + "grantUriPermissions": "true",
        android + "permission": "android.permission.MANAGE_DOCUMENTS",
    }, "Android Files provider must use the system-only permission and scoped grants")
    require([c.tag for c in provider] == ["intent-filter"] and
            [c.tag for c in provider[0]] == ["action"] and
            provider[0][0].attrib == {android + "name": "android.content.action.DOCUMENTS_PROVIDER"},
            "unexpected Android Files provider entry point")
    require(activity.get(android + "name") in {".ShareIngressActivity", pkg + ".ShareIngressActivity"}
            and activity.get(android + "exported") == "true", "wrong share entry point")
    expected_filters = {
        "android.intent.action.MAIN": ("android.intent.category.LAUNCHER", []),
        "android.intent.action.SEND": ("android.intent.category.DEFAULT", [{android + "mimeType": "*/*"}]),
        "android.intent.action.SEND_MULTIPLE": ("android.intent.category.DEFAULT", [{android + "mimeType": "*/*"}]),
    }
    filters = activity.findall("intent-filter")
    require(len(filters) == len(expected_filters), "wrong number of intent filters")
    for f in filters:
        actions = [x.get(android + "name") for x in f.findall("action")]
        require(len(actions) == 1 and actions[0] in expected_filters, "wrong Android entry actions")
        category, data = expected_filters.pop(actions[0])
        require([x.get(android + "name") for x in f.findall("category")] == [category]
                and [x.attrib for x in f.findall("data")] == data, "wrong launcher/share filter")

    expected = {"arm64-v8a": 183, "x86_64": 62}  # ELF e_machine: AArch64 and AMD64
    methods = {
        "GuestNative": {"sendOne", "sendHotspot", "recoverOne", "recoverHotspot", "cancelFor", "identitySelfTest"},
        "ReceivedFilesNative": {"catalogPage", "catalogFind", "openVerified"},
    }
    expected_jni = {f"Java_org_opendrop_app_{owner}_{name}" for owner, names in methods.items() for name in names}
    with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as tmp:
        wanted = {f"lib/{abi}/libopendrop_android_guest.so": machine for abi, machine in expected.items()}
        found = Counter(n for n in z.namelist() if n.startswith("lib/") and not n.endswith("/"))
        require(found == Counter(wanted.keys()), "missing, duplicate or unexpected native libraries")
        native = Path(tmp) / "libguest.so"
        for path, machine in wanted.items():
            data = z.read(path)
            require(data[:6] == b"\x7fELF\x02\x01" and int.from_bytes(data[18:20], "little") == machine,
                    f"wrong ELF class/architecture for {path}")
            native.write_bytes(data)
            listing = subprocess.check_output(["nm", "-D", "--defined-only", str(native)], text=True)
            exports = {line.split()[-1] for line in listing.splitlines()
                       if line.split() and line.split()[-1].startswith("Java_org_opendrop_app_")}
            require(exports == expected_jni, f"wrong normal JNI methods in {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    check(args.apk, args.manifest)
