"""D166 source guardrails, not a Windows firewall runtime test.

Run: PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
    -s apps/windows/firewall -p 'test_*.py' -v
"""

from pathlib import Path
import re
import unittest


HERE = Path(__file__).resolve().parent
NATIVE = HERE / "WindowsFirewallReadOnly.cpp"
CMK = HERE / "CMakeLists.txt"
WINDOWS_APP = HERE.parent / "OpenDrop.Windows" / "OpenDrop.Windows.csproj"
SHIPPING_MANIFEST = HERE.parent / "packaging" / "Package.appxmanifest"
PROJECT_WORKFLOW = HERE.parent.parent.parent / ".github" / "workflows" / "windows-x64-build-only.yml"
VALIDATION_BRANCH = "verification/d166-windows-firewall-sdk-20261124"


class ReadOnlyWindowsFirewallSource(unittest.TestCase):
    def test_probe_reads_only_documented_windows_api_getters(self) -> None:
        source = NATIVE.read_text()
        expected = {
            "get_CurrentProfileTypes",
            "get_LocalPolicyModifyState",
            "get_FirewallEnabled",
            "get_BlockAllInboundTraffic",
            "get_NotificationsDisabled",
        }
        methods = set(re.findall(r"policy->(\w+)\s*\(", source))
        # COM reference counting is mandatory cleanup, not a firewall rule
        # removal or policy mutation.
        self.assertEqual(methods - {"Release"}, expected)
        self.assertIn("Release", methods)
        self.assertNotRegex(source, r"policy\s*->\s*(?:put_|Add|Remove|Set|Enable)")
        self.assertNotRegex(source, r"\b(?:netsh|powershell|ShellExecute|runas|CreateProcess)\b")
        self.assertIn("INetFwPolicy2", source)
        self.assertIn("get_LocalPolicyModifyState(&localState) == S_OK", source)
        self.assertIn("get_CurrentProfileTypes(&active) == S_OK", source)
        self.assertIn("decodeComBoolean(", source)

    def test_native_boolean_reader_uses_the_portable_exact_conversion(self) -> None:
        native = NATIVE.read_text()
        test = (HERE / "FirewallDiagnosticsTest.cpp").read_text()
        cmake = CMK.read_text()
        self.assertIn("static_assert(sizeof(HRESULT)", native)
        self.assertIn("static_assert(sizeof(VARIANT_BOOL)", native)
        self.assertIn("decodeComBoolean(", native)
        self.assertIn("VARIANT_BOOL value = 1;", native)
        self.assertNotIn("return value == VARIANT_TRUE", native)
        self.assertIn("#ifdef NDEBUG", test)
        self.assertIn("inspectComBooleanConversion", test)
        self.assertIn("decodeComBoolean(sFalse, variantTrue)", test)
        self.assertIn("decodeComBoolean(eFail, variantFalse)", test)
        self.assertIn("decodeComBoolean(sOk, 1)", test)
        self.assertIn("decodeComBoolean(sOk, 2)", test)
        self.assertIn("decodeComBoolean(sOk, -2)", test)
        self.assertIn("/UNDEBUG", cmake)
        self.assertIn("-UNDEBUG", cmake)

    def test_probe_is_off_by_default_and_windows_sdk_only(self) -> None:
        cmake = CMK.read_text()
        self.assertIn('"Build Win32 COM GET-only diagnostic, without integrating into the MSIX" OFF', cmake)
        self.assertIn("if(NOT WIN32)", cmake)
        self.assertIn("WindowsFirewallReadOnly.cpp", cmake)
        self.assertIn("ole32", cmake)
        self.assertNotIn("WindowsFirewallReadOnly.cpp", WINDOWS_APP.read_text())
        self.assertNotIn("WindowsFirewallReadOnly", SHIPPING_MANIFEST.read_text())
        self.assertNotIn("WindowsFirewallReadOnly.cpp", PROJECT_WORKFLOW.read_text())

    def test_policy_layer_cannot_open_listener_or_grant_guest_access(self) -> None:
        source = (HERE / "FirewallDiagnostics.cpp").read_text()
        header = (HERE / "FirewallDiagnostics.hpp").read_text()
        self.assertNotRegex(
            source + header,
            r"\b(?:accept|bind|listen|socket|connect|GuestAdmission|FirewallRules::Add)\s*\(",
        )
        self.assertIn("PrivateNeedsVerifiedScopedPermission", source)
        self.assertIn("PublicOrMultipleProfiles", source)
        self.assertIn("ManagedPolicyOrInboundDisabled", source)

    def test_manual_validation_is_branch_scoped_and_uses_default_makeappx_checks(self) -> None:
        workflow = PROJECT_WORKFLOW.read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotRegex(workflow, r"(?m)^\s*(?:push|pull_request|schedule):")
        self.assertIn(f"refs/heads/{VALIDATION_BRANCH}", workflow)
        self.assertIn("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", workflow)
        self.assertIn("OPENDROP_BUILD_WINDOWS_FIREWALL_READONLY=ON", workflow)
        self.assertIn("d166_makeappx.py prepare", workflow)
        self.assertIn("d166_makeappx.py verify", workflow)
        self.assertNotRegex(workflow, r"(?i)(?:^|\s)/nv(?:\s|$)")


if __name__ == "__main__":
    unittest.main()
