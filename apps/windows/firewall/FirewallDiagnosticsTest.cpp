#ifdef NDEBUG
#error "Release policy tests must keep runtime assertions enabled"
#endif

#include "FirewallDiagnostics.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace opendrop::windows_firewall;

namespace {
void check(bool good, const char *reason) {
    if (!good) throw std::runtime_error(reason);
}

Snapshot defaultPrivate() {
    Snapshot s;
    s.backendAvailable = true;
    s.activeProfiles = Private;
    s.localPolicyModifyState = 0;
    s.profiles[1] = ProfileState{true, false, false};
    return s;
}

void inspectComBooleanConversion() {
    constexpr std::int32_t sOk = 0;
    constexpr std::int32_t sFalse = 1;
    constexpr std::int32_t eFail = -2147467259;
    constexpr std::int16_t variantTrue = -1;
    constexpr std::int16_t variantFalse = 0;

    assert(decodeComBoolean(sOk, variantTrue) == std::optional<bool>{true});
    assert(decodeComBoolean(sOk, variantFalse) == std::optional<bool>{false});
    assert(!decodeComBoolean(sFalse, variantTrue));
    assert(!decodeComBoolean(eFail, variantFalse));
    assert(!decodeComBoolean(eFail, variantTrue));
    assert(!decodeComBoolean(2, variantTrue));
    assert(!decodeComBoolean(sOk, 1));
    assert(!decodeComBoolean(sOk, 2));
    assert(!decodeComBoolean(sOk, -2));
}

void inspectBasicPrivateStates() {
    auto s = defaultPrivate();
    check(diagnose(s) == Diagnosis::PrivateNeedsVerifiedScopedPermission,
          "private does not prove permission");
    s.profiles[1].notificationsDisabled = true;
    check(diagnose(s) == Diagnosis::PrivateNotificationsDisabled,
          "prompt-disabled policy should not request a prompt");
    s.profiles[1].notificationsDisabled = false;
    s.profiles[1].blockAllInbound = true;
    check(diagnose(s) == Diagnosis::PrivateBlocksAllInbound,
          "block-all-inbound cannot be bypassed");
    s.profiles[1].blockAllInbound = false;
    s.profiles[1].enabled = false;
    check(diagnose(s) == Diagnosis::PrivateFirewallDisabledNotPermission,
          "disabled firewall must not be treated as guest consent");
}

void inspectUntrustedAndManagedStates() {
    auto s = defaultPrivate();
    s.backendAvailable = false;
    check(diagnose(s) == Diagnosis::BackendUnavailable, "missing COM service");
    s.backendAvailable = true;
    s.localPolicyModifyState.reset();
    check(diagnose(s) == Diagnosis::IncompleteOrUnknown, "S_FALSE unknown");
    s.localPolicyModifyState = 3;
    check(diagnose(s) == Diagnosis::IncompleteOrUnknown, "unexpected modify-state");
    s.localPolicyModifyState = 1;
    check(diagnose(s) == Diagnosis::ManagedPolicyOrInboundDisabled, "GPO lock");
    s.localPolicyModifyState = 2;
    check(diagnose(s) == Diagnosis::ManagedPolicyOrInboundDisabled, "inbound lockdown");
    s.localPolicyModifyState = 0;
    s.activeProfiles = 0;
    check(diagnose(s) == Diagnosis::IncompleteOrUnknown, "empty active mask");
    s.activeProfiles = 0x80;
    check(diagnose(s) == Diagnosis::IncompleteOrUnknown, "unexpected active profile");
    s.activeProfiles = Private;
    s.profiles[1].enabled.reset();
    check(diagnose(s) == Diagnosis::IncompleteOrUnknown, "partial getter failure");
}

void inspectMultipleProfilesAndPublicHotspots() {
    auto s = defaultPrivate();
    s.activeProfiles = Public;
    s.profiles[2] = ProfileState{true, false, false};
    check(diagnose(s) == Diagnosis::PublicOrMultipleProfiles,
          "Public-classified Android hotspot cannot use Private MSIX rule");
    s.activeProfiles = Domain;
    s.profiles[0] = ProfileState{true, false, false};
    check(diagnose(s) == Diagnosis::DomainRequiresManagedNetworkPlan,
          "domain must not be treated as home LAN");
    s.activeProfiles = Private | Public;
    check(diagnose(s) == Diagnosis::PublicOrMultipleProfiles,
          "multiple profiles were mistaken for Private only");
    s.activeProfiles = Domain | Private | Public;
    check(diagnose(s) == Diagnosis::PublicOrMultipleProfiles,
          "all simultaneous profiles");
    s.localPolicyModifyState = 1;
    check(diagnose(s) == Diagnosis::ManagedPolicyOrInboundDisabled,
          "managed override must trump profile assumptions");
}
} // namespace

int main() {
    try {
        inspectComBooleanConversion();
        inspectBasicPrivateStates();
        inspectUntrustedAndManagedStates();
        inspectMultipleProfilesAndPublicHotspots();
        std::cout << "D166 strict COM Boolean conversion and policy cases PASS\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "D166 Windows policy analysis failed: " << error.what() << '\n';
        return 1;
    }
}
