#include "FirewallDiagnostics.hpp"

namespace opendrop::windows_firewall {
namespace {

constexpr std::uint32_t Bits[] = {Domain, Private, Public};
} // namespace

std::optional<bool> decodeComBoolean(std::int32_t hresult,
                                     std::int16_t variantBool) {
    if (hresult != 0) return std::nullopt;
    if (variantBool == -1) return true;
    if (variantBool == 0) return false;
    return std::nullopt;
}

Diagnosis diagnose(const Snapshot &s) {
    if (!s.backendAvailable) return Diagnosis::BackendUnavailable;
    if (s.activeProfiles == 0 || (s.activeProfiles & ~KnownProfiles) != 0 ||
        !s.localPolicyModifyState.has_value() ||
        *s.localPolicyModifyState < 0 || *s.localPolicyModifyState > 2) {
        return Diagnosis::IncompleteOrUnknown;
    }
    // GP_OVERRIDE and INBOUND_BLOCKED do not permit ordinary local app
    // exceptions to take effect; never recommend bypassing managed policy.
    if (*s.localPolicyModifyState != 0) {
        return Diagnosis::ManagedPolicyOrInboundDisabled;
    }
    for (int i = 0; i < 3; ++i) {
        if ((s.activeProfiles & Bits[i]) &&
            (!s.profiles[i].enabled || !s.profiles[i].blockAllInbound ||
             !s.profiles[i].notificationsDisabled)) {
            return Diagnosis::IncompleteOrUnknown;
        }
    }
    // CurrentProfileTypes is a BITMASK: Windows can activate multiple
    // profiles, and a LAN or phone hotspot can be classified Public.
    if ((s.activeProfiles & Public) ||
        (s.activeProfiles & (s.activeProfiles - 1)) != 0) {
        return Diagnosis::PublicOrMultipleProfiles;
    }
    if (s.activeProfiles == Domain) {
        return Diagnosis::DomainRequiresManagedNetworkPlan;
    }
    if (s.activeProfiles != Private) {
        return Diagnosis::IncompleteOrUnknown;
    }
    const ProfileState &privateProfile = s.profiles[1];
    if (*privateProfile.blockAllInbound) {
        return Diagnosis::PrivateBlocksAllInbound;
    }
    if (!*privateProfile.enabled) {
        // A locally disabled firewall is not permission or evidence of
        // packet delivery, particularly under domain/enterprise policies.
        return Diagnosis::PrivateFirewallDisabledNotPermission;
    }
    if (*privateProfile.notificationsDisabled) {
        return Diagnosis::PrivateNotificationsDisabled;
    }
    return Diagnosis::PrivateNeedsVerifiedScopedPermission;
}

const char *diagnosisName(Diagnosis result) {
    switch (result) {
    case Diagnosis::BackendUnavailable: return "backend-unavailable";
    case Diagnosis::IncompleteOrUnknown: return "unknown-policy";
    case Diagnosis::ManagedPolicyOrInboundDisabled: return "managed-or-inbound-locked";
    case Diagnosis::PublicOrMultipleProfiles: return "public-or-multiple-profiles";
    case Diagnosis::DomainRequiresManagedNetworkPlan: return "domain-managed-profile";
    case Diagnosis::PrivateBlocksAllInbound: return "all-inbound-blocked";
    case Diagnosis::PrivateFirewallDisabledNotPermission: return "firewall-disabled-not-permission";
    case Diagnosis::PrivateNotificationsDisabled: return "interactive-prompt-unavailable";
    case Diagnosis::PrivateNeedsVerifiedScopedPermission: return "verified-scoped-permission-needed";
    }
    return "unknown-policy";
}

} // namespace opendrop::windows_firewall
