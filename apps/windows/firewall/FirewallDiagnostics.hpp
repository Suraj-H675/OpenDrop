#pragma once

#include <array>
#include <cstdint>
#include <optional>

namespace opendrop::windows_firewall {

// Source-only Win32 diagnostic foundation, intentionally NOT coupled to
// GuestAdmission or Windows application startup. Observing an OS policy
// never constitutes a network permission, trusted peer or Offer approval.
constexpr std::uint32_t Domain = 0x1;
constexpr std::uint32_t Private = 0x2;
constexpr std::uint32_t Public = 0x4;
constexpr std::uint32_t KnownProfiles = Domain | Private | Public;

struct ProfileState {
    std::optional<bool> enabled;
    std::optional<bool> blockAllInbound;
    std::optional<bool> notificationsDisabled;
};

struct Snapshot {
    bool backendAvailable = false;
    std::uint32_t activeProfiles = 0;
    // Microsoft NET_FW_MODIFY_STATE: OK=0, GP_OVERRIDE=1, INBOUND_BLOCKED=2.
    // An unreadable / S_FALSE result remains unknown.
    std::optional<int> localPolicyModifyState;
    // Domain, Private, Public; getters are performed separately per profile.
    std::array<ProfileState, 3> profiles{};
};

enum class Diagnosis {
    BackendUnavailable,
    IncompleteOrUnknown,
    ManagedPolicyOrInboundDisabled,
    PublicOrMultipleProfiles,
    DomainRequiresManagedNetworkPlan,
    PrivateBlocksAllInbound,
    PrivateFirewallDisabledNotPermission,
    PrivateNotificationsDisabled,
    PrivateNeedsVerifiedScopedPermission,
};

// Conservative product guidance only. This function NEVER grants admission
// or suggests adding/deleting a Windows firewall rule.
std::optional<bool> decodeComBoolean(std::int32_t hresult,
                                     std::int16_t variantBool);
Diagnosis diagnose(const Snapshot &snapshot);
const char *diagnosisName(Diagnosis outcome);

} // namespace opendrop::windows_firewall
