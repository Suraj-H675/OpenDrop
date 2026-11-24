// D166 NON-SHIPPING Windows SDK investigation.
//
// This stand-alone diagnostic is NOT referenced by OpenDrop.Windows.csproj,
// Package.appxmanifest, a Windows service or an installer. It only calls
// INetFwPolicy2 GET methods. No rule enumeration, put_*, Add/Remove,
// elevation, profile mutation or inbound listener is performed.
//
// Hosted Windows SDK compilation is D166-only; Windows 11 execution is not authorized.
#ifndef _WIN32
#error "The Win32 read-only firewall diagnostic requires a Windows SDK"
#endif

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <netfw.h>

#include "FirewallDiagnostics.hpp"

#include <cstdint>
#include <iostream>

using opendrop::windows_firewall::Snapshot;

namespace {
static_assert(sizeof(HRESULT) == sizeof(std::int32_t));
static_assert(sizeof(VARIANT_BOOL) == sizeof(std::int16_t));
static_assert(S_OK == 0 && VARIANT_TRUE == -1 && VARIANT_FALSE == 0);

constexpr NET_FW_PROFILE_TYPE2 Profiles[] = {
    NET_FW_PROFILE2_DOMAIN,
    NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC,
};

template <typename Getter>
std::optional<bool> readBoolean(Getter getter) {
    // An unwritten output must remain unknown even if the getter returns S_OK.
    VARIANT_BOOL value = 1;
    const HRESULT result = getter(&value);
    return opendrop::windows_firewall::decodeComBoolean(
        static_cast<std::int32_t>(result), static_cast<std::int16_t>(value));
}

Snapshot readPolicyWithoutMutation() {
    Snapshot snapshot;

    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(init)) return snapshot;

    INetFwPolicy2 *policy = nullptr;
    const HRESULT opened = CoCreateInstance(
        __uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
        __uuidof(INetFwPolicy2), reinterpret_cast<void **>(&policy));
    if (opened != S_OK || !policy) {
        if (policy) policy->Release();
        CoUninitialize();
        return snapshot;
    }

    long active = 0;
    if (policy->get_CurrentProfileTypes(&active) == S_OK) {
        snapshot.backendAvailable = true;
        snapshot.activeProfiles = static_cast<std::uint32_t>(active);

        NET_FW_MODIFY_STATE localState{};
        if (policy->get_LocalPolicyModifyState(&localState) == S_OK) {
            snapshot.localPolicyModifyState = static_cast<int>(localState);
        }
        for (int i = 0; i < 3; ++i) {
            if ((snapshot.activeProfiles &
                 static_cast<std::uint32_t>(Profiles[i])) == 0) continue;
            const auto type = Profiles[i];
            auto &record = snapshot.profiles[i];
            record.enabled = readBoolean([&](VARIANT_BOOL *value) {
                return policy->get_FirewallEnabled(type, value);
            });
            record.blockAllInbound = readBoolean([&](VARIANT_BOOL *value) {
                return policy->get_BlockAllInboundTraffic(type, value);
            });
            record.notificationsDisabled = readBoolean([&](VARIANT_BOOL *value) {
                return policy->get_NotificationsDisabled(type, value);
            });
        }
    }
    policy->Release();
    CoUninitialize();
    return snapshot;
}
} // namespace

int main() {
    // No SSID, interface identifier, MAC, IP, admin policies or installed
    // firewall rule names are collected or emitted.
    const auto snapshot = readPolicyWithoutMutation();
    const auto outcome = opendrop::windows_firewall::diagnose(snapshot);
    std::cout << "OpenDrop Windows read-only firewall diagnostic: "
              << opendrop::windows_firewall::diagnosisName(outcome) << '\n';
    std::cout << "This report grants no permission and proves no device reachability.\n";
    return 0;
}
