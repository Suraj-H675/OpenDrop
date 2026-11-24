cmake_minimum_required(VERSION 3.20)
project(OpenDropWindowsFirewallDiagnostic LANGUAGES CXX)

# This is intentionally a stand-alone source/hosted verification target, not
# linked to the shipping WinUI 3 MSIX. No code path writes firewall policies.
add_library(opendrop-windows-firewall-decision STATIC FirewallDiagnostics.cpp)
target_compile_features(opendrop-windows-firewall-decision PUBLIC cxx_std_17)
target_include_directories(opendrop-windows-firewall-decision PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

enable_testing()
add_executable(opendrop-windows-firewall-policy-test FirewallDiagnosticsTest.cpp)
target_link_libraries(opendrop-windows-firewall-policy-test PRIVATE
    opendrop-windows-firewall-decision)
if(MSVC)
    target_compile_options(opendrop-windows-firewall-policy-test PRIVATE /UNDEBUG)
else()
    target_compile_options(opendrop-windows-firewall-policy-test PRIVATE -UNDEBUG)
endif()
add_test(NAME windows_firewall_read_only_policy_cases
         COMMAND opendrop-windows-firewall-policy-test)

# This is OFF unless a Windows SDK host explicitly asks to build a read-only
# diagnostic. Never install/run the probe as part of an OpenDrop product build.
option(OPENDROP_BUILD_WINDOWS_FIREWALL_READONLY
    "Build Win32 COM GET-only diagnostic, without integrating into the MSIX" OFF)
if(OPENDROP_BUILD_WINDOWS_FIREWALL_READONLY)
    if(NOT WIN32)
        message(FATAL_ERROR "Only a real Windows SDK can build this Win32 COM probe")
    endif()
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" OR
       NOT CMAKE_CXX_COMPILER_VERSION OR
       NOT CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION)
        message(FATAL_ERROR "D166 requires an identified MSVC compiler and Windows SDK")
    endif()
    message(STATUS "D166 MSVC compiler: ${CMAKE_CXX_COMPILER_VERSION} (${CMAKE_CXX_COMPILER})")
    message(STATUS "D166 selected Windows SDK: ${CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION}")
    add_executable(opendrop-windows-firewall-readonly WindowsFirewallReadOnly.cpp)
    target_compile_features(opendrop-windows-firewall-readonly PRIVATE cxx_std_17)
    target_link_libraries(opendrop-windows-firewall-readonly PRIVATE
        opendrop-windows-firewall-decision ole32)
endif()
