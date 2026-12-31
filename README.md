# OpenDrop (working name)

OpenDrop is an **early-stage** open-source project aiming to provide a secure,
native-feeling, AirDrop-class local sharing experience. **Windows and Android
are the supported development targets.** Linux and macOS are no longer product
targets; the retained Linux code and evidence are historical engineering inputs.

**Development status:** This repository contains experimental production
foundations and native platform integration work. It is **not yet a finished
or security-audited file-sharing application**. A successfully built Android
debug APK or compiled platform component is not proof of end-to-end production
sharing. Windows x64 compilation and unsigned MSIX package structure passed
hosted CI; installation, native OS activation, Explorer runtime behavior and
end-to-end Windows sharing are still untested.

## Build and development

- [Windows x64 build and package validation](apps/windows/README.md)
- [Android sender build and emulator validation](apps/android/README.md)
- `crates/` contains shared Rust protocol, security and platform integration code.

Development notes and local evidence can be kept in the ignored
`.opendrop-private/` directory; never commit or package this directory, signing
material or credentials.

## Historical Linux desktop build (not a current product target)

On x86-64 Linux, start in a fresh checkout of this repository. You need Rust
with Cargo (CI uses Rust 1.100.0), a C/C++ toolchain, CMake 3.21 or newer,
pkg-config, Qt 6 Widgets and the libsystemd development files. On Ubuntu 24.04
the native packages are `build-essential cmake pkg-config qt6-base-dev libsystemd-dev`.

```sh
cargo install --locked --path apps/linux/receiver --root "$HOME/.local"
"$HOME/.local/bin/opendrop-linux-receiver" --help
```

This installs the experimental foreground desktop app, **not** a desktop
service or a complete sharing application. Showing help does not start discovery,
open a listener, or enroll a peer. The normal release build does not enable
the hosted test identities or simulated owner actions. To remove this
installation, run `cargo uninstall --root "$HOME/.local" opendrop-linux-receiver`.
This does not remove any files you received.

For the experimental single-file sender, open `opendrop-linux-receiver --send`
from an active local desktop session. Choose a regular local file (up to 64 MiB),
a new one-time profile folder, and a compatible receiver on the same private
Wi-Fi. The receiver must make itself visible. Compare the code on both devices;
the receiver separately accepts the file and destination. This mode does not
open or replace existing profiles or save a pairing.
It stays bound to your original active desktop; a lock or detected sleep ends
that attempt. After uncertain delivery, it may offer one receipt-only check
of the original receiver while the same window and Wi-Fi remain active.
This check never resends the file. If it can't confirm a receipt, delivery
remains unknown. This is not routerless or Android receiving support.

For the normal Android sender, see [Android build instructions](apps/android/README.md).

## Scope and compatibility

Our goal is a fast, intuitive, private local sharing experience across
Windows and Android. Automatic nearby discovery, explicit consent, verified
device trust, reliable transfers and native OS integration are goals that
must be established by real platform testing before being advertised as
working features.

**Direct interoperability with Apple's proprietary AirDrop protocol is not
a supported capability or current development target.**

## Name and attribution

**OpenDrop is a provisional working name.** This project at
[Suraj-H675/OpenDrop](https://github.com/Suraj-H675/OpenDrop)
is independent of the earlier
[SEEMOO Lab / Open Wireless Link OpenDrop](https://github.com/seemoo-lab/opendrop)
project, which is a different AirDrop-protocol implementation.
This project is not affiliated with, sponsored by or endorsed by the SEEMOO
Lab project or Apple Inc. No code from the SEEMOO GPL-licensed implementation
is claimed as part of this repository.

A final distribution name and any relevant trademark/brand conflicts must
be evaluated before public product launch. Product and third-party marks
remain the property of their respective owners.

## License

The original OpenDrop source code in this repository is licensed under the
**Apache License, Version 2.0**. See [LICENSE](LICENSE).

Third-party libraries and other external materials retain their own
licenses and required notices. Do not infer that a dependency's license is
changed by this repository's Apache-2.0 license.

The neutral Windows MSIX images included here are explicitly marked
**TEST ONLY**. They are packaging validation inputs, not approved product
branding or release assets.
