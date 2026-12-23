# P-BOX Core

Independent distribution maintained for [P-BOX Desktop](https://github.com/Nobody2088/p-box-desktop). Based on [SagerNet/sing-box v1.14.10](https://github.com/SagerNet/sing-box/tree/v1.14.10). This fork is not sponsored by or affiliated with SagerNet. Upstream import paths remain for source compatibility.

The source tree includes P-BOX changes to failover, health confirmation, DNS policy, routing and the local protocol module. Changes were assembled on 2026-12-22. The version tracks the upstream baseline **1.14.10**. P-BOX revision **2** is printed separately and signed in each manifest. Compare the version first and the revision second. The obsolete preview 1.0.0 used independent numbering.

Revision 2 adds a local, single-session virtual network interface bridge. The regular core runs without administrative rights. A separate temporary adapter helper built from `source/cmd/tun-agent` never consumes proxy configuration, command strings or route parameters. It opens only the fixed P-BOX adapter and forwards bounded IP packets to the regular core after peer checks. The adapter closes on session loss. The desktop app pins helper hashes and requests operating-system approval.

## Build from source

Use Go 1.26.5, bash, shasum, curl and unzip on macOS or Linux. The Windows x64 target fetches WinDivert 2.2.2 from upstream if missing and verifies the digest before compiling.

```sh
./build.sh darwin-arm64
./build.sh darwin-x64
./build.sh win32-x64
./build.sh win32-arm64
```

x64 means amd64 (64-bit x86). ARM64 Windows ships without WinDivert. Features requiring WinDivert are unavailable there.

Outputs are written to `out/TARGET`. No checkout of the desktop or Web project is required.

## Licensing and notices

The release tool and build wrapper are MIT licensed. The derivative core source under `source/` is licensed under GPL-3.0-or-later, subject to the [upstream notice and branding terms](source/LICENSE). Copyright (C) 2022 nekohasekai. The [local sing-vmess module](source/internal/sing-vmess/LICENSE) retains its license. For the embedded WinDivert component, see [license texts](source/common/windivert/assets/LICENSE.txt) and [corresponding upstream source](https://github.com/basil00/WinDivert/tree/v2.2.2). Other dependencies retain their own licenses. Releases are built from the matching source tag in this repository.

# P-BOX core release tools

The release tool and public verification key are independent from the desktop channel. This repository does not publish the desktop application, user configuration, or user data.

## Verify a release

Use Node.js 20 or later. Obtain the signed manifest and matching ZIP from the same stable release. Verify with an independently trusted copy of the tool and key.

```sh
node manifest.cjs verify "$ZIP" "$MANIFEST"
```

A successful verification checks the Ed25519 signature, file length and SHA-256 digest. It does not install software. Never use an untrusted replacement key.

## Maintainers

Publish only redistributable packages. Use tag `vMAJOR.MINOR.PATCH` for revision 1 and `vMAJOR.MINOR.PATCH-pbox.REVISION` for later revisions. For each target (`darwin-arm64`, `darwin-x64`, `win32-x64`, `win32-arm64`), name the file `P-BOX-Core-VERSION-TARGET.zip`. Sign on a trusted offline machine. Keep the private key outside the checkout.

```sh
node manifest.cjs sign "$ZIP" "$VERSION" "$TARGET" "$PRIVATE_KEY_PATH"
node manifest.cjs verify "$ZIP" "manifest-$TARGET.json"
```

Attach the ZIP and matching `manifest-TARGET.json` to the same GitHub release. Omit unsupported targets. No release means no update. A manifest signs the exact bytes of its Base64-decoded payload prefixed with the ASCII string `P-BOX-core-update-v1` followed by one zero byte. The client pins the public key independently and must reject mismatched platforms and downgrades.

Never upload private keys, account credentials, node lists, backups, machine settings or unapproved dependencies.

The build also produces `out/TARGET/tun-agent.bin`. Attach the Darwin arm64 and Windows x64 helpers as `P-BOX-Tun-TARGET.bin` separately, never inside core-update ZIPs. Version 1.14.10 revision 2 is paired with Desktop 0.0.4. On older clients update the desktop app first.
