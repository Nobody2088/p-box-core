# P-BOX core release tools

This repository hosts the open-source manifest tool and public verification key for P-BOX core releases. The MIT license covers this tool only. This repository does not publish the desktop application, user configuration, or user data.

## Verify a release

Use Node.js 20 or later. Obtain the signed manifest and matching ZIP from the same stable release. Verify with an independently trusted copy of the tool and key.

```sh
node manifest.cjs verify "$ZIP" "$MANIFEST"
```

A successful verification checks the Ed25519 signature, file length and SHA-256 digest. It does not install software. Never use an untrusted replacement key.

## Maintainers

Publish only redistributable packages. Use a stable tag `vMAJOR.MINOR.PATCH` matching the enclosed version. For each target (`darwin-arm64` or `win32-x64`), name the file `P-BOX-Core-VERSION-TARGET.zip`. Sign on a trusted offline machine. Keep the private key outside the checkout.

```sh
node manifest.cjs sign "$ZIP" "$VERSION" "$TARGET" "$PRIVATE_KEY_PATH"
node manifest.cjs verify "$ZIP" "manifest-$TARGET.json"
```

Attach the ZIP and matching `manifest-TARGET.json` to the same GitHub release. Omit unsupported targets. No release means no update. A manifest signs the exact bytes of its Base64-decoded payload prefixed with the ASCII string `P-BOX-core-update-v1` followed by one zero byte. The client pins the public key independently and must reject mismatched platforms and downgrades.

Never upload private keys, account credentials, node lists, backups, machine settings or unapproved dependencies.
