# FlClash Diagnostics for Android

This is an independent Android preview based on [FlClash](https://github.com/concord-net/FlClash/tree/3a209900f81149df978c3daa5052bc05b38975d1), licensed under GPL-3.0. It is not an official upstream build.

- Package: `io.github.wangyuhui570.flclashdiagnostics`. Install it alongside stock FlClash; stop the existing Android VPN before starting the test VPN. Import the subscription into the test app yourself. The test app does not migrate the installed FlClash configuration and does not claim its links.
- Diagnostic capture is off until explicitly started. Reproduce the problem, then share the redacted session report yourself. Use a private destination. There is no automatic report upload or HTTPS interception for diagnostics. The report can only show fields observed by the core, not decrypted HTTP status, content, or paths.
- The first installation uses a complete signed ARM64 APK. Later versions may have a delta for an exact, officially signed base. The app downloads and verifies the applicable patch, reconstructs the signed target on-device, and hands it to Android for approval. No background or silent installation; an unavailable or invalid delta does not count as an update.
- Android release signing and the update manifest signing key are distinct and kept outside the source tree. CI artifacts ending in `-unsigned.apk` are not installable releases. Review the pinned revision and checksums before offline signing with `tool/sign_android_diagnostics_apk.sh`.

This Android branch does not change the desktop release or any existing subscription. Exported reports, subscription information, signing keys, and personal traffic are never release assets.
