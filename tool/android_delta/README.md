# Android diagnostic delta channel

The first installation uses the full, signed diagnostic APK. The **About → Delta
update** action only queries the fixed release channel and downloads an exact-match
patch, never a replacement APK automatically. Android still asks for installation
confirmation and enforces update signing. Enable the Android one-app installation
permission only when invoking this action if the device requires it.

Generate from the same signed, single-APK arm64 files distributed to users, after
checking both package IDs, numeric version codes, and signing certificates:

```sh
python3 tool/android_delta/android_delta.py \
  --base /path/to/signed-previous.apk --target /path/to/signed-new.apk \
  --package io.github.wangyuhui570.flclashdiagnostics \
  --base-version 1 --target-version 2 \
  --signing-key /path/to/private-channel-key.pem --out /path/to/delta-output
```

Use the actual version codes. Keep the channel signing key and Android release
keystore private and separate; never add either to the repository. The pinned
channel key is the P-256 public key only. Upload the patch to the
`android-diagnostics-channel` release first, then replace its manifest. Keep
referenced patch assets while the corresponding manifest is served. Publish the
full signed target separately for new installations or skipped base versions.
A non-smaller patch is not emitted. Republishing the same APK tag with rebuilt
bytes can invalidate existing exact-base patches.

The manifest authenticates package, base and target versions, all three sizes,
all three SHA-256 values, and the patch asset name before patch download.
The patch is bounded COPY/ADD: unchanged ZIP payloads are copied from the
installed APK, changed bytes and archive metadata come from the delta. A verified
reconstruction yields the original signed target bytes, not a re-signed or
re-packed APK. Android checks the installed signer and performs the final install.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tool/android_delta -v
flutter test test/features/delta_update/delta_update_test.dart
```
