#!/usr/bin/env bash
# Sign the reviewed CI output offline. No private signing material belongs in Git.
set -euo pipefail
umask 077
if [[ $# -ne 2 ]]; then echo "usage: $0 unsigned.apk signed.apk" >&2; exit 2; fi
: "${ANDROID_BUILD_TOOLS:?directory containing zipalign and apksigner}"
: "${DIAGNOSTICS_APK_KEYSTORE:?private PKCS#12 file}"
: "${DIAGNOSTICS_APK_PASSWORD_FILE:?private password file}"
: "${JAVA_HOME:?JDK used by apksigner}"
export PATH="$JAVA_HOME/bin:$PATH"
input=$1
output=$2
[[ -s "$input" && ! -e "$output" ]]
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
"$ANDROID_BUILD_TOOLS/zipalign" -P 16 -f 4 "$input" "$dir/aligned.apk"
"$ANDROID_BUILD_TOOLS/apksigner" sign \
  --ks "$DIAGNOSTICS_APK_KEYSTORE" --ks-type PKCS12 --ks-key-alias android-diagnostics \
  --ks-pass "file:$DIAGNOSTICS_APK_PASSWORD_FILE" --key-pass "file:$DIAGNOSTICS_APK_PASSWORD_FILE" \
  --out "$dir/signed.apk" "$dir/aligned.apk"
"$ANDROID_BUILD_TOOLS/apksigner" verify --print-certs "$dir/signed.apk"
"$ANDROID_BUILD_TOOLS/zipalign" -c -P 16 4 "$dir/signed.apk"
"$ANDROID_BUILD_TOOLS/aapt" dump badging "$dir/signed.apk" > "$dir/app.txt"
grep -q "^package: name='io.github.wangyuhui570.flclashdiagnostics'" "$dir/app.txt"
grep -q "^native-code: 'arm64-v8a'" "$dir/app.txt"
grep -E '^package:|^native-code:' "$dir/app.txt"
mv "$dir/signed.apk" "$output"
