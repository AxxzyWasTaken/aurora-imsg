#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/build-ios}"
mkdir -p "$OUT_DIR"
OUT_BIN="$OUT_DIR/identityservicesd"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"

xcrun --sdk iphoneos clang -arch arm64 \
  -isysroot "$SDK" \
  -miphoneos-version-min=15.0 \
  -fobjc-arc \
  -framework Foundation \
  -framework Security \
  -o "$OUT_BIN" \
  "$SCRIPT_DIR/baa_signer.m"

if command -v ldid >/dev/null 2>&1; then
  ldid -S"$SCRIPT_DIR/entitlements.plist" -Icom.apple.identityservicesd "$OUT_BIN"
  echo "Built and signed iOS SEP BAA signer with ldid: $OUT_BIN"
else
  codesign -s - \
    -i com.apple.identityservicesd \
    --entitlements "$SCRIPT_DIR/entitlements.plist" \
    --force \
    "$OUT_BIN"
  echo "Built and ad-hoc signed iOS SEP BAA signer with codesign: $OUT_BIN"
fi

echo "Deploy to iOS and test:"
echo "  scp $OUT_BIN mobile@<device-ip>:/var/jb/usr/local/bin/identityservicesd"
echo "  ssh mobile@<device-ip> /var/jb/usr/local/bin/identityservicesd self-test"
