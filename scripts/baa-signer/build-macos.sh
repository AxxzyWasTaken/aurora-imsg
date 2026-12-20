#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/build-macos}"
mkdir -p "$OUT_DIR"
OUT_BIN="$OUT_DIR/identityservicesd"

clang -fobjc-arc \
  -framework Foundation \
  -framework Security \
  -o "$OUT_BIN" \
  "$SCRIPT_DIR/baa_signer.m"

codesign -s - \
  -i com.apple.identityservicesd \
  --entitlements "$SCRIPT_DIR/entitlements.plist" \
  --force \
  "$OUT_BIN"

echo "Built macOS SEP BAA signer: $OUT_BIN"
echo "Test it on a Mac with SIP + AMFI disabled:"
echo "  $OUT_BIN self-test"
