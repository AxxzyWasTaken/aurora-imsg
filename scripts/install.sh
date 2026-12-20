#!/usr/bin/env bash
set -euo pipefail

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: Rust toolchain (cargo) is required. Install from https://rustup.rs" >&2
  exit 1
fi

if ! command -v protoc >/dev/null 2>&1; then
  echo "error: protobuf compiler (protoc) is required." >&2
  echo "  macOS:  brew install protobuf" >&2
  echo "  Debian: sudo apt-get install -y protobuf-compiler" >&2
  exit 1
fi

echo "Installing imsg from https://github.com/ehmo/imsg ..."
cargo install --git https://github.com/ehmo/imsg --locked
echo "Installed: $(imsg --version)"
echo "Next step: run 'imsg setup' to configure your account."
