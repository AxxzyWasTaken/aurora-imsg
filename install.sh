#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="${PREFIX}/bin"
SERVICE_DST="/etc/systemd/system/aurora-baa-signer.service"
SOCKET_PATH="${ENCLAVE_BAA_SOCK:-${IMSG_BAA_SOCK:-${AURORA_BAA_SOCKET:-/run/aurora-baa-signer/sock}}}"

die() {
    echo "error: $*" >&2
    exit 1
}

info() {
    echo "==> $*"
}

if [[ ! -e /dev/sep-key ]]; then
    die "/dev/sep-key not found. This installer requires an Apple Silicon Mac running a Linux kernel with apple-sep key support."
fi

# Choose socket group: wheel (Arch/Fedora) -> sudo (Debian/Ubuntu) -> primary group of invoking user.
SOCKET_GROUP="${AURORA_BAA_GROUP:-}"
if [[ -z "${SOCKET_GROUP}" ]]; then
    if getent group wheel >/dev/null 2>&1; then
        SOCKET_GROUP="wheel"
    elif getent group sudo >/dev/null 2>&1; then
        SOCKET_GROUP="sudo"
    else
        SOCKET_GROUP="$(id -gn "${SUDO_USER:-$USER}")"
    fi
fi

# Locate prebuilt binaries or build from source.
IMSG_BIN=""
SIGNER_BIN=""
for cand_dir in "${SCRIPT_DIR}/bin" "${CARGO_TARGET_DIR:-${SCRIPT_DIR}/target}/release" "${SCRIPT_DIR}/target/release"; do
    if [[ -x "${cand_dir}/imsg" && -x "${cand_dir}/aurora-baa-signer" ]]; then
        IMSG_BIN="${cand_dir}/imsg"
        SIGNER_BIN="${cand_dir}/aurora-baa-signer"
        break
    fi
done

if [[ -z "${IMSG_BIN}" ]]; then
    command -v cargo >/dev/null 2>&1 || die "cargo not found and no prebuilt binaries present; install Rust 1.88+ and protoc"
    command -v protoc >/dev/null 2>&1 || die "protoc not found; install protobuf-compiler / protobuf"
    info "Building imsg and aurora-baa-signer (release)..."
    (cd "${SCRIPT_DIR}" && cargo build --release --bins)
    BUILD_DIR="${CARGO_TARGET_DIR:-${SCRIPT_DIR}/target}/release"
    IMSG_BIN="${BUILD_DIR}/imsg"
    SIGNER_BIN="${BUILD_DIR}/aurora-baa-signer"
fi

[[ -x "${IMSG_BIN}" ]] || die "imsg binary not found at ${IMSG_BIN}"
[[ -x "${SIGNER_BIN}" ]] || die "aurora-baa-signer binary not found at ${SIGNER_BIN}"

SUDO=""
if [[ "${EUID}" -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || die "run as root or install sudo"
    SUDO="sudo"
fi

info "Installing binaries to ${BIN_DIR}..."
${SUDO} install -d -m 0755 "${BIN_DIR}" "${PREFIX}/share/doc/imsg"
${SUDO} install -m 0755 "${IMSG_BIN}" "${BIN_DIR}/imsg"
${SUDO} install -m 0755 "${SIGNER_BIN}" "${BIN_DIR}/aurora-baa-signer"
${SUDO} install -m 0644 "${SCRIPT_DIR}/AURORA.md" "${PREFIX}/share/doc/imsg/AURORA.md"

[[ "${SOCKET_GROUP}" =~ ^[a-zA-Z0-9._-]+$ ]] || die "invalid SOCKET_GROUP: ${SOCKET_GROUP}"

info "Installing systemd unit (${SERVICE_DST}, socket group=${SOCKET_GROUP})..."
TMP_UNIT="$(mktemp)"
trap 'rm -f "${TMP_UNIT}"' EXIT
python3 -c '
import sys
src, dst, bin_dir, sock_path, group, doc_path = sys.argv[1:7]
text = open(src, "r", encoding="utf-8").read()
text = text.replace("/usr/local/bin/aurora-baa-signer", f"{bin_dir}/aurora-baa-signer")
text = text.replace("--socket /run/aurora-baa-signer/sock", f"--socket {sock_path}")
text = text.replace("--group wheel", f"--group {group}")
text = text.replace("file:///usr/local/share/doc/imsg/AURORA.md", f"file://{doc_path}")
open(dst, "w", encoding="utf-8").write(text)
' "${SCRIPT_DIR}/systemd/aurora-baa-signer.service" "${TMP_UNIT}" "${BIN_DIR}" "${SOCKET_PATH}" "${SOCKET_GROUP}" "${PREFIX}/share/doc/imsg/AURORA.md"
${SUDO} install -m 0644 "${TMP_UNIT}" "${SERVICE_DST}"
${SUDO} install -d -m 0700 /var/lib/aurora-baa-signer

info "Enabling and starting aurora-baa-signer.service..."
${SUDO} systemctl daemon-reload
${SUDO} systemctl enable --now aurora-baa-signer.service

# Wait up to 10s for the Unix socket to appear.
for _ in $(seq 1 20); do
    if [[ -S "${SOCKET_PATH}" ]]; then
        break
    fi
    sleep 0.5
done
[[ -S "${SOCKET_PATH}" ]] || die "aurora-baa-signer socket did not appear at ${SOCKET_PATH} (check: journalctl -u aurora-baa-signer)"

info "Running SEP BAA self-tests (IDS and APNs profiles)..."
RUN_AS_USER=""
if [[ "${EUID}" -ne 0 ]] && ! id -nG | tr ' ' '\n' | grep -qx "${SOCKET_GROUP}"; then
    info "Note: current user is not in group '${SOCKET_GROUP}'; add with: sudo usermod -aG ${SOCKET_GROUP} \$USER"
    RUN_AS_USER="${SUDO}"
fi

${RUN_AS_USER} "${BIN_DIR}/aurora-baa-signer" --profile ids self-test
${RUN_AS_USER} "${BIN_DIR}/aurora-baa-signer" --profile apns self-test
${RUN_AS_USER} "${BIN_DIR}/imsg" verify --baa-only

info "Installation complete!"
echo "Next steps:"
echo "  1) Ensure your user is in group '${SOCKET_GROUP}' (re-login if just added)."
echo "  2) Run: imsg setup"
echo "  3) Verify live messaging: imsg doctor && imsg verify --loopback"
