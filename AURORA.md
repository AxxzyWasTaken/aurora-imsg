# Native Apple Silicon Linux Hardware SEP BAA Support (M1–M6)

`imsg` includes a local Apple Silicon hardware Secure Enclave BAA signer (`aurora-baa-signer`) and native SEP ECDSA APNs support for Apple Silicon Macs running Linux with `/dev/sep-key`.

On any Apple Silicon Mac (M1, M2, M3, M4, M5, or M6) with `/dev/sep-key` support:

- **Zero macOS boot required** — no secondary Mac, no iPhone dongle, and no SIP/AMFI toggles.
- **Zero hardcoded hardware IDs** — `ChipID`, `ECID`, `BoardId`, and `AONSecurity` are discovered automatically at runtime from SEP DAK attestation (`oska(9, 2)`) combined with Linux Device Tree (`/sys/firmware/devicetree/base/serial-number`).
- **Zero Windows Albert FairPlay keys** — APNs push certificates (`com.apple.apsd`, ~3-year validity) and IDS BAA certificates (`com.apple.identityservicesd`, ~100-day validity) are minted directly via Apple's Humbug BAA endpoint over TLS pinned exclusively to Apple's embedded Root CA.

## Architecture

1. **`aurora-baa-signer` daemon** runs as a hardened systemd service with access to `/dev/sep-key`:
   - Creates hardware-bound P-256 ref-keys inside the Secure Enclave (private keys never leave SEP silicon).
   - Discovers hardware identity dynamically from DAK attestation and Device Tree.
   - Mints and caches 2-certificate BAA chains for both `ids` (`com.apple.identityservicesd`) and `apns` (`com.apple.apsd`) in `/var/lib/aurora-baa-signer/{ids,apns}.json` (`0700` dir, atomic `0600` files).
   - Automatically renews certificates before expiry (`< 14 days` remaining for IDS, `< 30 days` remaining for APNs).
   - Exposes a minimal newline-delimited JSON Unix socket at `/run/aurora-baa-signer/sock` (`0660`, group-accessible to `wheel` / `sudo`).
2. **`imsg` automatic integration**:
   - Auto-detects `/run/aurora-baa-signer/sock` (or `$ENCLAVE_BAA_SOCK` / `$IMSG_BAA_SOCK` / `$AURORA_BAA_SOCKET`) whenever explicit `--baa-cmd` / `--baa-url` flags are omitted.
   - `imsg enroll-push` automatically enrolls a 3-year native SEP ECDSA APNs push identity (`--sep-baa` / `--aurora-sep` forces this explicitly) and authenticates in-band over `apns-security-v3` (`0x07 Connect` with BAA presence flags, 2-cert chain, and SEP ECDSA signature).
   - `imsg register`, `imsg verify --baa-only`, `imsg setup`, and `imsg listen --auto-renew` automatically use the native SEP BAA signer with zero extra flags.

## Quick Install

```bash
./install.sh
```

The installer:
1. Verifies `/dev/sep-key` is present.
2. Builds (or installs prebuilt) `imsg` and `aurora-baa-signer` to `/usr/local/bin/`.
3. Installs and starts `systemd/aurora-baa-signer.service`.
4. Runs `aurora-baa-signer --profile ids self-test`, `aurora-baa-signer --profile apns self-test`, and `imsg verify --baa-only`.

Ensure your desktop user belongs to the socket group (`wheel` on Arch/Fedora, `sudo` on Debian/Ubuntu):

```bash
sudo usermod -aG wheel "$USER"
```

## Setup & Daily Use

Run the interactive setup wizard:

```bash
imsg setup
```

Or run each step individually:

```bash
# Check hardware discovery and BAA readiness (never prints serial or ECID)
aurora-baa-signer status
aurora-baa-signer --profile ids self-test
aurora-baa-signer --profile apns self-test
imsg verify --baa-only

# Provision ClearADI, sign in with 2FA, mint IDS auth cert
imsg provision
imsg login
imsg auth-cert

# Enroll 3-year native SEP ECDSA APNs push identity
imsg enroll-push --sep-baa

# Register device on IDS with automatic SEP BAA attestation
imsg register --handle you@example.com

# Verify full end-to-end delivery
imsg doctor
imsg verify --loopback
```

## Environment Overrides

- `ENCLAVE_BAA_SOCK` / `IMSG_BAA_SOCK` / `AURORA_BAA_SOCKET` — override Unix socket path (default `/run/aurora-baa-signer/sock`).
- `AURORA_BAA_OS_BUILD` — override `OsBuildVersion` sent to Humbug (default `24E263`).
- `AURORA_BAA_GROUP` — override socket group in `install.sh` (auto-detects `wheel` or `sudo`).

## Security Notes

- SEP private keys are generated inside the Secure Enclave and never exist in Linux RAM or on disk; `/var/lib/aurora-baa-signer/*.json` stores only opaque SEP key handles bound to this machine's key bag plus public X.509 certificates.
- `aurora-baa-signer status` reports only non-identifying model/silicon metadata (`model`, `chip_id`, `board_id`, `aon_security`) and profile readiness — serial numbers and ECIDs are never returned over RPC.
- Outbound requests to `https://humb.apple.com/humbug/baa` use `apple_root_only_agent()` with redirects disabled and TLS strictly pinned to Apple's embedded Root CA.
