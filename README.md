# Enclave (`enclave-imsg`)

[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange?style=flat-square)](https://www.rust-lang.org/)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-blue?style=flat-square)](LICENSE)
[![Platform: Apple Silicon Linux (M1–M6)](https://img.shields.io/badge/platform-Apple%20Silicon%20Linux%20(M1%E2%80%93M6)-10b981?style=flat-square)](#quick-start)

**Enclave (`enclave-imsg`)** — pure-Rust iMessage protocol library & `imsg` CLI for Apple Silicon Linux (and any Linux host with a remote BAA signer). Fork of [`ehmo/imsg`](https://github.com/ehmo/imsg) (by [@synopsi](https://x.com/synopsi)) that talks directly to your Mac's Secure Enclave over Linux `/dev/sep-key`, so iMessage works out of the box with **no macOS boot, no VM, no iPhone dongle, no SIP toggle, and no relay server**.

Independent community project. Not affiliated with Apple Inc. or Aurora Silicon.

## How It Works

1. **Hardware attestation (`/dev/sep-key`):** The local Apple Silicon hardware SEP BAA signer (`aurora-baa-signer`) generates hardware-bound P-256 keys inside your Mac's Secure Enclave (private keys never leave SEP silicon) and reads your Mac's silicon identity (`ChipID`, `BoardId`, `ECID`, `AONSecurity`, Device Tree serial) dynamically at runtime.
2. **Direct Apple BAA minting (`humb.apple.com`):** Using your SEP's factory-signed attestation, `aurora-baa-signer` mints real Apple-signed Basic Attestation Architecture (BAA) chains for both **APNs** (~3-year validity) and **IDS** (~100-day validity), caching and auto-renewing them locally.
3. **Pure-Rust iMessage stack (`imsg`):** `imsg` talks to the local hardware SEP BAA signer over a Unix socket (`/run/aurora-baa-signer/sock`) to authenticate directly with Apple's `apns-security-v3` courier and register `com.apple.madrid` with PQ3/Tetra end-to-end encryption.

## How It Differs from Upstream `ehmo/imsg`

| Area | Upstream `ehmo/imsg` | `enclave-imsg` |
| --- | --- | --- |
| **IDS BAA signing** | Requires a separate jailbroken iOS device or SIP-disabled macOS helper (`--baa-url` / `--baa-cmd`) | Built-in local Apple Silicon hardware SEP BAA signer (`aurora-baa-signer`) talking natively to Linux `/dev/sep-key` on Apple Silicon **M1–M6** (auto-detected) |
| **APNs push identity** | Legacy Albert RSA cert / FairPlay key enrollment | Native 3-year **SEP ECDSA BAA** APNs identity using `apns-security-v3` + in-band `0x07 Connect` (`0x5000` BAA presence) |
| **AuthKit / GSA login** | Generic headers; can fail with `ec=-29004` environment mismatch | Sends your Mac's real Device Tree serial (`X-Apple-I-SRL-NO`), updated AuthKit headers, and automatic reprovision retry on `-29004` |
| **Setup** | Multi-step manual BAA helper + `imsg setup` | Single `./install.sh` (installs binaries + systemd service) followed by `imsg setup` (Desktop UI via [Enclave](https://github.com/AxxzyWasTaken/enclave-messages) or Terminal CLI) |

See [AURORA.md](AURORA.md) for local hardware SEP BAA architecture details, systemd hardening, and environment overrides.

---

[Quick Start](#quick-start) · [Example Session](#example-session) · [Cookbook](#protocol-cookbook-docs) · [CLI Reference](#cli-command-reference) · [License](#license)

![imsg Protocol Stack](media/architecture.svg)

## Quick Start

### Apple Silicon Linux (M1–M6)

Requires Rust (`1.88+`), `protoc`, and a kernel exposing `/dev/sep-key`:

```bash
git clone https://github.com/AxxzyWasTaken/enclave-imsg.git
cd enclave-imsg
./install.sh
imsg setup
```

`./install.sh` builds and installs `imsg` and `aurora-baa-signer` to `/usr/local/bin/`, enables `aurora-baa-signer.service`, and runs self-tests before you sign in.

### Install with Cargo

```bash
cargo install --git https://github.com/AxxzyWasTaken/enclave-imsg --locked
```

### Guided Setup

Run the setup wizard to provision Anisette, sign in with 2FA, mint certificates, enroll APNs, and register your device:

```bash
imsg setup
```

Check certificate validity, setup status, and live routing reachability at any time:

```bash
imsg doctor
imsg verify --loopback
```

Send your first iMessage:

```bash
imsg query friend@example.com
imsg send friend@example.com "Hello from imsg" --wait 5
imsg send friend@example.com --bold --text-effect explode "Rich text works" --wait 5
imsg send-file friend@example.com photo.png --caption "Attachment test" --wait 5
imsg listen --download-attachments ./downloads
```

State files (`0600`) live in `$IMSG_STATE_DIR` when set, otherwise an existing `~/.imsg-state`, otherwise `$XDG_DATA_HOME/imsg` (default `~/.local/share/imsg`).

## Example Session

```text
$ imsg doctor
imsg doctor — state dir: ~/.local/share/imsg
  [OK] ADI / Anisette       provisioned
  [OK] GrandSlam / MME      signed in (dsid=10000000001)
  [OK] IDS auth cert        valid for 89d
  [OK] APNs push identity   valid for 1094d, token=32B
  [OK] IDS Madrid cert      valid for 44d (PQ3/Tetra enabled)
  [OK] Default handle       mailto:alice@example.com
All checks passed.

$ imsg send bob@example.com "Hello over PQ3" --retry-5032 --wait 5
sent guid=11111111-2222-4333-8444-555555555555 group_id=AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE
[confirm] uuid=Some("11111111-2222-4333-8444-555555555555") status=0
[delivered] uuid=Some("11111111-2222-4333-8444-555555555555") from=Some("mailto:bob@example.com")

$ imsg send-file bob@example.com photo.png --caption "MMCS test" --verify-download --wait 5
sent attachment guid=22222222-3333-4444-8555-666666666666 file=photo.png (7850 bytes)
[mmcs-verify] c=151 + MMCS download round-trip OK: 7850 bytes, sha256=e3b0c442...
[confirm] uuid=Some("22222222-3333-4444-8555-666666666666") status=0
[delivered] uuid=Some("22222222-3333-4444-8555-666666666666") from=Some("mailto:bob@example.com")
```

## Hardware Trust Requirement

> [!IMPORTANT]
> Only one step requires Apple hardware: **one-time Secure Enclave BAA signing during `id-register`** (roughly once every 90 days). Once `ids_cert.der` is issued, all daily operations run in pure Rust on Linux, macOS, or BSD.

- **Supported Apple hardware:** A spare jailbroken iPhone/iPad dongle (`scripts/baa-signer/build-ios.sh`, recommended so every Mac stays 100% stock SIP-enabled), a dedicated Apple Silicon/T2 Mac mini with SIP/AMFI disabled (`scripts/baa-signer/build-macos.sh`), or a 5-minute temporary SIP toggle once every ~90 days. Stock macOS with SIP + AMFI always enabled blocks `DeviceIdentity.framework` (`Code=-25`); do not disable SIP permanently on an everyday Mac.
- **No dedicated or unregistered Mac needed:** `imsg` registers as a separate independent device on your Apple ID and never touches `Messages.app` or macOS `identityservicesd`.
- **Fail-closed verification:** `imsg register` checks live `id-query` immediately after registration and fails if Apple did not publish your exact push token. Run `imsg verify --loopback` at any time to test registration, delivery, and renewal independently.
- **Account safety and recovery:** Activate new Apple IDs on a real Apple device first, and use a spare account for testing. If Apple blocks an account (`6005`/`6009`) and genuine devices fail iMessage activation, stop retrying and request manual reinstatement at [apple.co/IMFT-mac](https://apple.co/IMFT-mac).

Read [docs/13-setup-and-baa-helper-guide.md](docs/13-setup-and-baa-helper-guide.md) and [scripts/baa-signer/README.md](scripts/baa-signer/README.md) for full instructions.

## Protocol Cookbook (`docs/`)

Each section documents one Apple service with binary locations, symbols, annotated disassembly, wire formats, and crypto formulas. Follow them in order to reimplement the full stack.

| Section | Topic |
| --- | --- |
| [01-architecture-overview.md](docs/01-architecture-overview.md) | End-to-end trust chain, local daemons, Apple Root CA pinning |
| [02-adi-and-anisette.md](docs/02-adi-and-anisette.md) | ClearADI machine provisioning (`spim`/`cpim`/`ptm`/`tk`) and OTP |
| [03-nac-absinthe.md](docs/03-nac-absinthe.md) | NAC / Absinthe v5 (517 B) and v7 (597 B) validation data |
| [04-grandslam-srp-and-2fa.md](docs/04-grandslam-srp-and-2fa.md) | GrandSlam RFC 5054 SRP-6a (`s2k`/`s2k_fo`), `spd`, 2FA, `apptokens` |
| [05-mme-delegates-and-tokens.md](docs/05-mme-delegates-and-tokens.md) | MobileMe delegate tokens (`com.apple.private.ids`, `com.apple.mobileme`) |
| [06-ids-registration-and-baa.md](docs/06-ids-registration-and-baa.md) | IDS server bag, RSA-2048 CSR, `authenticateDS`, BAA headers, `id-register` |
| [07-apns-courier-transport.md](docs/07-apns-courier-transport.md) | Albert activation, RSA-1024 mTLS, `apns-pack-v1` packet framing |
| [08-message-crypto-ngm-and-pq3.md](docs/08-message-crypto-ngm-and-pq3.md) | Legacy Pair, NGM-EC, and PQ3 / Tetra (ML-KEM-1024 + ML-KEM-768) |
| [09-imessage-wire-and-features.md](docs/09-imessage-wire-and-features.md) | Madrid commands (`c=96`..`c=255`), rich text, tapbacks, edits, groups, balloons |
| [10-mmcs-attachments.md](docs/10-mmcs-attachments.md) | MMCS V1/V2 encrypted attachment upload (`c=150`) and download (`c=151`) |
| [11-cloudkit-messages-and-pcs.md](docs/11-cloudkit-messages-and-pcs.md) | CloudKit protobufs, 3-level PCS unwrap, CKKS, Escrow SRP, Photos |
| [12-key-transparency-sender-key-and-ecosystem.md](docs/12-key-transparency-sender-key-and-ecosystem.md) | Key Transparency ECVRF/Merkle, SenderKey, StatusKit, `LocalStore` |
| [13-setup-and-baa-helper-guide.md](docs/13-setup-and-baa-helper-guide.md) | Beginner install, Mac/iOS BAA signer, `imsg setup`, `imsg verify` |
| [14-phone-number-registration.md](docs/14-phone-number-registration.md) | Phone number (`tel:`) silent-SMS `REG-REQ`/`REG-RESP`, `id-authenticate-P`, re-auth |

## Repository Structure

| Directory | Contents |
| --- | --- |
| `src/` | Pure-Rust protocol library and `imsg` CLI binary |
| `docs/` | Step-by-step protocol cookbook (`01` through `14`) |
| `proto/` | CloudKit and MMCS protobuf definitions |
| `examples/` | Runnable Rust library usage examples (`send_message.rs`) |
| `tests/` | Offline unit and integration test suite |
| `scripts/` | Install helper and universal macOS/iOS SEP BAA signer (`scripts/baa-signer/`) |
| `Formula/` | Homebrew formula (`imsg.rb`) |
| `media/` | Protocol architecture SVGs and GitHub social preview banner (`social-preview.png`) |

## CLI Command Reference

| Command | Purpose |
| --- | --- |
| `imsg setup` | Run the guided 6-step setup wizard |
| `imsg doctor` | Verify local certificates, keys, tokens, and default handle |
| `imsg verify [--baa-only] [--loopback]` | Live-verify BAA signer, IDS reachability, and loopback delivery |
| `imsg provision` | Run one-time ClearADI machine provisioning |
| `imsg login` / `imsg twofa <code>` | Authenticate Apple ID via GrandSlam SRP + 2FA |
| `imsg auth-cert` | Mint RSA-2048 IDS auth certificate (`authenticateDS`) |
| `imsg import-push <cert> <key> --connect` | Import an Apple Push Services cert/key and fetch 32-byte push token |
| `imsg enroll-push` | Enroll APNs push cert via Albert (requires FairPlay activation env vars) |
| `imsg register` | Register handle and PQ3/NGM keys with IDS (`id-register`) |
| `imsg handles` | List confirmed and candidate handles on the account |
| `imsg query <handle>` | Resolve peer devices, tokens, and PQ3/feature capabilities |
| `imsg send <handle> [opts] <text>` | Send plain text, rich text, effects, replies, or link previews |
| `imsg send-file <handle> <path>` | Encrypt and upload attachment via MMCS and send over PQ3 |
| `imsg react` / `receipt` / `edit` / `unsend` / `typing` | Tapbacks, receipts, edits, retractions, and typing indicators |
| `imsg group-rename` / `group-participants` / `group-photo` | Manage group chats (`c=190`) |
| `imsg listen` | Run persistent APNs courier daemon and update `LocalStore` |
| `imsg chats` / `history <chat_id>` | Inspect local conversations and messages |
| `imsg zones` / `read` / `poll` / `attachment` / `photos` | Read Messages in iCloud and iCloud Photos via CloudKit + PCS |

## Building and Testing

```bash
cargo test
cargo check --all-targets
cargo check --lib --no-default-features --features adi-wasm
```

## Automation Integration

See [AGENTS.md](AGENTS.md) for instructions on integrating `imsg` into automated pipelines and downstream toolchains.

## Protocol Scope and Capabilities

`imsg` implements Apple's iMessage stack in pure Rust from macOS system frameworks and Apple wire protocols (`proto/apple_cloudkit.proto`, `proto/apple_mmcs.proto`, and Apple Escrow Service Root CA certificates extracted from macOS). See [NOTICE](NOTICE) for details on the embedded certificates and offline ADI/NAC constant tables (`src/nacclean/*.bin`).

| Layer | Implemented in `imsg` |
| --- | --- |
| **Form Factor** | Standalone Rust CLI (`imsg`), Rust library crate, `adi-wasm` build target, and 14-chapter protocol cookbook |
| **Anisette / ClearADI & NAC** | Pure-Rust and WASM ClearADI provisioning/OTP, NAC v5 (517 B), and strict NAC v7 (597 B, `src/nac_v7.rs`) |
| **APNs & IDS Registration** | Packed `apns-pack-v1` courier, 2026 SEP BAA/UCRT signing (`baa-*` + `x-apple-baa-*`), universal Mac/iOS `baa_signer`, fail-closed `id-query` verification |
| **E2E Encryption** | Legacy Pair (`pair`), NGM-EC (`pair-ec`), and PQ3 / Tetra (`pair-tetra`: ML-KEM-1024 AKE + ML-KEM-768 ratchet) |
| **Key Transparency (CKV)** | RFC 9381 `ECVRF-ED25519-SHA512-Elligator2` (suite `0x04`), RFC 6962 proofs, 256-bit sparse map, PQ3 gossip |
| **CloudKit, PCS, CKKS & Escrow** | CloudKit sync, 3-level PCS unwrap, `PCSKeyEnvelopeDecrypt`, `CkcodeRecordTransport`, CKKS, Escrow, Octagon, Messages in iCloud, and iCloud Photos |
| **Group `SenderKey` & `StatusKit`** | Standalone `IDSGroupEncryptionKeyMaterial` ratchet and `SKStatusPayload` codecs |
| **iMessage Features** | Text, replies, edits, unsends, tapbacks, sticker tapbacks (`2007`/`3007`), iOS 18 `TextEffect` (`1..=12`), group management (`c=190`), balloons, and MMCS V2 attachments |
| **Phone Number (`tel:`) Reg** | `REG-REQ`/`REG-RESP` v3 codec, `SmsGateway` trait, and `id-authenticate-P` protocol spec |
| **Protocol Documentation** | 14-chapter cookbook (`docs/`) with ARM64/x86-64 disassembly and wire schemas |

## Acknowledgments

`imsg` uses or builds on the following third-party work:

- **[open-madrid](https://github.com/fenleon/open-madrid)** (Apache-2.0): De-obfuscated ClearADI provisioning/OTP algorithms, direct NAC v5 signing logic, and precomputed constant lookup tables (`src/nacclean/*.bin`, `src/adi_*_direct.rs`, `src/nac*_direct.rs`).
- **[MITNC-1.0](https://github.com/the-shop/mitnc)**: License text used in [LICENSE](LICENSE).
- **Rust crate dependencies:** [RustCrypto](https://github.com/RustCrypto) (`ml-kem`, `aes`, `aes-gcm`, `aes-siv`, `cbc`, `sha2`, `sha1`, `hmac`, `pbkdf2`, `zeroize`), [`ring`](https://github.com/briansmith/ring), [`rustls`](https://github.com/rustls/rustls), [`ureq`](https://github.com/algesten/ureq), [`prost`](https://github.com/tokio-rs/prost), [`plist`](https://github.com/ebarnard/rust-plist), [`serde`](https://github.com/serde-rs/serde), [`flate2`](https://github.com/rust-lang/flate2-rs), [`num-bigint`](https://github.com/rust-num/num-bigint), and [`wasm-bindgen`](https://github.com/rustwasm/wasm-bindgen).

See [NOTICE](NOTICE) for file-level attribution and certificate provenance.

## FAQ

**Can `imsg` run on Linux without a Mac?**
Yes. Only one step needs Apple hardware: signing the `id-register` request with an Apple Secure Enclave roughly once every 90 days. After Apple issues `ids_cert.der`, all sending, receiving, MMCS transfers, and CloudKit sync run in pure Rust on Linux, macOS, or BSD.

**Does `imsg` touch or break `Messages.app`?**
No. `imsg` registers as an independent device on your Apple ID and never reads or modifies `Messages.app` or macOS `identityservicesd`.

**Does `imsg` support phone numbers (`tel:`) or RCS?**
`imsg` sends to and receives from both `mailto:` and `tel:` iMessage handles. Registering a SIM phone number directly requires carrier silent-SMS (`REG-REQ`/`REG-RESP`, documented in [Chapter 14](docs/14-phone-number-registration.md)). Carrier SMS/RCS fallback is out of scope.

**Can Apple block a test account during setup?**
Yes. Activate new Apple IDs on a real Apple device first, register over a residential IP, and test on a spare account. If Apple blocks activation (`6005`/`6009`), stop retrying and request reinstatement at [apple.co/IMFT-mac](https://apple.co/IMFT-mac).

**Why are pull requests closed and why MITNC-1.0?**
See [CONTRIBUTING.md](CONTRIBUTING.md) for the issue-only workflow and [LICENSE](LICENSE) for full license terms.

## Contributing

Pull requests are not accepted and will be closed. Open an issue for ideas, bug reports, or comments. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

`Enclave` (`enclave-imsg`) is an independent community project and is not affiliated with, endorsed by, or sponsored by Apple Inc. or Aurora Silicon. Apple, iMessage, APNs, iCloud, Mac, iPhone, and iPad are trademarks of Apple Inc. Use `imsg` only with Apple accounts and devices you own or are authorized to test.

## License

Licensed under the **MIT + NO CLAUDE License (MITNC-1.0)**. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full terms.
