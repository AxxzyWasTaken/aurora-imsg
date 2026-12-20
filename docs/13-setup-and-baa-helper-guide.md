[<- Prev: 12. KT, SenderKey, and Ecosystem](12-key-transparency-sender-key-and-ecosystem.md) · [Cookbook Index](README.md) · [Next: 14. Phone Number Registration ->](14-phone-number-registration.md)

# 13. Setup, Hardware Attestation (Mac or iOS), and Verification

This guide walks through installing `imsg`, running the SEP BAA signer on **any supported genuine Apple device** (Mac mini, MacBook, Mac Studio, iPhone, or iPad), and independently verifying registration, incoming delivery, and renewal.

> [!CAUTION]
> **Do not disable SIP/AMFI permanently on your everyday Mac.**
> Stock macOS blocks third-party binaries from calling `DeviceIdentityIssueClientCertificateWithCompletion` (`Code=-25`, requires private entitlement `com.apple.private.deviceidentity.client`). With AMFI enabled, the kernel kills non-Apple binaries carrying `com.apple.private.*` entitlements.

## Choosing Your Signer Hardware

Pick the option that fits your security posture:

| Option | Everyday Mac SIP | Unattended ~90-Day Renewal | Best For |
| --- | :---: | :---: | --- |
| **1. Spare jailbroken iPhone/iPad dongle** (e.g., used iPhone 7/8/X on palera1n, ~$40–$80) | **100% ON** | **Yes** (SSH/HTTP) | Recommended: keeps every Mac untouched; sits on LAN purely for ~90-day signing |
| **2. Dedicated lab Mac mini** (SIP/AMFI off only on the isolated Mac) | **100% ON** | **Yes** (SSH/HTTP) | Teams that already run a dedicated Apple Silicon or T2 lab Mac |
| **3. Temporary SIP toggle on an existing Mac** (disable 5 min -> `imsg register` -> re-enable SIP) | **100% ON** (between renewals) | **No** (manual every ~90 days) | Zero extra hardware if you do not need unattended renewal |
| **4. Stock Mac with SIP + AMFI always ON** | **100% ON** | **Not supported for BAA** | Cannot run `baa_signer`; `mobileactivationd` rejects unentitled callers |

> [!IMPORTANT]
> **Do I need a new or unregistered Mac?**
> **No.** If you use an existing Mac (Option 2 or 3), `imsg` registers as a separate device on your Apple ID with its own APNs push token, PQ3 keys, and `ids_cert.der`. Calling `baa_signer` only signs a digest with the Mac's cached SEP key (`com.apple.IDS`) and never modifies `Messages.app` or macOS `identityservicesd`.
>
> Once `id-register` issues a ~90-day `ids_cert.der`, all daily peer lookups, sends, receives, and MMCS transfers run in pure Rust on Linux, macOS, or BSD with no Apple device in the messaging loop.

## Step 1: Install `imsg`

### Cargo (macOS, Linux, BSD)

Requires Rust (`1.88+`) and `protoc` (`brew install protobuf` on macOS or `sudo apt install protobuf-compiler` on Debian/Ubuntu):

```bash
cargo install --git https://github.com/ehmo/imsg --locked
```

### Homebrew (macOS and Linux)

```bash
brew install --HEAD https://raw.githubusercontent.com/ehmo/imsg/main/Formula/imsg.rb
```

Verify the install:

```bash
imsg --version
imsg doctor
```

## Step 2: Build and Test the Universal SEP BAA Signer (`scripts/baa-signer/`)

### Option A: Apple Silicon or Intel T2 Mac (Mac mini, MacBook, Mac Studio)

1. From macOS Recovery Terminal, disable SIP and allow custom private entitlements (`csrutil disable`, then after boot `sudo nvram boot-args="amfi_get_out_of_my_way=1"` and reboot).
2. Build and ad-hoc sign the native macOS helper:
   ```bash
   cd scripts/baa-signer
   ./build-macos.sh
   ```
3. Run the offline SEP self-test (spends zero IDS registration slots):
   ```bash
   ./build-macos/identityservicesd self-test
   ```
   Confirm it prints `"verified":true`.
4. Use locally on the Mac (`--baa-cmd "./scripts/baa-signer/build-macos/identityservicesd"`) or from a remote Linux host over SSH (`--baa-cmd "ssh user@mac-mini /path/to/identityservicesd"`).

### Option B: Jailbroken iPhone or iPad (iOS 15–18+)

1. Cross-compile on macOS with Xcode command-line tools:
   ```bash
   cd scripts/baa-signer
   ./build-ios.sh
   ```
2. Copy to the iOS device (basename must be `identityservicesd` on iOS 18+):
   ```bash
   scp build-ios/identityservicesd mobile@<device-ip>:/var/jb/usr/local/bin/identityservicesd
   ```
3. Run the self-test over SSH:
   ```bash
   ssh mobile@<device-ip> /var/jb/usr/local/bin/identityservicesd self-test
   ```
4. Pass `--baa-cmd "ssh mobile@<device-ip> /var/jb/usr/local/bin/identityservicesd"` to `imsg`.

### Option C: Loopback HTTP Signer (`--baa-url`)

Run the same binary in server mode on your Mac mini or iOS device (forward via SSH tunnel or private tailnet):

```bash
./identityservicesd serve 8787 "<random-bearer-token>"
```

Then pass `--baa-url "http://127.0.0.1:8787" --baa-token "<random-bearer-token>"`.

### Helper Wire Protocol (`imsg::ids::RemoteBaaSigner`)

| Mode | Invocation | JSON Response |
| --- | --- | --- |
| CLI certs | `<cmd> certs` | `{"leaf_der_b64": "...", "intermediate_der_b64": "..."}` |
| CLI sign | `<cmd> sign <base64_payload>` | `{"sig_der_b64": "..."}` |
| CLI self-test | `<cmd> self-test` | `{"leaf_bytes": N, "intermediate_bytes": N, "sig_bytes": N, "verified": true}` |
| HTTP certs | `GET /certs` (`Authorization: Bearer <tok>`) | `{"leaf_der_b64": "...", "intermediate_der_b64": "..."}` |
| HTTP sign | `POST /sign` with `{"data_b64": "..."}` | `{"sig_der_b64": "..."}` |

## Step 3: Run Guided Setup (`imsg setup`)

```bash
imsg setup
```

`imsg setup` completes all six steps interactively and verifies reachability automatically:

| Step | Action | Output File |
| :---: | --- | --- |
| `1/6` | Generate persistent device identity and run ClearADI provisioning | `device.json`, `direct-state.json` |
| `2/6` | Sign in via GrandSlam SRP-6a (hidden password input) and 6-digit 2FA | `client.json` |
| `3/6` | Mint ~90-day RSA-2048 IDS auth certificate (`authenticateDS`) | `ids_auth.json` |
| `4/6` | Configure APNs push cert (`imsg import-push`, or `imsg enroll-push` with valid FairPlay env vars) and fetch 32-byte push token | `push_identity.json` |
| `5/6` | List confirmed Apple ID handles and save your default handle | `config.json` |
| `6/6` | Preflight BAA signer, register PQ3 keys, and verify Apple published your exact push token | `ids_cert.der`, `ngm_identity.json` |

> [!WARNING]
> **Fail-closed reachability check:** Apple can return `status=0` for `id-register` without publishing a routable identity if BAA attestation was missing or rejected. `imsg register` now verifies via a live `id-query` that Apple published **this exact client's 32-byte push token**. If it is missing, `imsg register` deletes the unroutable `ids_cert.der` and exits non-zero.

## Step 4: Independently Verify Registration, Delivery, and Renewal

Before switching a workload onto `imsg`, run `imsg verify`:

```bash
# 1. Test the BAA signer for future ~90-day renewal (spends zero registration slots)
imsg verify --baa-only

# 2. Verify live APNs connect + live IDS reachability of this exact device token + PQ3 keys
imsg verify

# 3. Run full end-to-end loopback probe (sends PQ3 message to self and checks confirm/incoming delivery)
imsg verify --loopback
```

## Step 5: Daily Messaging and Auto-Renewal

```bash
imsg query friend@example.com
imsg send friend@example.com "Hello from imsg" --retry-5032 --wait 5
imsg send friend@example.com --bold --text-effect explode "Boom!" --wait 5
imsg send-file friend@example.com ./photo.png --caption "Check this out" --wait 5
imsg listen --download-attachments ./downloads --auto-renew
```

`--auto-renew` uses the saved `baa_cmd` or `baa_url` from `config.json` to renew `ids_cert.der` 7 days before expiry or on Apple `c=32`/`66` refresh signals, and runs the same live reachability check after renewal.

## Phone Number (`tel:`) Registration and Renewal

Email handles (`mailto:...`) need only an Apple ID and a BAA signer. Phone number handles (`tel:+...`) add a second hardware requirement (see [Chapter 14: Phone Number Registration, Silent SMS, and Periodic Re-Verification](14-phone-number-registration.md) for the full wire format, carrier gateway list, `id-authenticate-P` plist, and USB cellular modem bridge blueprint):

1. **Silent SMS verification (`src/sms_reg.rs`):** Apple verifies phone ownership via `REG-REQ?v=3;t=<TOKEN>;r=<NONCE>` sent from the real SIM to Apple's carrier short code, returning `REG-RESP?v=3;r=<NONCE>;n=<E164>;s=<APPLE_SIG>`.
2. **Server-only renewal is not possible with static hardware IDs alone:** Renewing a `tel:` handle requires both a live SEP BAA signature (`baa_signer`) and, when Apple re-verifies ownership (`id-authenticate-P` / `c=66`), a fresh `REG-REQ`/`REG-RESP` SMS round-trip through the active SIM (for example, via a cellular modem or phone SMS bridge implementing `SmsGateway`).

> [!NOTE]
> `src/sms_reg.rs` implements the `REG-REQ`/`REG-RESP` wire codec and `SmsGateway` trait (unit-tested offline; live carrier SIM testing is not yet verified).

## Practical Tips and Account Safety

Follow these operational rules to avoid Apple account blocks, rate limits, and lost push messages.

### Recovering a Blocked Apple Account (`apple.co/IMFT-mac`)

If Apple blocks an account (`6005`, `6009`, or activation errors on genuine Apple devices), stop calling `id-register` right away.

1. Open [apple.co/IMFT-mac](https://apple.co/IMFT-mac) in a browser.
2. Under **Enable Apple Account**, select **Get Started**.
3. Sign in with the blocked Apple Account and follow the prompts (enter the affected email address or phone number if asked).
4. Wait **24 to 48 hours** for Apple's confirmation email. Do not toggle iMessage on and off repeatedly while waiting; each toggle resets Apple's 24-hour activation timer.
5. After approval, sign out of Messages on a genuine Apple device, restart the device, and sign back in on a residential network (no VPN).
6. Confirm the handle shows a blue checkmark in Messages before running `imsg register` again.

If Apple denies the web request or sends no email after 48 hours, contact Apple Support and ask for a **Senior Advisor** to clear the iMessage activation flag. Apple limits how many times support can reset a blocked account.

### Account, Network, and Certificate Hygiene

- **Activate new Apple IDs on real Apple hardware first:** Sign in to Messages on a real Mac, iPhone, or iPad before using a new Apple ID with `imsg`. Confirm the email handle shows a blue checkmark in Messages settings. New accounts that call `id-register` before native activation often trigger Apple's fraud filter (`6009`).
- **Use a spare Apple ID for initial setup:** Test new builds and BAA signers on a spare Apple ID, never on your primary personal account.
- **Register from a clean residential IP:** Avoid datacenter VPS nodes, proxies, and shared VPN exit nodes during `imsg login` and `imsg register`. Apple flags datacenter IPs and often imposes 24-hour activation blocks or `6009` rejections.
- **Keep system clocks synchronized via NTP:** Enable automatic time sync (`Set Automatically` or `chronyd`/`systemd-timesyncd`) on both the `imsg` host and the BAA signer device. Clock drift breaks ClearADI OTPs, BAA `x-apple-baa-time` headers, and APNs nonces.
- **Allow required outbound TCP ports:** Keep outbound TCP `443` (HTTPS to `gsa.apple.com`, `setup.icloud.com`, `*.ess.apple.com`, `*.icloud.com`, `init.push.apple.com`) and outbound TCP `5223` (`<1..50>-courier.push.apple.com`) open. Corporate firewalls and some VPNs block port `5223`.
- **Preflight BAA offline before registering:** Run `imsg verify --baa-only` first. That check confirms your Secure Enclave signer works without spending an IDS registration slot.
- **Back up and protect the state directory:** Keep `direct-state.json`, `client.json`, `ids_auth.json`, `push_identity.json`, `ids_cert.der`, and `ngm_identity.json` intact across restarts with `chmod 700` on the state folder (`$IMSG_STATE_DIR`, existing `~/.imsg-state`, `$XDG_DATA_HOME/imsg`, or `~/.local/share/imsg`). Re-provisioning ClearADI and logging in from scratch repeatedly burns `MID` state (`MachineId does not exist in DS`) and forces extra 2FA prompts.
- **Use one dedicated 3-year APNs push certificate per process:** Give each `imsg` instance its own 3-year Apple Push Services certificate with no running `apsd` daemon or second `imsg listen` sharing it. Two clients sharing one push certificate cause Apple to drop one socket on port `5223` or split incoming messages.
- **Do not reuse push certificates from blocked accounts:** Export a fresh push certificate if a previous account received a `6005` or `6009` block.
- **Avoid legacy 1-year Windows Albert push certificates:** A 1-year Albert certificate connects to courier, but Apple does not route `com.apple.madrid` `c=97` query replies back to it.
- **Verify the iOS `baa_signer` name and signing identifier:** On iOS 15–18+, `mobileactivationd` checks both the binary name (`identityservicesd`) and signing identifier (`com.apple.identityservicesd`). If `self-test` returns `-34018` (`errSecMissingEntitlement`), re-sign with `ldid -Sentitlements.plist -Icom.apple.identityservicesd` or `codesign -i com.apple.identityservicesd`.
- **Loopback testing needs another active device:** `imsg` skips its own push token when sending so messages do not echo to the same socket. Run `imsg verify --loopback` only when another device is signed in to the same Apple ID, or test against a second handle.
- **Deregistering a stuck phone number:** If an old iPhone still holds a `tel:` registration, remove it at [selfsolve.apple.com/deregister-imessage](https://selfsolve.apple.com/deregister-imessage) (see [Chapter 14](14-phone-number-registration.md#practical-tips-for-phone-number-activation)).

## Troubleshooting Common Errors

| Symptom | Cause | Fix |
| --- | --- | --- |
| `IDS status 6005` or `6009`, or activation fails on real Apple devices | Apple placed an iMessage/FaceTime block on the Apple ID | Stop retrying `id-register`. Submit [apple.co/IMFT-mac](https://apple.co/IMFT-mac), wait 24–48 hours, then reactivate on a real Apple device over a residential IP |
| `Code=-25 "not allowed to use this API"` | `baa_signer` lacks private entitlement or SIP/AMFI is still active | Build with `build-macos.sh` / `build-ios.sh` (basename `identityservicesd`) and check SIP/AMFI |
| `SecKeyCreateSignature` fails with `-34018` on iOS | Missing signing identifier or entitlement on iOS binary | Re-sign with `ldid -Sentitlements.plist -Icom.apple.identityservicesd` (or `codesign -i com.apple.identityservicesd`) |
| `c=96` peer query times out with no `c=97` reply | Legacy 1-year Albert push cert, or `apsd` shares the same cert | Import a dedicated 3-year Apple Push Services cert and stop any competing `apsd` daemon |
| Courier TLS connection on port `5223` hangs or resets | Firewall/VPN blocks TCP `5223`, or clock drift invalidates the connect nonce | Allow outbound TCP `5223` without a VPN and enable automatic NTP clock sync |
| `routing verification failed` during `register` | Apple returned `status=0` but did not publish your token (missing/invalid BAA) | Run `imsg verify --baa-only`, fix signer, then re-run `imsg register` |
| `MachineId does not exist in DS` | Repeated logins from scratch burned the `MID` | Remove `direct-state.json`, run `imsg provision`, reuse `client.json` |
| `c=255 status=5032` on send | Recipient rotated keys or session token | Pass `--retry-5032` to re-query and retry automatically |
| `refusing redundant id-register` | Valid `ids_cert.der` already exists (protects ~10/serial cap) | Pass `--force` only when intentionally rotating |

---

[<- Prev: 12. KT, SenderKey, and Ecosystem](12-key-transparency-sender-key-and-ecosystem.md) · [Cookbook Index](README.md) · [Next: 14. Phone Number Registration ->](14-phone-number-registration.md)
