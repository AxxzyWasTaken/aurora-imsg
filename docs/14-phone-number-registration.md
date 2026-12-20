[<- Prev: 13. Setup and BAA Guide](13-setup-and-baa-helper-guide.md) · [Cookbook Index](README.md)

# 14. Phone Number (`tel:`) Registration, Silent SMS, and Re-Verification

| Property | Value |
| --- | --- |
| **Apple Daemons** | `identityservicesd`, `CommCenter` (`CoreTelephony`), `IDSFoundation` |
| **Endpoints & Gateways** | Carrier SMS short code (e.g., `+447786205094`), `profile.ess.apple.com` (`id-authenticate-P`), `identity.ess.apple.com` (`id-register`) |
| **SMS Protocol** | Silent challenge-response `REG-REQ?v=3;t=...;r=...` -> `REG-RESP?v=3;r=...;n=...;s=...` |
| **Hardware Required** | **Active cellular SIM/modem** (for SMS) + **Apple SEP BAA signer** (for `id-register`) |
| **Rust Module** | `src/sms_reg.rs`, `src/ids.rs` |

Email handles (`mailto:...`) authenticate through Apple ID GrandSlam + `authenticateDS` (realm `D`). Phone number handles (`tel:+...`) use a completely separate verification chain driven by carrier SMS routing (realm `P`).

## End-to-End Phone Registration Flow

```mermaid
sequenceDiagram
  participant D as Device (identityservicesd)
  participant SIM as Cellular SIM / Modem
  participant GW as Apple SMS Gateway
  participant IDS as Apple IDS (profile / identity)
  participant SEP as SEP BAA Signer

  Note over D: 1. Obtain 32 B APNs base push token (Chapter 07)
  Note over D: 2. Generate 8-16 B random nonce r
  D->>SIM: Send silent SMS to carrier gateway short code
  SIM->>GW: Silent SMS REG-REQ (v=3, t=PUSH_TOKEN_HEX, r=NONCE_HEX, opt p=PLMN)
  Note over GW: Reads carrier-authenticated caller ID (MSISDN)<br/>Signs (push_token, nonce, number) -> s
  GW-->>SIM: Silent SMS REG-RESP (v=3, r=NONCE, n=+E164, s=SIG, opt e=0)
  SIM-->>D: Intercepted before Messages.app UI
  Note over D: Verify constant-time nonce match & e == 0
  D->>IDS: POST id-authenticate-P (CSR + phone-number + sig + credential-type=0)
  IDS-->>D: P-realm IDS phone auth certificate (DER)
  D->>SEP: Sign FT component digest + iCloud BAA payload
  SEP-->>D: 2-cert BAA chain + ECDSA-P256-SHA256 signatures
  D->>IDS: POST id-register (x-push-* + x-auth-sig-0 [D:] + x-auth-sig-1 [P:] + baa-*)
  IDS-->>D: status=0 + com.apple.madrid cert publishing tel:+E164
```

## Apple Binary Locations and Disassembly

Four system components implement phone-number registration on iOS:

| Binary | Class / Selector | Role |
| --- | --- | --- |
| `identityservicesd` | `IDSRegistrationController` (`registerInfo:requireSilentAuth:`) | Branches between Apple ID (`D`), Phone (`P`), and Temporary Phone (`T`) |
| `identityservicesd` | `IDSSMSRegistrationCenter` / `IDSPhoneNumberValidationStateMachine` | Generates `REG-REQ`, dispatches SMS via `CoreTelephony`, parses `REG-RESP` |
| `identityservicesd` | `IDSRegistrationCenter` (`_authUsersMessageForRegistration:realm:`, `_provTemporaryPhoneMessageForRegistration:`) | Builds `id-authenticate-P` and temporary-phone provisioning requests |
| `identityservicesd` | `IDSAuthenticateMessage` (`bagKey = "id-authenticate-<realm>"`) | Exchanges CSR + phone signature `s` for a `P`-realm auth cert |
| `IDSFoundation` | `IDSPhoneNumberCredential` (`telURI`, `credential`, `credentialType`) | Stores verified `(tel:+..., s, 0)` credential |
| `CommCenter` | `CTMessageCenter` + Carrier Bundle plist | Routes `REG-REQ` to `PhoneNumberRegistrationGatewayAddress` and hides `REG-RESP` from Messages UI |

### Registration Dispatch Flow in `identityservicesd`

```mermaid
flowchart TD
  A["IDSRegistrationController<br/>registerInfo:requireSilentAuth:"] --> B{"registrationType?"}
  B -->|"Apple ID (D:)"| C["_authDSMessageForRegistration:realm:<br/>bagKey = id-authenticate-ds-id"]
  B -->|"Phone SIM (P:)"| D["IDSSMSRegistrationCenter<br/>REG-REQ / REG-RESP silent SMS"]
  D --> E["_authUsersMessageForRegistration:realm:<br/>bagKey = id-authenticate-P"]
  B -->|"Temporary Phone (T:)"| F["_provTemporaryPhoneMessageForRegistration:<br/>30-day grace after SIM swap"]
  C --> G["IDSRegistrationCenter<br/>sendRegistration: (id-register + SEP BAA)"]
  E --> G
  F --> G
```

### Annotated ARM64 Logic in `identityservicesd`

```armasm
; identityservicesd: -[IDSRegistrationCenter _authenticateMessageForRequest:]
; Selects realm prefix ("D:" for Apple ID, "P:" for phone number) and attaches
; CSR (CN = lowercase hex SHA-1 of realm-user-id), push token, and phone signature.
bl      _objc_msgSend$registrationType    ; 0 = SMS/Phone (realm "P"), 1 = Apple ID (realm "D")
cbnz    x0, L_apple_id_realm
adrp    x1, @"P"@PAGE                     ; phone-number realm -> bagKey "id-authenticate-P"
add     x1, x1, @"P"@PAGEOFF
bl      _objc_msgSend$_authUsersMessageForRegistration:realm:
; Populates authentication-data = { "phone-number": telURI, "sig": s_bytes, "credential-type": 0 }
```

## Step-by-Step Reimplementation Procedure

### Step 1: Resolve the Carrier SMS Gateway Short Code

iOS looks up the SMS destination number in this priority order:

1. **Carrier Bundle plist** on the SIM's MCC/MNC (`PhoneNumberRegistrationGatewayAddress` inside `/System/Library/Carrier Bundles/.../carrier.plist`).
2. **IDS Server Bag** fallback (`sms-registration-gateway` key from `https://init.ess.apple.com/WebObjects/VCInit.woa/wa/getBag?ix=3`).
3. **International fallback gateway:** `+447786205094` (Apple's UK gateway, used across many GSM carriers when no local short code is configured). Common US carrier short codes include `28849` and `48369` depending on MCC/MNC.

> [!WARNING]
> Most VoIP numbers (Google Voice, Twilio, virtual numbers) fail phone-number registration. Carriers either drop outbound SMS to Apple's registration short codes or strip/reject the carrier-authenticated caller ID (`MSISDN`) that Apple's gateway requires to mint `s`.

### Step 2: Format and Send `REG-REQ` (Version 3)

1. Use the active 32-byte APNs base push token from Chapter 07 (`push_identity.json`).
2. Draw 8 to 16 cryptographically random bytes for the correlation nonce `r`.
3. Optionally append your SIM's 5- or 6-digit PLMN (`MCC` + `MNC`, for example `310410` for AT&T US).
4. Format as a semicolon-separated ASCII SMS body:

```http
REG-REQ?v=3;t=ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB;r=0123456789ABCDEF;p=310410
```

| Key | Required | Format | Meaning |
| :---: | :---: | --- | --- |
| `v` | Yes | Decimal integer (`3`) | SMS registration protocol version |
| `t` | Yes | 64-char uppercase hex | Raw 32-byte APNs base push token (binds `REG-RESP` to this push token) |
| `r` | Yes | 16–32 char uppercase hex | Random correlation nonce (8–16 bytes) echoed verbatim in `REG-RESP` |
| `p` | No | 5–6 digit ASCII | Optional carrier PLMN (`MCC` + `MNC`) |

### Step 3: Receive and Validate `REG-RESP`

Apple's SMS gateway reads the network-authenticated sender phone number (`MSISDN`), signs `(push_token, nonce, phone_number)` with Apple's server key, and replies over SMS:

```http
REG-RESP?v=3;r=0123456789ABCDEF;n=+14085550199;s=DEADBEEF...;e=0
```

| Key | Required | Format | Meaning |
| :---: | :---: | --- | --- |
| `v` | Yes | Decimal integer (`3`) | Protocol version |
| `r` | Yes | Hex string | Echoed correlation nonce; **must match `REG-REQ.r` in constant time** |
| `n` | Yes | E.164 phone number (`+1...`) | Carrier-verified phone number; normalize to `tel:+14085550199` |
| `s` | Yes | Hex or standard base64 | Apple SMS gateway signature / proof bytes |
| `e` | No | Signed integer | Optional status code (`0` = OK; abort on any non-zero value) |

> [!NOTE]
> On iPhones, `CommCenter` recognizes the `REG-RESP?` prefix and delivers the SMS directly to `identityservicesd` without displaying a message bubble in `Messages.app`. On a USB modem or Android bridge, the SMS arrives as a normal inbound text (or silent Type-0 / binary SMS depending on carrier).

### Step 4: Mint the `P`-Realm Phone Auth Certificate (`id-authenticate-P`)

1. Reuse (or generate) an RSA-2048 registration keypair (`IdsRegistrationRsaKeyPair`).
2. Set `realm-user-id = "P:" + E164` (for example, `"P:+14085550199"`).
3. Build a PKCS#10 CSR with subject `CN = lowercase_hex(SHA1(realm-user-id))` signed with `sha256WithRSAEncryption`.
4. Send `POST` to the IDS bag URL for `id-authenticate-P` (pinned to `Apple Root CA`, `x-protocol-version: 1630`, `x-push-token: <base64>`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>authentication-data</key>
  <dict>
    <key>phone-number</key><string>tel:+14085550199</string>
    <key>sig</key><data>{base64(s_bytes)}</data>
    <key>credential-type</key><integer>0</integer>
  </dict>
  <key>csr</key><data>{base64(csr_der)}</data>
  <key>realm-user-id</key><string>P:+14085550199</string>
</dict>
</plist>
```

Verify `status == 0` and persist the returned `P`-realm DER certificate.

### Step 5: Register `tel:` in `id-register` (Single or Dual Realm)

A device can register a `tel:` handle alone (`users[0]` with `user-id: "P:+14085550199"` and `x-auth-*-0`), or register **both** an Apple ID and a phone number together in one `id-register` call:

| Header Index | Realm | Certificate Source | Registered URIs |
| :---: | --- | --- | --- |
| `-0` (`x-auth-sig-0`, `x-auth-nonce-0`, `x-auth-cert-0`, `x-auth-user-id-0`) | `D:<dsid>` | `authenticateDS` (Chapter 06) | `mailto:...` handles |
| `-1` (`x-auth-sig-1`, `x-auth-nonce-1`, `x-auth-cert-1`, `x-auth-user-id-1`) | `P:<E164>` | `id-authenticate-P` (Step 4) | `tel:+...` handle |

Attach the exact same `x-push-*`, `baa-*`, `x-apple-baa-*`, and `validation-data` (NAC v5) headers/fields from Chapter 06.

## Periodic Re-Verification and Why Static Hardware IDs Cannot Replace It

Apple keeps phone numbers accurate across SIM swaps and recycled numbers using **four independent checks**:

| Trigger | Frequency / Cause | What Apple Checks | What Is Required to Pass |
| --- | --- | --- | --- |
| **1. IDS Heartbeat (`next-hbi`) & Cert Expiry** | ~30–90 days (`next-hbi` field in `id-register` response) | Live SEP BAA ECDSA-P256 signatures (`baa-*`, `x-apple-baa-*`) | Reachable Apple SEP BAA signer (`scripts/baa-signer/`) |
| **2. `P`-Realm Auth Cert Expiry** | Cert `NotAfter` (~90 days) | Valid `s` gateway signature in `id-authenticate-P` | Fresh `REG-REQ` -> `REG-RESP` SMS round-trip on the SIM |
| **3. APNs Push Token Rotation** | Whenever `ConnectAck` returns a new 32 B token | `REG-REQ` binds `t=<PUSH_TOKEN>`; old `s` is invalid for new token | Fresh `REG-REQ` -> `REG-RESP` SMS + `id-register` |
| **4. Server Control Push (`c=32`, `c=34`, `c=66`)** | Server-initiated on `com.apple.private.ids` or carrier SIM change | Re-authentication of handle ownership and device registration | Fresh `id-register` (and `REG-REQ`/`REG-RESP` if `P`-cert invalidated) |

> [!IMPORTANT]
> **Can you extract hardware identifiers from an iPhone and run phone re-auth purely on a server?**
> **No.** Two non-extractable proofs block pure server-side renewal:
> 1. **SEP BAA private key:** Lives inside the Secure Enclave (`com.apple.IDS` reference key) and cannot be exported. Static serial/ECID/UDID values cannot produce `baa-signature`.
> 2. **Apple SMS gateway signature (`s`):** Signed by Apple's server using the carrier-authenticated caller ID from an actual SMS sent by the active SIM. A server cannot forge `s` offline.
>
> **What CAN run on a server:** Daily messaging runs 100% on Linux. Unattended `tel:` renewal requires two thin bridges: a cellular modem/SIM (or phone SMS relay) implementing `SmsGateway` for `REG-REQ`/`REG-RESP`, plus a Mac or iOS `baa_signer` over SSH/HTTP for the `id-register` BAA signature.

### Temporary Phone Numbers (30-Day Grace Period)

When a SIM is removed or swapped on iOS, `identityservicesd` can call `_provTemporaryPhoneMessageForRegistration:` to request a time-limited temporary registration (typically up to 30 days) so the user keeps receiving iMessages while traveling. Once that timer expires without a fresh SIM `REG-RESP`, Apple deregisters the `tel:` URI automatically.

## Plugging a USB Cellular Modem Into `SmsGateway`

Any AT-command LTE/GSM USB modem (such as Quectel EC25 or SIMCom SIM7600) with a physical SIM can implement `imsg::sms_reg::SmsGateway`:

```bash
# 1. Put modem into SMS text mode and GSM charset
AT+CMGF=1
AT+CSCS="GSM"
# 2. Enable incoming SMS indications (+CMTI)
AT+CNMI=2,1,0,0,0
# 3. Send REG-REQ to Apple's carrier short code (terminate with Ctrl-Z / 0x1A)
AT+CMGS="+447786205094"
> REG-REQ?v=3;t=<64-HEX-PUSH-TOKEN>;r=<16-HEX-NONCE>;p=310410<Ctrl-Z>
# 4. On +CMTI: "SM",<idx>, read the silent REG-RESP reply
AT+CMGR=<idx>
```

```rust
use imsg::sms_reg::{run_sms_registration, SmsGateway};
use std::time::Duration;

// Pass your SmsGateway implementation (USB modem AT bridge or phone SMS relay)
let cred = run_sms_registration(
    &mut modem_gateway,
    "+447786205094",
    push.token.clone(),
    Some("310410".into()),
    Duration::from_secs(60),
)?;
// cred.tel_uri == "tel:+14085550199"
// cred.to_ids_auth_dict() -> ready for id-authenticate-P
```

> [!NOTE]
> **Verification status:** `src/sms_reg.rs` (`RegReqMessage`, `RegRespMessage`, `PhoneNumberCredential`, `run_sms_registration`) is verified offline via unit tests. Live carrier short-code delivery depends on carrier SMS routing and has not yet been tested end-to-end on a physical USB modem.

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/sms_reg.rs` | `SmsGateway`, `RegReqMessage`, `RegRespMessage`, `PhoneNumberCredential`, `run_sms_registration` |
| `src/ids.rs` | `IDS_AUTHENTICATE_DS_URL`, `IdsClient::register_with_baa`, `AuthSignatureMaterial` |

## Practical Tips for Phone Number Activation

- **Allow outbound international SMS on the SIM:** Many carriers route `REG-REQ` to an Apple gateway in the US or UK. Prepaid and MVNO plans often need a small cash balance for this silent SMS to send.
- **Remove duplicate or inactive eSIM profiles:** Delete any inactive eSIM or old physical SIM carrying the same number before activating. Duplicate SIM entries frequently cause silent-SMS activation to fail.
- **Respect Apple's 24-hour activation window:** After sending `REG-REQ` or toggling iMessage on, wait up to 24 hours without toggling repeatedly. Each toggle restarts the timer on Apple's servers.
- **Deregister a stuck phone number online:** If an old device still holds a push token for your phone number, open [selfsolve.apple.com/deregister-imessage](https://selfsolve.apple.com/deregister-imessage), scroll to **No longer have your iPhone?**, and clear the number with a 6-digit SMS code.
- **Clear account-level blocks first:** If Apple blocked the phone number or Apple Account (`6005`/`6009` or repeated activation errors), submit [apple.co/IMFT-mac](https://apple.co/IMFT-mac) (including the phone number) and wait 24–48 hours before retrying.

## Verification Checklist

- [ ] Run `cargo test sms_reg` to verify `REG-REQ` formatting, `REG-RESP` parsing, constant-time nonce validation, and `IDSPhoneNumberCredential` plist encoding.
- [ ] Confirm your SIM carrier delivers outbound SMS to Apple's gateway short code and returns `REG-RESP?v=3;...;e=0`.
- [ ] Verify `imsg verify` confirms Apple IDS published your `tel:+...` handle alongside your exact 32-byte push token.

---

[<- Prev: 13. Setup and BAA Guide](13-setup-and-baa-helper-guide.md) · [Cookbook Index](README.md)
