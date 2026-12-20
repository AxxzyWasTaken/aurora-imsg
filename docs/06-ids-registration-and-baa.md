[<- Prev: 05. MME Delegates](05-mme-delegates-and-tokens.md) · [Cookbook Index](README.md) · [Next: 07. APNs Courier Transport ->](07-apns-courier-transport.md)

# 06. IDS Registration and Secure Enclave BAA Headers

| Property | Value |
| --- | --- |
| **Apple Binaries** | `identityservicesd`, `IDS.framework` (`IDSBAASigner`), `FTServices.framework`, `IDSFoundation.framework` |
| **Endpoints** | `init.ess.apple.com` (bag), `profile.ess.apple.com` (`authenticateDS`), `identity.ess.apple.com` (`id-register`) |
| **Outputs** | `ids_auth.json` (~90d auth cert), `ids_cert.der` (~90d Madrid cert), `ngm_identity.json` (PQ3 keys) |
| **Hardware Required** | **Yes (one-time per ~90 days)** — Secure Enclave BAA signature during `id-register` |
| **Rust Modules** | `src/csr.rs`, `src/ids.rs`, `src/sms_reg.rs` |

Apple Identity Services (IDS) maps handles (`mailto:...`, `tel:...`) to registered devices, APNs push tokens, and E2E encryption prekeys.

## Registration Flow

```mermaid
sequenceDiagram
  participant C as Client
  participant SEP as Hardware SEP BAA Signer
  participant ESS as Apple ESS (init / profile / identity)

  C->>ESS: GET init.ess.apple.com/.../getBag?ix=3
  ESS-->>C: Signed IDS server bag (live endpoint URLs)
  Note over C: Generate RSA-2048 keypair + PKCS-10 CSR (CN=sha1(user_id))
  C->>ESS: POST profile.ess.apple.com/.../authenticateDS (auth-token + CSR)
  ESS-->>C: ~90d IDS auth certificate (DER)
  Note over C: Build gzipped id-register plist (NAC v5 + NGM/PQ3 1749 B prekey)
  C->>SEP: Sign FT component digest + iCloud BAA payload
  SEP-->>C: 2-cert BAA chain + ECDSA-P256-SHA256 signatures
  C->>ESS: POST identity.ess.apple.com/.../register (x-push-* + x-auth-* + baa-* + x-apple-baa-*)
  ESS-->>C: status=0 + ~90d com.apple.madrid cert (ids_cert.der)
```

## Apple Binary Locations and Disassembly

### Registration Call Chain in `identityservicesd`

```mermaid
flowchart TD
  A["IDSRegistrationCenter<br/>authenticateRegistration:"] --> B["IDSRegistrationKeyManager<br/>generateCSRForUserID:"]
  B --> C["IDSAuthenticateMessage<br/>bagKey = id-authenticate-D"]
  C --> D["IDSRegistrationCenter<br/>sendRegistration:"]
  D --> E["FTMessageDelivery<br/>_signMessage:..."]
  E --> F["_FTGenerateDigestForSigningFromComponents"]
  E --> G["IDSBAASigner<br/>fetchBAAIdentityIfNeeded + legacySignData + icloudSignData"]
  G --> H["IDSRegistrationCenter<br/>_processRegistrationMessage: -> save ids_cert.der"]
```

### Annotated ARM64 Disassembly

```armasm
; FTServices: _FTGenerateDigestForSigningFromComponents
; SHA256(u32be(len(bagKey)) || bagKey || u32be(len(query)) || query
;     || u32be(len(body))   || body   || u32be(len(pushToken)) || pushToken)
bl      _CC_SHA256_Init                   ; init 32-byte digest context on stack
; Repeated for each of the 4 components:
rev     w8, w21                           ; host u32 -> big-endian length prefix
str     w8, [sp, #0x18]
add     x1, sp, #0x18
mov     w2, #4
mov     x0, x20                           ; CC_SHA256_CTX *
bl      _CC_SHA256_Update                 ; hash 4-byte length
mov     x0, x20
mov     x1, x22                           ; component bytes
mov     w2, w21                           ; component length
bl      _CC_SHA256_Update                 ; hash payload
bl      _CC_SHA256_Final                  ; output 32-byte sha256_digest
```

```armasm
; IDS.framework: -[IDSBAASigner fetchBAAIdentityIfNeededWithCompletion:]
; Options: kMAOptionsBAAKeychainLabel = "com.apple.IDS", kMAOptionsBAAValidity = 144000 (100 days)
adrp    x8, _DeviceIdentityIssueClientCertificateWithCompletion@GOTPAGE
ldr     x8, [x8, _DeviceIdentityIssueClientCertificateWithCompletion@GOTPAGEOFF]
cbz     x8, L_unsupported                 ; sets x-apple-baa-supported = "0"
blr     x8                                ; returns SEP SecKeyRef + [leaf_der, intermediate_der]
```

## Step-by-Step Reimplementation Procedure

### Step 1: Fetch the IDS Server Bag and Endpoint Map

```http
GET /WebObjects/VCInit.woa/wa/getBag?ix=3 HTTP/1.1
Host: init.ess.apple.com
```

Verify the signed bag certificate chain, then resolve live URLs for these bag keys:

| Bag Key | Production Endpoint | Purpose |
| --- | --- | --- |
| `id-authenticate-ds-id` | `https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateDS` | Mint Apple ID (`D:`) RSA-2048 auth cert |
| `id-authenticate-P` | `https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateUsers` | Mint phone (`P:`) auth cert (see [Chapter 14](14-phone-number-registration.md)) |
| `id-register` | `https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/register` | Register device, handles, and PQ3 keys |
| `id-deregister` | `https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/deregister` | Remove device registration |
| `id-query` | `https://query.ess.apple.com/WebObjects/QueryService.woa/wa/query` | Resolve peer tokens and keys (HTTPS or APNs `c=96`) |
| `id-get-handles` | `https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/idsGetHandles` | List confirmed and candidate handles |
| `id-validate-credentials` | `https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/validateCredentials` | Check active IDS auth credentials |
| `id-get-dependent-registrations` | `https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/getDependentRegistrations` | List peer devices registered on same account |
| `id-report-spam` / `id-report-unknown` | `https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/reportSpam` | Report unwanted sender |
| Courier bag | `https://init.push.apple.com/bag` | APNs courier host count and config |

### Step 2: Build the RSA-2048 CSR and Call `authenticateDS`

1. Generate an RSA-2048 keypair (`IdsRegistrationRsaKeyPair`) and save its PKCS#1 private key.
2. Build a PKCS#10 DER CSR with subject `CN=<lowercase_hex(SHA1(realm_user_id))>` signed with `sha256WithRSAEncryption`.

> [!WARNING]
> Do not sign the CSR with `sha1WithRSAEncryption`; Apple rejects it with status `6008`.

```http
POST /WebObjects/VCProfileService.woa/wa/authenticateDS HTTP/1.1
Host: profile.ess.apple.com
Content-Type: application/x-apple-plist
x-protocol-version: 1630
```

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>authentication-data</key>
  <dict><key>auth-token</key><string>{ids_auth_token}</string></dict>
  <key>csr</key><data>{base64(csr_der)}</data>
  <key>realm-user-id</key><string>D:{dsid}</string>
</dict>
</plist>
```

Verify `status == 0` and persist `cert` (~2092 bytes DER).

### Step 3: Compute `x-push-*` and `x-auth-*` Signatures

```python
nonce = b"\x01" + u64be(unix_ms) + os.urandom(8)   # 17 bytes
signing_payload = (
    nonce
    + u32be(len(bag_key))    + bag_key
    + u32be(len(query))      + query
    + u32be(len(body))       + body
    + u32be(len(push_token)) + push_token
)
sig_header = base64_encode(b"\x01\x01" + rsa_pkcs1v15_sha1_sign(key, signing_payload))
```

Sign once with the APNs RSA-1024 push key (`x-push-sig`, `x-push-nonce`, `x-push-cert`, `x-push-token`) and once with the IDS RSA-2048 auth key (`x-auth-sig-0`, `x-auth-nonce-0`, `x-auth-cert-0`, `x-auth-user-id-0`).

### Step 4: Compute Secure Enclave BAA Headers

Both BAA header families use the 2-certificate SEP chain `[leaf_der, intermediate_der]` (`OU=BAA Certification` -> `Basic Attestation User Sub CA1`).

```python
# Family A: Legacy IDS BAA headers (required on id-register)
sha256_digest = sha256(
    u32be(len(bag_key))    + bag_key
    + u32be(len(query))    + query
    + u32be(len(body))     + body
    + u32be(len(push_tok)) + push_tok
)
legacy_sig = sep_ecdsa_p256_sha256_der(sha256_digest + u64be(ts_ms))

# Family B: Modern iCloud/IDS BAA headers (x-apple-baa-*)
alt_str  = f"|x-apple-baa-time={ts_ms}|x-apple-baa-version=1".encode()
main_str = f"{sha256(body).hex()}|x-apple-baa-time={ts_ms}|x-apple-baa-version=1".encode()
sig_alt  = sep_ecdsa_p256_sha256_der(sha256(alt_str))    # pre-hashed 32 B input
sig_main = sep_ecdsa_p256_sha256_der(sha256(main_str))   # pre-hashed 32 B input

# x-apple-baa-cert (IDSPEMFormatCertificates): 64-col PEM joined by "\n" -> raw DEFLATE (RFC 1951) -> base64
pem_chain = pem_64col(leaf_der) + "\n" + pem_64col(intermediate_der)
x_apple_baa_cert = base64_encode(raw_deflate(pem_chain.encode("utf-8")))
```

| Header | Value |
| --- | --- |
| `baa-message` | `base64(sha256_digest)` |
| `baa-signature` | `"{base64(legacy_sig)}:{ts_ms}"` |
| `baa-certs` | `base64(leaf_der \|\| intermediate_der)` |
| `absinthe-baa` | `"true"` |
| `x-apple-baa-version` | `"1"` |
| `x-apple-baa-time` | `"{ts_ms}"` |
| `x-apple-baa-cert` | `x_apple_baa_cert` (raw DEFLATE, no zlib/gzip header) |
| `x-apple-baa-sig` / `x-apple-baa-sig-alt` | `base64(sig_main)` / `base64(sig_alt)` |
| `x-apple-baa-supported` / `x-apple-baa-header-source` / `x-apple-i-device-type` | `"1"` / `"0"` / `"1"` |

> [!CAUTION]
> Set `x-apple-baa-header-source` strictly to numeric `"0"`. String values such as `"ids"` fail with IDS status `6002`.

### Step 5: Submit `id-register` and Save `ids_cert.der`

Send the gzipped XML plist body (`Content-Encoding: gzip`, `x-protocol-version: 1640`) containing `validation-data` (517-byte NAC v5), `private-device-data`, and the `com.apple.madrid` service entry.

#### Exact `private-device-data` Types

| Keys | Plist Type | Example / Notes |
| --- | --- | --- |
| `ap`, `dt`, `gt`, `h`, `ktf`, `ktv`, `m`, `p`, `s`, `t`, `v` | `integer` | `dt=1`, `h=1`, `ktf=1`, `ktv=120`, `v=1` (`ktf`/`ktv` = Key Transparency flags) |
| `d`, `pb`, `pn`, `pv`, `u` | `string` | `d` = Apple epoch seconds (`%.6f`), `pn="macOS"`, `pb`=OS build, `pv`=OS version, `u`=device UUID |

#### Required `com.apple.madrid` Sub-Services and Client Data

- **Service capabilities (`capabilities`):** `[{"flags": 1, "name": "Messenger", "version": 1}]`.
- **Sub-services (`sub-services`):** `com.apple.private.alloy.gelato`, `com.apple.private.alloy.biz`, `com.apple.private.alloy.askto`, `com.apple.madrid.lite`, `com.apple.private.alloy.sms`, `com.apple.private.alloy.safetymonitor.ownaccount`, `com.apple.private.alloy.safetymonitor`.
- **`users[0]` keys:** `user-id`, `uris`, `kt-loggable-data` (`KtLoggableData { deviceIdentity=1, ngmVersion=2 (13), ktVersion=3 (5) }`), and `client-data`:
  - `public-message-identity-key`: 249-byte legacy Pair identity (`P-256 || RSA-1280`)
  - `public-message-identity-version`: `2`, `public-message-identity-ngm-version`: `13`, `kt-version`: `5`
  - `public-message-ngm-device-prekey-data-key`: 1749-byte PQ3/NGM prekey protobuf (Unix epoch timestamp)
  - `supports-*` capability integer flags (`1`)
- **Push token header (`x-push-token`):** Standard base64 of the 32-byte APNs push token (not hex) across all IDS endpoints.

#### BAA / UCRT X.509 Extension Anatomy (`1.2.840.113635.100.*`)

Apple's `baa-certs` leaf (`OU=BAA Certification`, ECDSA P-256, ~100-day validity) embeds hardware attestation extensions issued by `Basic Attestation User Sub CA1`:

| OID | Size | Structure |
| --- | ---: | --- |
| `1.2.840.113635.100.10.1` | ~271 B | DER SET of 7 private tags: `0x43484950` (`CHIP`), `0x45434944` (`ECID`), `0x626d6163` (`bmac`), `0x73726e6d` (`srnm`), `0x75646964` (`udid`), `0x776d6163` (`wmac`), `0x73656964` (`seid`) |
| `1.2.840.113635.100.8.7` | ~135 B | OS / SEP version tags (`1400`=OS ver, `1401`=SEP firmware, `1403`=OS build, `1418..1420`=train) |
| `1.2.840.113635.100.8.3` | ~236 B | BAA attestation proof (`tag 2`=session id, `1000`/`1009`/`1013`=proofs, `1012`=version, `1027`=counter) |
| `1.2.840.113635.100.8.12` | ~46 B | Service-specific attestation metadata (present on IDS, PrivacyProxy, fpdi) |

#### Common IDS Status Codes

| Status | Meaning | Recovery Action |
| :---: | --- | --- |
| `0` | Success | Run live `id-query` to confirm push token was published |
| `5032` | Peer key / session token rotated (on `c=255`) | Re-run `id-query` (`c=96`), re-seal, and retry once |
| `6002` | Invalid request header (e.g., non-numeric `x-apple-baa-header-source`) | Ensure `x-apple-baa-header-source` is `"0"` |
| `6005` | Registration expired or account-level IDS block | Re-run `imsg register --force`; if real Apple devices also fail activation, request reinstatement at [apple.co/IMFT-mac](https://apple.co/IMFT-mac) |
| `6008` | Rejected CSR signature algorithm | Use `sha256WithRSAEncryption` (never SHA-1) |
| `6009` | Server rejected registration (`IrreparableServerRejection`) | Stop retrying. Request manual reinstatement at [apple.co/IMFT-mac](https://apple.co/IMFT-mac), then use a clean 3-year push cert |

> [!CAUTION]
> Apple enforces a limit of roughly **10 registrations per hardware serial**. Always check existing `ids_cert.der` validity before re-registering, and pass `--force` only when intentionally rotating. If Apple blocks an account and even genuine Apple devices show an iMessage activation error, stop calling `id-register` and submit a manual reinstatement request at [apple.co/IMFT-mac](https://apple.co/IMFT-mac). See [Chapter 13: Practical Tips and Account Safety](13-setup-and-baa-helper-guide.md#practical-tips-and-account-safety) for push certificate and new-account guidelines.

### Phone Number (`tel:`) Registration

For silent-SMS phone-number verification (`REG-REQ`/`REG-RESP`, `id-authenticate-P`, dual-realm `x-auth-*-1`, and periodic SIM re-verification), see [Chapter 14: Phone Number Registration](14-phone-number-registration.md).

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/csr.rs` | `IdsRegistrationRsaKeyPair`, `IdsRegistrationKeyPair`, `cert_validity_unix` |
| `src/ids.rs` | `IdsClient`, `BaaSigner`, `RemoteBaaSigner`, `ft_signing_digest_components`, `format_baa_pem_certs`, `register_with_baa` |
| `src/sms_reg.rs` | `SmsGateway`, `RegReqMessage`, `RegRespMessage`, `PhoneNumberCredential`, `run_sms_registration` |

## Verification Checklist

- [ ] Run `cargo test ids` and `cargo test csr` to verify BAA digests, raw-DEFLATE PEM encoding, and signing.
- [ ] Run `imsg auth-cert` and confirm `ids_auth.json` contains a valid ~90-day RSA-2048 certificate.
- [ ] Run `imsg register --handle <handle> --baa-cmd <cmd>` and confirm `imsg query <handle>` returns your device token.

---

[<- Prev: 05. MME Delegates](05-mme-delegates-and-tokens.md) · [Cookbook Index](README.md) · [Next: 07. APNs Courier Transport ->](07-apns-courier-transport.md)
