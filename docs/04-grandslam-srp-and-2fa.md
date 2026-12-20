[<- Prev: 03. NAC and Absinthe](03-nac-absinthe.md) · [Cookbook Index](README.md) · [Next: 05. MME Delegates ->](05-mme-delegates-and-tokens.md)

# 04. GrandSlam SRP-6a and Two-Factor Authentication

| Property | Value |
| --- | --- |
| **Apple Binaries** | `akd`, `AppleIDAuthSupport.framework` |
| **Endpoint** | `https://gsa.apple.com/grandslam/GsService2` (TLS pinned to Apple Root CA) |
| **Crypto** | RFC 5054 2048-bit SRP-6a (`noUsernameInX`), SHA-256, PBKDF2, AES-256-CBC/GCM |
| **Hardware Required** | No (100% pure software) |
| **Rust Modules** | `src/srp.rs`, `src/grandslam.rs` |

GrandSlam authenticates an Apple ID password using SRP-6a so the password never crosses the network. Login returns an encrypted master token (`spd`) and per-service GrandSlam tokens (`apptokens`).

## Authentication Sequence

```mermaid
sequenceDiagram
  participant C as Client
  participant G as gsa.apple.com

  C->>G: POST /GsService2 {o:"init", u, ps:["s2k","s2k_fo"], A2k, cpd}
  G-->>C: {sp, s (salt), i (iters), B, c (cookie)}
  Note over C: Derive p via PBKDF2-HMAC-SHA256, compute M1 and K
  C->>G: POST /GsService2 {o:"complete", u, c, M1, cpd (fresh OTP)}
  G-->>C: {M2, spd (AES-256-CBC), np, Status:{ec, au}}
  Note over C: Verify M2, decrypt spd -> adsid, dsid, GsIdmsToken, sk
  opt Status.au == "trustedDeviceSecondaryAuth"
    C->>G: GET /auth/verify/trusteddevice (triggers push)
    C->>G: GET /GsService2/validate (security-code: 6 digits)
    C->>G: Re-run init + complete -> full-privilege tokens
  end
  C->>G: POST /GsService2 {o:"apptokens", app:[...], checksum}
  G-->>C: {et (AES-256-GCM)} -> per-service GS tokens
```

## Apple Binary Locations and Disassembly

### Call Chain in `akd` -> `AppleIDAuthSupport`

```mermaid
flowchart TD
  A["akd: AKAppleIDAuthenticationService<br/>authenticateWithContext:completion:"] --> B["_verifyUsername:password:context:completion:"]
  B --> C["AKSRPService<br/>performSRPContractWithContext:"]
  C --> D["AppleIDAuthSupport:<br/>_AppleIDAuthSupportAuthenticate"]
  D --> E["_stateClientNeg1 (init)<br/>_stateClientNeg2 (complete)<br/>_stateClientNeg3 (verify + spd)"]
  A --> F["_fetchTokensForServiceIDs:..."]
  F --> G["AppleIDAuthSupport:<br/>_AppleIDAuthSupportCopyAppTokensOptions"]
```

### Key C Symbols in `AppleIDAuthSupport`

| Symbol | Role |
| --- | --- |
| `_AppleIDAuthSupportCreate` | Initializes SRP with `ccsha256_di()`, `ccsrp_gp_rfc5054_2048()`, `ccsrp_client_set_noUsernameInX()` |
| `_stateClientNeg1` | Builds `o="init"` request (`A2k`, `ps`, `u`, `cpd`) |
| `_stateClientNeg2` | Runs `__AppleIDAuthSupportPBKDF2SRP`, calls `ccsrp_client_process_challenge`, emits `M1` |
| `_stateClientNeg3` | Verifies `M2`, checks `np` HMAC, decrypts `spd` with AES-256-CBC |
| `_SRPCreateSessionKey` | Computes `HMAC-SHA256(K, label)` for `"HMAC key:"`, `"extra data key:"`, `"extra data iv:"` |
| `_AppleIDAuthSupportCopyAppTokensOptions` | Sends `o="apptokens"` with `_CreateAppTokensChecksum`, decrypts `et` |
| `-[AIASRequest initWithURL:...]` | Sends `POST` with `Content-Type: text/x-xml-plist` and `{Header:{Version:"1.0.1"}}` |

### Annotated ARM64 Disassembly

```armasm
; AppleIDAuthSupport: _AppleIDAuthSupportCreate
bl      _ccsha256_di                      ; x0 = SHA-256 digest info
bl      _ccsrp_gp_rfc5054_2048            ; x1 = RFC 5054 2048-bit (N, g) group
mov     x2, x0
mov     x0, x19                           ; ccsrp_ctx_t *
bl      _ccsrp_ctx_init                   ; bind SHA-256 + RFC 5054 2048-bit
mov     x0, x19
mov     w1, #1
bl      _ccsrp_client_set_noUsernameInX   ; x = H(salt || H(":" || p)) with empty username
```

```armasm
; AppleIDAuthSupport: _stateClientNeg3 (spd AES-256-CBC key and IV derivation)
adrp    x1, "extra data key:"@PAGE
add     x1, x1, "extra data key:"@PAGEOFF
mov     x0, x19                           ; SRP context holding shared key K
bl      _SRPCreateSessionKey              ; key = HMAC-SHA256(K, "extra data key:") (32 B)
mov     x21, x0
adrp    x1, "extra data iv:"@PAGE
add     x1, x1, "extra data iv:"@PAGEOFF
mov     x0, x19
bl      _SRPCreateSessionKey              ; iv  = HMAC-SHA256(K, "extra data iv:")[0..16]
```

## Step-by-Step Reimplementation Procedure

### Step 1: SRP Init (`o = "init"`)

1. Use the RFC 5054 2048-bit safe prime `N` (`ac6bdb41324a9a9b...111f9e4aff73`, 256 bytes, defined verbatim in `src/srp.rs::N_HEX`) and generator `g = 2`.
2. Generate a random 2048-bit private ephemeral `a` and compute `A = g^a mod N` (256 bytes, big-endian).
3. Cap server-supplied PBKDF2 iterations at `1,000,000` (`MAX_SRP_ITERATIONS`) to prevent CPU exhaustion.
4. Send `POST https://gsa.apple.com/grandslam/GsService2` with `Content-Type: text/x-xml-plist` and these HTTP headers:

```http
POST /grandslam/GsService2 HTTP/1.1
Host: gsa.apple.com
Content-Type: text/x-xml-plist
Accept: */*
Accept-Encoding: gzip
X-Apple-I-Auth-Type: 0
X-Apple-I-Client-Bundle-Id: com.apple.iCloudHelper
X-MMe-Client-Info: <MacBookPro18,3> <macOS;15.0;24A335> <com.apple.AuthKit/1 (com.apple.akd/1.0)>
X-Apple-I-MD-M: {MID}
X-Apple-I-MD: {OTP}
X-Apple-I-MD-RINFO: {decimal_routing_info}
X-Apple-I-MD-LU: {local_user_uuid}
```

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Header</key>
  <dict><key>Version</key><string>1.0.1</string></dict>
  <key>Request</key>
  <dict>
    <key>o</key><string>init</string>
    <key>u</key><string>user@example.com</string>
    <key>ps</key><array><string>s2k</string><string>s2k_fo</string></array>
    <key>A2k</key><data>{base64(A)}</data>
    <key>cpd</key>
    <dict>
      <key>bootstrap</key><true/>
      <key>icscrec</key><true/>
      <key>pbe</key><false/>
      <key>prkgen</key><true/>
      <key>svct</key><string>iCloud</string>
      <key>loc</key><string>en_US</string>
      <key>X-Apple-I-Client-Time</key><string>{ISO-8601 UTC}</string>
      <key>X-Apple-I-MD</key><string>{OTP}</string>
      <key>X-Apple-I-MD-M</key><string>{MID}</string>
      <key>X-Apple-I-MD-RINFO</key><string>{rinfo}</string>
      <key>X-Apple-I-MD-LU</key><string>{local_user_uuid}</string>
      <key>X-Mme-Device-Id</key><string>{unique_device_id}</string>
    </dict>
  </dict>
</dict>
</plist>
```

### Step 2: Password Derivation and Proof (`o = "complete"`)

```python
# 1. Derive password secret p (matches __AppleIDAuthSupportPBKDF2SRP)
h = sha256(password.encode("utf-8"))
if sp == "s2k_fo":
    h = h.hex().encode("ascii")           # 64 lowercase hex ASCII bytes
p = pbkdf2_hmac("sha256", h, salt, iterations, dklen=32)

# 2. Compute SRP-6a values with noUsernameInX enabled (minimal big-endian A, B, S; 256-byte padded g)
x  = sha256(salt + sha256(b":" + p))
k  = sha256(N_be + pad256(g_be))
u  = sha256(pad256(A) + pad256(B))
S  = pow(B - k * pow(g, x, N), a + u * x, N)
K  = sha256(min_be(S))
M1 = sha256((sha256(N_be) ^ sha256(pad256(g_be))) + sha256(username.encode()) + salt + min_be(A) + min_be(B) + K)
```

Send `o = "complete"` with `u`, `c`, `M1`, and a fresh `cpd` (new OTP and timestamp, same `X-Mme-Device-Id` and `X-Apple-I-MD-LU`).

### Step 3: Verify `M2` and Decrypt `spd`

```python
assert M2 == sha256(A + M1 + K)
aes_key = hmac_sha256(K, b"extra data key:")          # 32 bytes
aes_iv  = hmac_sha256(K, b"extra data iv:")[:16]      # 16 bytes
raw     = strip_pkcs7_or_whitespace(aes_256_cbc_decrypt(aes_key, aes_iv, response["spd"]))
# Plaintext is either a binary plist ("bplist00") or a bare XML <dict> fragment.
spd     = plist_loads(raw if raw.startswith(b"bplist") else b'<?xml version="1.0"?><plist version="1.0">' + raw + b"</plist>")
```

> [!TIP]
> Check the `X-Apple-PE-Token` HTTP response header before parsing the body. Base64-decoding it produces `prefix:pet_token:expiry`. Prefer that PET token over `spd["t"]["com.apple.gs.idms.pet"]`.

| `spd` Key | Meaning |
| --- | --- |
| `adsid` | Apple `altDSID` string |
| `DsPrsId` | Numeric `dsid` string |
| `GsIdmsToken` | Master iDMS token |
| `sk` | 32-byte session key |
| `c` | Session cookie |
| `t` | Dictionary of pre-issued service tokens |

### GrandSlam Status Codes (`Response.Status.ec`)

| Code | Meaning | Required Action |
| ---: | --- | --- |
| `0` | Success | Check `Status.au` for secondary auth (`trustedDeviceSecondaryAuth`) |
| `-20101` | Wrong Apple ID password | Stop; do not retry in a tight loop |
| `-20209` | Account locked | Unlock the Apple ID on appleid.apple.com |
| `-22410` | Temporary GSA failure or rate limit | Back off and retry later |
| `-22411`, `-29004` | Invalid or stale Anisette data | Sync clock or re-provision `direct-state.json` |
| `-22421` | Account or IP throttled | Wait before sending more login requests |

### Step 4: Trusted-Device 2FA

When `Response.Status.au == "trustedDeviceSecondaryAuth"`:

```http
# 1. Trigger push notification (HTTP 401 is normal; push still sends)
GET /auth/verify/trusteddevice HTTP/1.1
Host: gsa.apple.com
X-Apple-Identity-Token: {base64(adsid + ":" + GsIdmsToken)}

# 2. Submit 6-digit code from trusted device
GET /grandslam/GsService2/validate HTTP/1.1
Host: gsa.apple.com
X-Apple-Identity-Token: {base64(adsid + ":" + GsIdmsToken)}
security-code: 123456
```

Re-run Steps 1 through 3 with the same device identity to receive full-privilege tokens.

### Step 5: Fetch Per-Service Tokens (`o = "apptokens"`)

```python
checksum = hmac_sha256(sk, b"apptokens" + adsid.encode() + b"".join(a.encode() for a in app_ids))
# POST {o: "apptokens", u: adsid, app: app_ids, t: GsIdmsToken, c: cookie, checksum: checksum, cpd: cpd}
# Decrypt Response.et (AES-256-GCM):
#   header = et[0:3]  ("XYZ" / version header)
#   iv     = et[3:19] (16-byte GCM IV)
#   ct     = et[19:-16]
#   tag    = et[-16:]
#   plaintext = aes_256_gcm_decrypt(key=sk, iv=iv, aad=header, ct=ct, tag=tag) -> plist token_dict["t"]
```

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/srp.rs` | `SrpClient`, RFC 5054 2048-bit group, `s2k` / `s2k_fo` |
| `src/grandslam.rs` | `GrandSlamClient`, `login`, `trigger_2fa`, `submit_2fa`, `fetch_app_tokens`, `decrypt_spd`, `decrypt_et` |

## Verification Checklist

- [ ] Run `cargo test srp` to verify `A`, `M1`, `M2`, and `K` against RFC 5054 vectors.
- [ ] Run `imsg login` on a test account and verify `Status.ec == 0`.
- [ ] Confirm `client.json` stores `dsid`, `adsid`, `sk`, `c`, and `service_tokens` with `0600` permissions.

---

[<- Prev: 03. NAC and Absinthe](03-nac-absinthe.md) · [Cookbook Index](README.md) · [Next: 05. MME Delegates ->](05-mme-delegates-and-tokens.md)
