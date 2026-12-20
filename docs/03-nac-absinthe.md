[<- Prev: 02. CoreADI and Anisette](02-adi-and-anisette.md) · [Cookbook Index](README.md) · [Next: 04. GrandSlam SRP and 2FA ->](04-grandslam-srp-and-2fa.md)

# 03. NAC and Absinthe Validation Data

| Property | Value |
| --- | --- |
| **Apple Binaries** | `IMDAppleServices` (x86-64/arm64e), `AuthKit` (`AKAbsintheSigner`) |
| **Endpoints** | `http://static.ess.apple.com/identity/validation/cert-1.0.plist`<br/>`https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/initializeValidation` |
| **Outputs** | v5 validation data (517 B / 692 b64) or v7 validation data (597 B / 796 b64) |
| **Hardware Required** | No (100% pure software) |
| **Rust Modules** | `src/nac.rs`, `src/nac_direct.rs`, `src/nac_sign_direct.rs`, `src/nac_v7.rs` |

Network Access Credential (NAC), also called Absinthe, is Apple's software DRM attestation stamp. It gates both `X-Mme-Nas-Qualify` (MME delegate login) and `validation-data` (`id-register`).

## Protocol Handshake

```mermaid
sequenceDiagram
  participant C as Client (NAC)
  participant S as static.ess.apple.com
  participant I as identity.ess.apple.com

  C->>S: GET /identity/validation/cert-1.0.plist
  S-->>C: 2-cert RSA chain (DRM Technologies A01)
  Note over C: NACInit: RSA-2048 encrypt + 72 B trailer -> 338 B request
  C->>I: POST /initializeValidation (session-info-request)
  I-->>C: session-info (698 B, bound to request randomness)
  Note over C: NACKeyEstablishment + NACSign -> 517 B (v5) or 597 B (v7)
```

## Apple Binary Locations and Disassembly

### Exported C Functions in `IMDAppleServices` (x86-64 Slice, Base `0x0`)

| Symbol | Entry VA | Impl VA | Purpose |
| --- | --- | --- | --- |
| `NACInit` | `0xb1db0` | `sub_3b5c0` (250 blocks, 37 KB) | Parse cert, collect hardware props, build 338 B request |
| `NACKeyEstablishment` | `0xb1dd0` | `sub_46f80` | Process 698 B server `session-info`, derive session keys |
| `NACSign` | `0xb1df0` | `sub_4cf00` (`func_b7d20`) | Sign payload into 517 B (v5) or 597 B (v7) stamp |
| `NACFree` | `0xb1e10` | `free` | Free output buffer |
| `NACCleanup` | `0xb1e30` | `sub_4f770` | Destroy session context |

Xref: `-[IMDAppleIDSRegistrationCenter _queueBuildingValidationDataIfNecessaryForMessage:]` invokes `NACInit`, `NACKeyEstablishment`, and `NACSign`.

### Internal Subsystems

| Subsystem | Addresses | Behavior |
| --- | --- | --- |
| Hardware collectors | `sub_392b0`, `sub_39810`, `sub_39ab0`, `sub_39430`..`39be0` | IOKit props, disk UUID, `sysctl` `hw.model` / `osversion`, serial, board-id |
| RSA-2048 core | `sub_98330` (`sub_946f0`..`sub_aa990`) | `pow(plaintext, 65537, N)` under `DRM Technologies A01` cert |
| Custom 160-bit hash | `sub_879e0` (jump table `0x8b194`) | Flattened switch (`add r13, 0x5712241a`), S-box, 256-entry nonlinear recurrence |

### Annotated x86-64 Disassembly

```nasm
; IMDAppleServices 0xb1db0 (NACInit argument validator -> tail-call)
0xb1db0:  test    rdi, rdi                ; cert pointer non-null?
0xb1db3:  je      0xb1dc4                 ; return -45047 (0xffff5409)
0xb1db5:  test    rsi, rsi                ; cert_len non-zero?
0xb1db8:  je      0xb1dc4
0xb1dba:  jmp     sub_3b5c0               ; NACInit_impl
0xb1dc4:  mov     eax, 0xffff5409         ; kNACInvalidArgument (-45047)
0xb1dc9:  ret
```

```nasm
; IMDAppleServices 0x7b810 (Mersenne mod 2^31-1 reduction, repeated 2,402x in sub_879e0)
0x7b810:  imul    rax, rcx, 0x40000001    ; multiply by 2^30 + 1
0x7b817:  sar     rax, 61                 ; quotient = x / (2^31 - 1)
0x7b81b:  imul    rdx, rax, 0x7fffffff    ; q * (2^31 - 1)
0x7b822:  sub     rcx, rdx                ; remainder = x mod (2^31 - 1)
```

```nasm
; IMDAppleServices 0x815e3 (256-byte RSA plaintext assembly loop before call 0x98330)
0x815e3:  mov     r9d, dword ptr [rbp + rbx*4 - 0x170]
0x815eb:  imul    r9d, r9d, 0x377cb295    ; lagged recurrence mask mixing
0x815f9:  mov     dword ptr [rbp + rbx*4 - 0x170], r9d
; key struct at 0x400a79: [+8] = modulus ptr (LE), [+16] = exponent 0x10001
; call 0x98330 -> textbook RSA-2048 modular exponentiation
```

## Step-by-Step Reimplementation Procedure

### Step 1: Fetch the Validation Certificate Chain

```http
GET /identity/validation/cert-1.0.plist HTTP/1.1
Host: static.ess.apple.com
```

Parse the XML plist and read `cert` (~2385 bytes, concatenated DER). From the second certificate (`DRM Technologies A01`), extract:
- 8-byte X.509 serial number
- 2048-bit RSA modulus `N` and exponent `e = 65537`

### Step 2: Build the 338-Byte `session-info-request` (`NACInit`)

1. Draw 5 random `u32` words (20 bytes) from a CSPRNG.
2. Assemble the 256-byte plaintext block with leading `0x00` byte.
3. Compute `rsa_ct = pow(plaintext, 65537, N)` (256 bytes, big-endian).
4. Append the 72-byte authenticated trailer (`src/nac_direct.rs` + `nac_p_prog.bin`).

| Offset | Length | Field |
| ---: | ---: | --- |
| `0` | `2` | Header version (`0x01 0x08`) |
| `2` | `8` | Serial number of `DRM Technologies A01` |
| `10` | `256` | RSA-2048 ciphertext block |
| `266` | `72` | Session-request trailer |

### Step 3: Exchange for 698-Byte `session-info`

```http
POST /WebObjects/TDIdentityService.woa/wa/initializeValidation HTTP/1.1
Host: identity.ess.apple.com
Content-Type: application/x-apple-plist
```

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>session-info-request</key>
  <data>{base64(338-byte request)}</data>
</dict>
</plist>
```

Extract server tail fields from the 698-byte `session-info` response:

| Slice | Length | Content |
| --- | ---: | --- |
| `si[614..634]` | `20 B` | Server attestation identifier |
| `si[634..638]` | `4 B` | Length prefix `u32be(54)` |
| `si[638..692]` | `54 B` | Server attestation signature |
| `si[692..698]` | `6 B` | Fixed trailer `57 00 4c 00 38 00` |

### Step 4: Sign Validation Data (`NACSign`)

Collect the plaintext IOKit hardware properties alongside the five obfuscated encrypted IOKit keys (`src/nac_direct.rs::NacHardwareConfig`):

| Obfuscated Key | Plaintext IOKit / NVRAM Property | Meaning |
| --- | --- | --- |
| `Gq3489ugfi` | `IOPlatformSerialNumber` | Device hardware serial number |
| `Fyp98tpgj` | `IOPlatformUUID` | Platform UUID string |
| `kbjfrfpoJU` | Root volume disk UUID | APFS root volume identifier |
| `oycqAZloTNDm` | `4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM` | 6-byte hardware ROM MAC |
| `abKPld1EcMni` | `4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:MLB` | 17-character Main Logic Board serial |

`NACSign` also includes `board-id` and `os_build`. Serialize the hardware block (1 to 380 bytes) with complementary whitening padding into a 384-byte scrambled field, then build either v5 or v7:

#### Legacy v5 Layout (517 Bytes / 692 Base64 Chars)

Used by `id-register` (`validation-data`) and legacy MME v1:

| Offset | Length | Field |
| ---: | ---: | --- |
| `0` | `1` | Outer version (`0x02`) |
| `1` | `32` | Header key material (16 B random + 16 B signature) |
| `33` | `1` | Format marker (`0x0b`) |
| `34` | `4` | Body length (`u32be = 480`) |
| `38` | `480` | 30 runs of the 16-byte block cipher over the 480-byte inner body |

#### Native v7 Layout (597 Bytes / 796 Base64 Chars)

Used by MME v2 (`POST /setup/signin/v2/login`, emitted by `AKAbsintheSigner` and parsed strictly in `src/nac_v7.rs`):

| Section | Offset | Length | Field |
| --- | ---: | ---: | --- |
| **Outer header (37 B)** | `0` | `1` | Outer version (`0x02`) |
| | `1` | `16` | Fresh random nonce |
| | `17` | `16` | Outer 16-byte signature |
| | `33` | `4` | `blob_len` (`u32be = 560`, multiple of 16) |
| **Encrypted inner blob (560 B)** | `0` | `1` | Inner version (`0x07`) |
| | `1` | `4` | Inner marker (`u32be = 1`) |
| | `5` | `4 + 384` | `u32be(384)` + scrambled hardware field |
| | `393` | `4 + N` | `u32be(len)` + UTF-8 `X-MMe-Client-Info` string |
| | `397 + N` | `4 + M` | `u32be(len)` + attestation (`0x01 \|\| id[20] \|\| u32be(54) \|\| sig[54]`) |
| | tail | `0..15` | Zero padding to 16-byte alignment (35 cipher blocks total) |

```python
# Format A: Legacy v5 (517 bytes / 692 base64 chars) — used by id-register and MME v1
# 30 runs of the 16-byte block cipher over the 480-byte inner body.
vd_v5 = b"\x02" + header_key_32b + b"\x0b" + u32be(480) + cipher_blocks(body_480b)

# Format B: Native v7 (597 bytes / 796 base64 chars) — used by MME v2 (AKAbsintheSigner)
# 35 runs of the same 16-byte block cipher over the 560-byte inner body (zero-padded to 16 B).
attestation = b"\x01" + si[614:634] + u32be(54) + si[638:692]
inner_v7 = pad16_zero(
    b"\x07" + u32be(1)
    + u32be(384) + scrambled_hw_384b
    + u32be(len(client_info)) + client_info   # must match HTTP X-MMe-Client-Info verbatim
    + u32be(len(attestation)) + attestation
)
```

> [!IMPORTANT]
> On MME v2, Apple compares the `X-MMe-Client-Info` string inside the v7 stamp against the HTTP header and Anisette identity. A mismatch returns `ICLOUD_UNSUPPORTED_DEVICE`.

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/nac.rs` | `NacProvider`, `PureRustNacProvider` (`generate_validation_data`, `generate_validation_data_v7`) |
| `src/nac_direct.rs` | Direct X.509 RSA-2048 parser and 338-byte request builder |
| `src/nac_sign_direct.rs` | Direct v5 (517 B) and v7 (597 B) cipher signer |
| `src/nac_v7.rs` | Strict v7 binary parser and `build_validation_v7` |

## Verification Checklist

- [ ] Run `cargo test nac` and confirm all `fixture.json`, `direct_session.json`, `direct_sign.json`, and v7 tests pass.
- [ ] Fetch `cert-1.0.plist`, build a fresh 338-byte request, and verify `initializeValidation` returns 698 bytes.
- [ ] Verify v5 output length is 517 bytes and v7 embeds the exact `X-MMe-Client-Info` header string.

---

[<- Prev: 02. CoreADI and Anisette](02-adi-and-anisette.md) · [Cookbook Index](README.md) · [Next: 04. GrandSlam SRP and 2FA ->](04-grandslam-srp-and-2fa.md)
