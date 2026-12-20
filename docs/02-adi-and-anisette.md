[<- Prev: 01. Architecture](01-architecture-overview.md) · [Cookbook Index](README.md) · [Next: 03. NAC and Absinthe ->](03-nac-absinthe.md)

# 02. CoreADI and Anisette Provisioning

| Property | Value |
| --- | --- |
| **Apple Daemons / Libs** | `akd` (`AKNativeAnisetteService`), `libstoreservicescore.so`, `libCoreADI.so` |
| **Endpoint** | `https://gsa.apple.com/grandslam/GsService2/lookup` (bag) |
| **Outputs** | `X-Apple-I-MD` (OTP), `X-Apple-I-MD-M` (60 B MID), `X-Apple-I-MD-RINFO` |
| **Hardware Required** | No (100% pure software via ClearADI) |
| **Rust Modules** | `src/adi_provision.rs`, `src/adi_provision_direct.rs`, `src/adi_otp_direct.rs`, `src/anisette.rs` |

Apple requires Anisette headers on every GrandSlam, MME, and CloudKit request to bind requests to a provisioned machine identity.

## Provisioning Flow

```mermaid
sequenceDiagram
  participant C as Client (ClearADI)
  participant G as gsa.apple.com

  C->>G: GET /grandslam/GsService2/lookup
  G-->>C: URL bag (midStartProvisioning, midFinishProvisioning)
  C->>G: POST midStartProvisioning (empty Request)
  G-->>C: spim (347 B, v4)
  Note over C: ADIProvisioningStart(ds_id=-2, spim) -> cpim (276 B, v5)
  C->>G: POST midFinishProvisioning (cpim)
  G-->>C: ptm (487 B) + tk (16 B) + rinfo
  Note over C: ADIProvisioningEnd(session, ptm, tk) -> direct-state.json
```

## Apple Binary Locations and Disassembly

On macOS and iOS, `akd` serves Anisette over XPC (`com.apple.akd.anisette`). On cross-platform Apple clients, the same logic ships in two stripped ARM64 ELF binaries: `libstoreservicescore.so` and `libCoreADI.so`.

### Exported Entry Points in `libstoreservicescore.so`

| Function | Role | Key Arguments |
| --- | --- | --- |
| `ADIProvisioningStart` | Start machine provisioning | `ds_id` (`-2`), `spim` (347 B) -> `cpim` (276 B) + `session_id` |
| `ADIProvisioningEnd` | Complete provisioning | `session_id`, `ptm` (487 B), `tk` (16 B) -> sealed `adi.pb` |
| `ADIOTPRequest` | Compute fresh `MID` and `OTP` | `ds_id`, `adi.pb` state -> 60 B `mid` + 28/42 B `otp` |

### Annotated ARM64 Disassembly of CoreADI

Two obfuscated core functions in `libCoreADI.so` perform ~85% of provisioning work: `cvu8io98wun` (`+0xa9824`) and `vdfut768ig` (`+0xcfe58`). Both use control-flow flattening, mixed boolean-arithmetic (MBA) bignum ops, and runtime-computed constants.

```armasm
; libCoreADI.so + 0xcfda8 (vdfut768ig inner bignum VM round loop)
; x1 = pointer to 4 KB bignum limb work area; sp+0x9e8 = dispatch table struct.
0xcfda8:  ldr     x8, [sp, #0x9e8]        ; load VM state struct pointer
0xcfdac:  ldursw  x9, [x8, #0x14]         ; load current flattened block index
0xcfdb0:  eor     w10, w9, #0x5a3c        ; MBA state unmasking step
0xcfdb4:  mul     x11, x10, x12           ; nonlinear limb / state index mix
0xcfdb8:  umulh   x13, x10, x12           ; high 64 bits for multi-precision multiply
          ; ...
0xcfe58:  cbnz    w14, 0xcfda8            ; loop back (~420 iterations per call)
0xcfe5c:  ret                             ; exit after ~79 invocations per provision
```

```armasm
; libCoreADI.so + 0x2be8b4 / 0x2ca4c4 (thunk and computed jump-table dispatch)
0x2be8b4: stp     x29, x30, [sp, #-0x10]!
0x2be8b8: mov     x29, sp
          ; ...
0x2ca4c4: adr     x16, 0x2ca4e0           ; jump table base
0x2ca4c8: ldrsw   x17, [x16, x8, lsl #2]  ; signed 32-bit relative offset
0x2ca4cc: add     x16, x16, x17
0x2ca4d0: br      x16                     ; dispatch to handler block
```

`libCoreADI.so` imports no external crypto library. Its entire external boundary consists of `arc4random`, `gettimeofday`, and file descriptor I/O for `adi.pb`.

ClearADI (`src/adi_provision_direct.rs` and `src/adi_otp_direct.rs`) implements this state machine directly in pure Rust using compact constant tables (`clearadi_tables.bin`, `clearadi_consts.bin`) with no `.so` files and no CPU emulator.

## Step-by-Step Reimplementation Procedure

### Step 1: Fetch the GrandSlam URL Bag

Send an unauthenticated `GET` pinned to `Apple Root CA`:

```http
GET /grandslam/GsService2/lookup HTTP/1.1
Host: gsa.apple.com
X-MMe-Client-Info: <MacBookPro18,3> <Mac OS X;13.4.1;22F8> <com.apple.AOSKit/282 (com.apple.dt.Xcode/3594.4.19)>
User-Agent: akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0
```

Extract `urls.midStartProvisioning`, `urls.midFinishProvisioning`, and `urls.syncAnisette` from the XML plist response.

| Bag Key | Purpose |
| --- | --- |
| `urls.midStartProvisioning` | Requests the 347-byte `spim` server challenge |
| `urls.midFinishProvisioning` | Submits the 276-byte `cpim` and returns `ptm`, `tk`, and `rinfo` |
| `urls.syncAnisette` | Resynchronizes machine state when Apple returns `X-Apple-I-MD-Action: resync` |

> [!NOTE]
> AuthKit sends `Content-Type: application/x-www-form-urlencoded` with an XML plist body during provisioning. Match that header verbatim (`User-Agent: akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0`).

### Step 2: Generate Persistent Device Headers

Generate these values once per installation and keep them unchanged across all logins:

| Field | HTTP Header | Format |
| --- | --- | --- |
| `unique_device_id` | `X-Mme-Device-Id` | Uppercase UUID v4 |
| `local_user_uuid` | `X-Apple-I-MD-LU` | 64-char uppercase hex `SHA256(uuid)` |
| `adi_identifier` | Internal ADI key | 16-char lowercase hex (8 random bytes) |
| `server_friendly_description` | `X-MMe-Client-Info` | `<{hw}> <macOS;{ver};{build}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>` |
| `client_time` | `X-Apple-I-Client-Time` | UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) |
| `timezone` | `X-Apple-I-TimeZone` | Short zone abbreviation (for example `UTC` or `PST`) |
| `locale` | `X-Apple-Locale` | POSIX locale (for example `en_US`) |

> [!WARNING]
> Provisioning errors return in-band inside `Response.Status.ec` even on HTTP 200. `ec = -29002` means Apple already provisioned that `X-Mme-Device-Id` and ADI identifier pair. Generate a new pair once and persist `direct-state.json` (equivalent to the 621-byte `adi.pb`).

### Step 3: Request `spim` (`midStartProvisioning`)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Header</key><dict/>
  <key>Request</key><dict/>
</dict>
</plist>
```

Send `POST` with `Content-Type: text/x-xml-plist`. Read `Response.spim` (base64, decodes to 347 bytes, version 4).

### Step 4: Compute 276-Byte `cpim`

Run ClearADI provisioning start with `spim` and `adi_identifier`:

| Offset | Length | Field |
| ---: | ---: | --- |
| `0` | `4` | Version (`u32be = 5`) |
| `4` | `4` | Timestamp word |
| `8` | `12` | Session identifier |
| `20` | `4 + 160` | Length-prefixed encrypted client key block (`0x000000a0`) |
| `184` | `4 + 52` | Length-prefixed authenticated proof block (`0x00000034`) |
| `240` | `4 + 4` | Flags (`0x00000004`) |
| `248` | `12` | Trailer |

### Step 5: Exchange `cpim` for `ptm`, `tk`, and `rinfo`

Send `POST` to `urls.midFinishProvisioning` with `Request.cpim = base64(cpim)`. Read:

- `Response.ptm`: 487-byte provisioning token message
- `Response.tk`: 16-byte transport key
- `Response.rinfo`: routing info integer string (`X-Apple-I-MD-RINFO`)

Run ClearADI provisioning end with `(ptm, tk)` and save `direct-state.json` (`0600`).

### Step 6: Compute Per-Request `MID` and `OTP`

Before every authenticated HTTP call:

```python
client_time = utc_now_iso8601()           # e.g. "2026-12-20T12:00:00Z"
mid_60b, otp_bytes = clearadi_otp(state, client_time)
headers["X-Apple-I-Client-Time"] = client_time
headers["X-Apple-I-MD-M"]        = base64_encode(mid_60b)
headers["X-Apple-I-MD"]          = base64_encode(otp_bytes)
headers["X-Apple-I-MD-RINFO"]    = rinfo
```

### Wire Sizes and Lifecycle Actions

| Output / Header | Size / Values | Notes |
| --- | --- | --- |
| `X-Apple-I-MD-M` | 60 bytes (base64) | Machine identifier bound to the provisioned key |
| `X-Apple-I-MD` | 28 B (native `akd`) or 42 B (ClearADI) | Short-lived one-time password bound to `client_time` |
| `X-Apple-I-MD-RINFO` | Decimal integer string (for example `17106176`) | Convert 8-byte base64 routing values to big-endian `u64` decimal when GSA expects a numeric header |
| `X-Apple-I-MD-Action` | `resync` or `reprovision` | Response header from GSA signaling clock skew (`resync`) or stale `adi.pb` (`reprovision`) |

> [!CAUTION]
> Apple burns a `MID` (`MachineId does not exist in DS`) if you run repeated logins from scratch in a short window. Persist and reuse `client.json` sessions instead of logging in repeatedly.

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/adi_provision.rs` | `provision_direct`, `DeviceHeaders`, GSA bag/start/finish HTTP client |
| `src/adi_provision_direct.rs` | Pure-Rust ClearADI start and end state machines |
| `src/adi_otp_direct.rs` | Pure-Rust ClearADI OTP and 60-byte `MID` derivation |
| `src/anisette.rs` | `AnisetteProvider`, `DirectAnisette`, `MacAnisetteProvider` |
| `src/wasm_api.rs` | WebAssembly bindings (`--features adi-wasm`) |

## Verification Checklist

- [ ] Run `cargo test adi_provision` and confirm deterministic `cpim` and OTP vectors pass.
- [ ] Run `imsg provision` against `gsa.apple.com` and confirm `direct-state.json` is saved (`0600`).
- [ ] Decode `X-Apple-I-MD-M` and confirm exact length is 60 bytes.

---

[<- Prev: 01. Architecture](01-architecture-overview.md) · [Cookbook Index](README.md) · [Next: 03. NAC and Absinthe ->](03-nac-absinthe.md)
