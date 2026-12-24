[<- Prev: 06. IDS Registration and BAA](06-ids-registration-and-baa.md) · [Cookbook Index](README.md) · [Next: 08. Message Crypto: Pair, NGM, PQ3 ->](08-message-crypto-ngm-and-pq3.md)

# 07. Albert Activation and APNs Packed Courier Transport

| Property | Value |
| --- | --- |
| **Apple Daemons** | `mobileactivationd` (Albert), `apsd` (courier) |
| **Endpoints** | `https://albert.apple.com/deviceservices/deviceActivation?device=Windows`<br/>`https://init.push.apple.com/bag`<br/>`<1..50>-courier.push.apple.com:5223` (TLS, ALPN `apns-pack-v1`) |
| **Outputs** | RSA-1024 push key + ~758 B DER push cert + 32-byte base push token |
| **Hardware Required** | Valid Apple Push Services cert/key (`imsg import-push`) or valid FairPlay activation key (`imsg enroll-push`) |
| **Rust Module** | `src/apns.rs` |

APNs is the persistent bidirectional transport for iMessage. Every outbound message, receipt, `c=96` peer lookup, `c=150`/`c=151` MMCS request, and incoming notification travels over one TLS socket on port `5223`.

## Courier Lifecycle

```mermaid
sequenceDiagram
  participant C as Client (src/apns.rs)
  participant A as albert.apple.com
  participant P as N-courier.push.apple.com:5223

  C->>A: POST deviceActivation (FairPlay-signed CSR plist)
  A-->>C: DeviceCertificate (~758 B DER push cert)
  C->>P: TLS + ALPN "apns-pack-v1" (SNI courier.push.apple.com)
  P-->>C: Negotiated apns-pack-v1 (send_cache, recv_cache)
  C->>P: 0x07 Connect (cert, nonce, RSA-SHA1 sig, optional prev token)
  P-->>C: 0x08 ConnectAck (status=0, 32 B base push token)
  C->>P: 0x14 SetState(1) -> 0x09 Filter([]) -> 0x09 Filter(topics)
  loop Active Session
    P-->>C: 0x0A Notification (id, topic, payload)
    C->>P: 0x0B Ack (token, low32(id), status=0)
    C->>P: 0x0C KeepAlive (every 60s)
    P-->>C: 0x0D KeepAliveAck
  end
```

## Apple Binary Locations and Disassembly

| Class / Symbol in `apsd` | Role |
| --- | --- |
| `APSConnectionServer` | Multiplexes per-topic XPC clients (`com.apple.madrid`, `com.apple.private.ids`) |
| `APSCourierConnection` | Manages TLS `:5223` connection and ALPN negotiation |
| `APSPackedEncoder` / `APSPackedDecoder` | Encodes/decodes `apns-pack-v1` packets with per-connection FIFO caches |
| `APSConnectMessage` | Builds packet `0x07` (`flags=65`, `version=9`, cert, nonce, sig) |
| `APSFilterMessage` | Builds packet `0x09` with SHA-1 hashes of enabled/ignored/opportunistic/paused topics |
| `copyTokenGenerateMessageWithTopicHash:` | Builds packet `0x11` to derive per-topic push tokens (answer in `0x12`) |

### Annotated ARM64 Disassembly

```armasm
; apsd: -[APSCourierConnection _configureTLSParameters]
adrp    x1, "apns-pack-v1"@PAGE
add     x1, x1, "apns-pack-v1"@PAGEOFF
bl      _nw_tls_options_add_alpn_protocol

; apsd: -[APSConnectMessage copyMessageData]
; Connect nonce = 0x00 || u64be(unix_ms) || 8 random bytes (note 0x00 vs 0x01 in IDS!)
mov     w8, #0x00                         ; leading version byte 0x00
strb    w8, [x20]
rev     x9, x21                           ; unix_ms big-endian
str     x9, [x20, #1]
add     x0, x20, #9
mov     w1, #8
bl      _arc4random_buf                   ; 8 random bytes -> 17-byte nonce
```

## Step-by-Step Reimplementation Procedure

### Part A: Obtain an APNs Push Certificate

Apple's courier requires an Apple-signed RSA-1024 push client certificate. Two paths produce `push_identity.json`:

1. **Import an existing Apple Push Services identity (recommended):** Export a valid APNs client certificate and private key (for example from a Mac's `/Library/Keychains/apsd.keychain` or iOS device) and run `imsg import-push <cert> <key> --connect`.
2. **Mint via Albert (`imsg enroll-push`):**
   - Generate an RSA-1024 keypair in bigint math (`ring` refuses RSA keys under 2048 bits).
   - Build a PKCS#10 CSR (`sha256WithRSAEncryption`) with subject `C=US, ST=CA, L=Cupertino, O=Apple Inc., OU=iPhone, CN=<lowercase-uuid>` (`C` as `PrintableString`, all other fields as `UTF8String`).
   - Build `ActivationInfoXML` XML plist bytes (`<data>` blob, not `<string>`): `ActivationState="Unactivated"`, `BuildVersion="10.6.4"`, `ProductVersion="10.6.4"`, `ProductType="windows1,1"`, `DeviceClass="Windows"`, `SerialNumber="WindowSerial"`, random lowercase UUID `UniqueDeviceID` and `ActivationRandomness`, and `DeviceCertRequest=<data PEM CSR>`.
   - Sign `ActivationInfoXML` with RSA PKCS#1 v1.5 + SHA-1 using a valid FairPlay activation key (`IMSG_ALBERT_FAIRPLAY_KEY_B64` / `IMSG_FAIRPLAY_KEY_PATH`) and attach its certificate chain (`IMSG_ALBERT_FAIRPLAY_CERT_CHAIN_B64` / `IMSG_FAIRPLAY_CERT_CHAIN_PATH`) alongside `ActivationInfoComplete=true`.
   - `POST` form field `activation-info` to `https://albert.apple.com/deviceservices/deviceActivation?device=Windows`.
   - Parse `<Protocol>` XML plist inside the response and decode `device-activation.activation-record.DeviceCertificate` (ASCII PEM bytes inside `<data>`) into DER (~758 bytes).

> [!WARNING]
> Apple's `albert.apple.com` rejects expired or revoked FairPlay activation certificates with `ErrorKey=SIGNATURE_VERIFICATION_FAILED`. `imsg` does not bundle expired third-party activation keys; use `imsg import-push` or provide your own valid FairPlay activation material via environment variables.

Use a dedicated 3-year Apple Push Services certificate with no running `apsd` daemon sharing it. Legacy 1-year Windows Albert certificates connect to courier but do not receive `com.apple.madrid` `c=97` query replies. Do not reuse a push certificate from an account that received an IDS `6005` or `6009` block.

Discover active courier host pools live from `https://init.push.apple.com/bag` (flat XML plist returning `APNSCourierHostname = "courier.push.apple.com"` and `APNSCourierHostcount = 50`).

### Part B: TLS and Packed Framing (`apns-pack-v1`)

> [!IMPORTANT]
> Offer only `apns-pack-v1` and set `check_selected_alpn = false`. Apple responds with `apns-pack-v1:<send_cache>:<recv_cache>`, which does not exact-match the offered string. Reject `apns-security-v3` or missing ALPN.

```python
# Every packed packet on TLS port 5223:
packet = bytes([command]) + encode_body_len(len(body)) + body

# encode_body_len(n):
#   n < 255  -> bytes([n])
#   n >= 255 -> b"\xff" + protobuf_varint(n - 255)
```

#### Complete `apns-pack-v1` Attribute and Value Bit Grammar

Each attribute inside `body` starts with a 1-byte `tag` that selects key encoding and value caching (`kcache` is a fixed 32-entry FIFO table; `vcache` is a byte-budget FIFO table capped at the negotiated `apns-pack-v1:<send>:<recv>` byte limits, default `4096`, charging `encoded_len + 32` bytes per entry):

| `attr_tag` Bitmask | Meaning |
| --- | --- |
| `tag & 0x80 != 0` | Value is an 8-bit tagged varint index into `vcache` (`vcache[len - 1 - idx]`) |
| `tag & 0x40 != 0` | Insert the decoded literal value into `vcache` (evict oldest FIFO while total bytes exceed limit) |
| `tag & 0x20 != 0` | Key is a direct 5-bit back-reference index into the 32-entry `kcache` (`tag & 0x1F`, `0..=31`, no continuation varint) |
| `tag & 0x10 != 0` | Key is literal bytes (`len = read_tagged_varint(4, tag) + 1`), inserted into the 32-entry `kcache` |
| `tag & 0x30 == 0` | Key is a single inline 4-bit field ID (`tag & 0x0F`, e.g., `1..15`) |

When `tag & 0x80 == 0`, a literal packed value follows, dispatched by its top 2 bits (`vtag >> 6`):

| `vtag` Pattern | Type | Payload Decoding |
| --- | --- | --- |
| `0b00xxxxxx` (`0x00..0x3F`) | Raw `Data` | `len = read_tagged_varint(6, vtag)`, followed by `len` raw bytes |
| `0b010xxxxx` (`0x40..0x5F`) | UTF-8 `String` | `len = read_tagged_varint(5, vtag)`, followed by `len` UTF-8 bytes |
| `0b100xxxxx` (`0x80..0x9F`) | Small `Int` | Inline unsigned integer `vtag & 0x1F` (`0..31`) |
| `0b1010xxxx` (`0xA0..0xAF`) | Multi-byte `Int` | `len = (vtag & 0x07) + 1` big-endian bytes; negative if `vtag & 0x08 != 0` |
| `0b1100xxxx` (`0xC0..0xCF`) | Nested `Dict` | `count = read_tagged_varint(4, vtag)` recursive `(key, val)` pairs (max depth 32, max 1024 entries) |
| `0b1101xxxx` (`0xD0..0xDF`) | Nested `Array` | `count = read_tagged_varint(4, vtag)` recursive values |
| `0xE0` / `0xE1` | `Bool` | `false` (`0xE0`) / `true` (`0xE1`) |

For `read_tagged_varint(bits, first_byte)`: if the low `bits` bits of `first_byte` are all `1` (`mask = (1 << bits) - 1`), read a 7-bit little-endian continuation varint (`read_varint`) and add `mask` to it.

- Connect to `<1..50>-courier.push.apple.com:5223` with SNI `courier.push.apple.com` and WebPKI + `Apple Root CA` roots.
- Supply a custom RSA-1024 client certificate signer supporting `RSA_PSS_SHA256` (TLS 1.3) and `RSA_PKCS1_SHA256` (TLS 1.2).

### Part C: APNs Packet Command Table

| Cmd | Name | Direction | Fields |
| :---: | --- | --- | --- |
| `0x07` | Connect | Client -> Server | `2=state(1)`, `5=flags(65)`, `16=ver(9)` (`1=prev_token` on resume; omit `12/13/14` over mTLS) |
| `0x08` | ConnectAck | Server -> Client | `1=status(0)`, `3=base_push_token(32 B)` |
| `0x09` | Filter | Client -> Server | `1=token`, `2=sha1(enabled)`, `3=ignored`, `4=opportunistic`, `5=paused` |
| `0x0A` | SendMessage | Client -> Server | `1=sha1(topic)`, `2=dest_token`, `3=payload`, `4=msg_id(Int)` |
| `0x0A` | Notification | Server -> Client | `1=token`, `2=sha1(topic)`, `3=payload(Bytes or Dict)`, `4=msg_id(Int)` **(fields `1` and `2` reversed!)** |
| `0x0B` | Ack | Bidirectional | Client ack: `1=token, 4=low32(id), 8=0`; Server ack: `4=id, 8=status(0)` |
| `0x0C` / `0x0D` | KeepAlive / Ack | Bidirectional | Empty body; send `0x0C` every 60s while idle |
| `0x0E` | NoStorage | Server -> Client | Marks end of offline queue for subscribed topics |
| `0x0F` | Flush | Client -> Server | `1=want_padding(u16)` |
| `0x11` / `0x12` | TokenGenerate | Bidirectional | Per-topic token request (`1=base_token`, `2=sha1(topic)`) |
| `0x14` | SetState | Client -> Server | `1=state(1)`, `2=0x7FFFFFFF` |
| `0x1D` | SubscribeChannel | Bidirectional | StatusKit pub-sub channel (`1=idx`, `2=proto`, `3=token`) |

> [!WARNING]
> Encode integer fields (`state`, `flags`, `ver`, `msg_id`, `status`) as `PackedValue::Int`, not raw bytes, and omit fields `12/13/14` on mTLS `0x07 Connect` (Apple rejects them with `ConnectAck status=2`). Acknowledge every incoming `0x0A` Notification immediately with `0x0B` using the low 4 bytes of field `4`. Missing or zeroed acks cause Apple to redeliver and close the connection.

### Part D: Reconnect Policy

Reconnect with capped exponential backoff (`1s, 2s, 4s, 8s, 16s, 30s`), presenting the cached 32-byte base push token and restoring `SetState(1)` -> empty `Filter` -> full `Filter`. If `ConnectAck` rotates the token, re-register IDS.

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/apns.rs` | `RsaPrivateKey`, `albert_enroll`, `obtain_push_identity`, `PushIdentity`, `Courier`, `CourierLifecycle`, `SendCache`, `pack_encode`, `pack_decode_attr` |

## Verification Checklist

- [ ] Run `cargo test apns` and `cargo test --test cleanroom_integration` to verify RSA-1024 keygen, CSR, FairPlay signature, and packed wire framing.
- [ ] Run `imsg import-push <cert> <key> --connect` (or `imsg enroll-push` with valid FairPlay activation env vars) and verify `push_identity.json` stores a ~758-byte cert and 32-byte token.
- [ ] Confirm keepalive `0x0C`/`0x0D` holds an idle session open past 90 seconds.

---

[<- Prev: 06. IDS Registration and BAA](06-ids-registration-and-baa.md) · [Cookbook Index](README.md) · [Next: 08. Message Crypto: Pair, NGM, PQ3 ->](08-message-crypto-ngm-and-pq3.md)
