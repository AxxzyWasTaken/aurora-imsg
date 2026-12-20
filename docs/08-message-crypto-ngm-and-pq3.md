[<- Prev: 07. APNs Courier Transport](07-apns-courier-transport.md) · [Cookbook Index](README.md) · [Next: 09. iMessage Wire and Features ->](09-imessage-wire-and-features.md)

# 08. End-to-End Message Encryption (Pair, NGM-EC, and PQ3 / Tetra)

| Property | Value |
| --- | --- |
| **Apple Framework** | `MessageProtection.framework` |
| **Protocols** | Legacy Pair (`E="pair"`), NGM-EC (`E="pair-ec"`), PQ3 / Tetra (`E="pair-tetra"`) |
| **Primitives** | ML-KEM-1024, ML-KEM-768, P-256 ECDH/ECDSA, HKDF-SHA384, AES-256-CTR, RSA-1280 OAEP |
| **Hardware Required** | No (software ML-KEM and P-256) |
| **Rust Modules** | `src/ngm.rs`, `src/ngm_ec.rs`, `src/tetra.rs`, `src/tetra_session.rs`, `src/p256.rs` |

Every iMessage payload is sealed separately per recipient device (and per sender's own other devices), choosing the highest protocol supported by that device in `id-query`.

![PQ3 / Tetra Ratchet](../media/pq3-ratchet.svg)

## Apple Binary Locations and Disassembly

| Symbol in `MessageProtection` | Address / Kind | Role |
| --- | --- | --- |
| `-[NGMTetraRegistrationSignatureFormatter signedData]` | ObjC method | Formats PQ3 registration prekey signature blob |
| `TetraRatchetState.deriveRootAndChainKey` | `0x20e0f1c94` | Double HMAC-SHA384 + 64 B direct HKDF-Expand-SHA384 |
| `TetraPBPadding.paddingBytesToAdd(for:)` | `0x20e105224` | Appends protobuf field `15` (`0x7a`) random 16 B alignment padding |
| `TetraMessageSignerFormatter.init(message:)` | `0x20e106980` | Builds signed byte buffer for `TetraPB_TetraMessage` |
| `TetraSymmetric.deriveSymmetricSenderAuthenticationMode` | Swift method | Direct `HKDF.expand<SHA384>` -> 16 B IV + 32 B AES-256 key |
| `HKDFRatchet.ratchet(key:index:)` | rodata `0x20e11e4a0` | Symmetric ratchet (`MessageKeyDerivation` / `ChainKeyDerivation`) |
| `+[NGMTimeBasedEvaluations shouldRekeyIfLastRekeyFrom:]` | ObjC class method | Triggers ML-KEM-768 refresh when age `> 604800s` (7 days) |
| `-[NGMMessageSignatureFormatter initWithDHOutput:...]` | ObjC method | Formats classical NGM-EC signed blob |

### Annotated ARM64 Disassembly (`0x20e0f1c94`)

```armasm
; MessageProtection 0x20e0f1c94: TetraRatchetState.deriveRootAndChainKey
; r1   = HMAC-SHA384(key = previousRoot, data = ecdhSS)
; r2   = HMAC-SHA384(key = kemSS,        data = r1)    ; kemSS is the HMAC key!
; rkCK = HKDF-Expand-SHA384(PRK = r2, info = "Tetra-v1.0-RootKeyDerivation-" || dst, L = 64)
mov     x0, x19                           ; key = previousRoot (32 zero bytes at start)
mov     x1, x20                           ; data = ecdhSS
bl      _CryptoKit_HMAC_SHA384            ; x0 = r1 (48 bytes)
mov     x21, x0
mov     x0, x22                           ; key = kemSS (ML-KEM-1024/768 secret, or empty)
mov     x1, x21                           ; data = r1
bl      _CryptoKit_HMAC_SHA384            ; x0 = r2 (48 bytes PRK)
adrp    x1, "Tetra-v1.0-RootKeyDerivation-"@PAGE
add     x1, x1, "Tetra-v1.0-RootKeyDerivation-"@PAGEOFF
mov     w2, #64                           ; disjoint rootKey[0..32] + chainKey[32..64]
bl      _CryptoKit_HKDF_SHA384_expand     ; direct Expand (no Extract stage)
```

## Protocol 1: Legacy Pair (`E = "pair"`)

Device public identity (`public-message-identity-key`, 249 bytes):

```protobuf
// ASN.1 DER SEQUENCE (0x30) {
//   [1] (tag 0x81) = u16be(65)  || 0x04 || X(32) || Y(32)   // ECDSA P-256 signing key
//   [2] (tag 0x82) = u16be(172) || PKCS#1 RSAPublicKey DER  // RSA-1280 encryption key
// }
```
Use context-specific primitive tags `0x81` and `0x82`. Standard `OCTET STRING` (`0x04`) tags fail `identityservicesd` public-identity parsing.

```python
id_hash  = sha256(content_1 + content_2)
seed     = os.urandom(11)
hm       = hmac_sha256(seed, M + b"\x02" + hash_A + hash_B)
aes_key  = seed + hm[:5]                                # 16 bytes
C        = aes_128_ctr(aes_key, iv=b"\x00" * 15 + b"\x01", data=M)
rsa_body = rsa_oaep_sha1_encrypt(B.rsa, aes_key + C[:100])   # 160 bytes
body     = rsa_body + C[100:]
sig      = ecdsa_p256_sha1_der(A.ec, body)
payload  = b"\x02" + u16be(len(body)) + body + bytes([len(sig)]) + sig
```

## Protocol 2: Classical NGM-EC (`E = "pair-ec"`)

```python
dh       = ecdh_p256(eph_sk, peer_prekey_pub)
ct       = ngm_ec_encrypt(dh, inner_protobuf)
sig_blob = dh + peer_prekey_pub + eph_pub + peer_device_pub + ct
sig_64b  = ecdsa_p256_sha256_raw_rs(our_device_sk, sig_blob)
# Wrap in NGMPBOuterMessage { payload=1, ephemeral_pub=2, signature=3 }
```

## Protocol 3: PQ3 / Tetra (`E = "pair-tetra"`)

### 1. Registration Prekey (`PreKeyData`, 1749 bytes)

```python
# Classical EC prekey signature (raw 64-byte r||s, ECDSA-P256-SHA256)
ec_sig = sign_device_key(b"NGMPrekeySignature" + ecdh_prekey_32b + f64le(timestamp))

# PQ3 ML-KEM-1024 prekey signature (tetra_version = 13 on iOS 18, 15 on macOS 26)
pq_sig = sign_device_key(
    b"com.apple.Tetra.Registration"
    + kyber1024_pub_1568b
    + ecdh_prekey_32b
    + f64le(timestamp)
    + u32le(tetra_version)
)

# 16-byte prekey bundle hash (TetraRegistration.computeKeysHash, protobuf field 8)
# Recover 64-byte (X || Y) from compact X using Apple's y <= p - y convention.
ecdh_raw_64b = decompress_p256_compact_min_y(ecdh_prekey_32b)
prekeys_bundle_hash = sha384(ecdh_raw_64b + kyber1024_pub_1568b + pq_sig)[:16]
```

### 2. Root, Chain, and Message Key Schedule

```python
# Session start DST (TetraStart-):
init_dst = (
    conversation_dst
    + b"TetraStart-"
    + receiver_ecdh_pub_32b
    + sender_ecdh_pub_32b
    + u32be(len(kem_encap)) + kem_encap
    + u32be(len(kyber1024_pub)) + kyber1024_pub
)

# Session start: prev_root = b"\x00" * 32, dst = init_dst
# Later ratchet: prev_root = current_root, dst = conversation_dst + b"TetraRatchet-" + ..., kem_ss = b"" on DH-only step
r1        = hmac_sha384(key=prev_root, data=ecdh_ss)
r2        = hmac_sha384(key=kem_ss,    data=r1)
rk_ck     = hkdf_expand_sha384(prk=r2, info=b"Tetra-v1.0-RootKeyDerivation-" + dst, length=64)
root_key  = rk_ck[:32]
chain_key = rk_ck[32:64]

# Symmetric ratchet at 0-based index i (big-endian u32)
msg_key   = hkdf_expand_sha384(chain_key, b"Tetra-v1.0-SymmetricRatchet-MessageKeyDerivation" + u32be(i), 32)
next_ck   = hkdf_expand_sha384(chain_key, b"Tetra-v1.0-SymmetricRatchet-ChainKeyDerivation"   + u32be(i), 32)

# AES-256-CTR keying and 16-byte messageKeyIndicator (separate direct HKDF-Expand calls)
keying    = hkdf_expand_sha384(msg_key, b"Tetra-v1.0-SymmetricLayer-AES-CTR-Keying", 48)
aes_iv    = keying[:16]
aes_key   = keying[16:48]
indicator = hkdf_expand_sha384(msg_key, b"Tetra-v1.0-SymmetricLayer-MessageKeyIndicator", 16)
```

### 3. `TetraPB_TetraMessage` Protobuf Schema and Padding

Apple's SwiftProtobuf serializer emits `TetraPB_TetraMessage` fields in traversal order **`1, 4, 2, 3, 5, 6, 7, 8, 9, 10`** (field `4` precedes fields `2` and `3`):

```protobuf
message TetraPB_TetraMessage {
  optional uint32 messageVersion       = 1;  // 13 (iOS 18) or 15 (macOS 26)
  optional bytes  ciphertext           = 2;  // AES-256-CTR(padded TetraInnerMessage)
  optional bytes  signature            = 3;  // 64-byte raw ECDSA-P256-SHA256 (r || s)
  optional bytes  ecdhPublicKey        = 4;  // 32-byte compact X coordinate (emitted before #2!)
  optional bytes  kemPublicKey         = 5;  // 1184-byte ML-KEM-768 ratchet pubkey (on KEM refresh)
  optional bytes  kemEncap             = 6;  // 1568-byte (ML-KEM-1024 init) or 1088-byte (ML-KEM-768)
  optional uint32 messageIndex         = 7;  // 0-based index in current symmetric chain
  optional bytes  usedRegisteredKeys   = 8;  // 16-byte prekeys_bundle_hash (initiation only)
  optional bytes  messageKeyIndicator  = 9;  // 16-byte HKDF indicator for fast skipped-key lookup
  optional uint32 messageCounter       = 10; // Total messages in epoch (excluded from signature)
}
```

1. Encode `TetraInnerMessage { plaintext = 1, ktGossipData = 2 }`.
2. If not 16-byte aligned, append protobuf field `15` wire-type `2` (`0x7a || varint(pad_len) || random_bytes(pad_len)`). If only 1 byte remains to the boundary, add 17 bytes.
3. Encrypt with `AES-256-CTR(aes_key, aes_iv)`.
4. Sign with sender's NGM P-256 device key (`ECDSA-P256-SHA256`, raw 64-byte `r || s`):

```python
authenticated_data = b"com.apple.madrid"
sig_blob = (
    b"com.apple.Tetra.MessageSignature"
    + u32be(message_version)
    + u32be(len(ciphertext))         + ciphertext
    + u32be(len(authenticated_data)) + authenticated_data
    + message_key_indicator_16b
    + ecdh_pub_compact_32b
    + u32le(message_index)           # LITTLE-ENDIAN!
    + u32be(len(kem_pub))            + kem_pub
    + u32be(len(kem_encap))          + kem_encap
    + u16be(len(prekeys_hash))       + prekeys_hash
)
```

> [!WARNING]
> `messageIndex` is **little-endian (`u32le`)** inside the signature blob, while all length prefixes are big-endian (`u32be`, and `u16be` for `prekeysBundleHash`). `messageCounter` (field 10) is excluded from the signature.

### 4. Security and Ratchet Rules

> [!IMPORTANT]
> Enforce these four invariants to preserve PQ3 security and Apple peer compatibility:
> 1. **No downgrade:** If a peer advertises PQ3 and prekey verification fails, skip that device.
> 2. **ML-KEM-768 refresh:** Rotate the KEM-768 ratchet keypair when the counter reaches `100` or age exceeds `604800` seconds (7 days).
> 3. **Out-of-order delivery:** Cache up to `50000` skipped message keys and delete each key immediately on use.
> 4. **Forward secrecy on disk:** Never write an initial chain key to `store.json`; persist only the live chain head and unconsumed skipped keys.

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/ngm.rs` | `NgmIdentity`, ML-KEM-1024 prekey generation, `build_prekey_data`, `kt_loggable_data` |
| `src/ngm_ec.rs` | Classical NGM-EC seal and open |
| `src/tetra.rs` | Root/chain KDF, `HKDFRatchet`, `pad_message`, `TetraWireMessage`, `signed_message_data` |
| `src/tetra_session.rs` | `TetraSessionState`, `TetraSessionStore`, crossed-ratchet recovery, KEM-768 refresh |

## Verification Checklist

- [ ] Run `cargo test tetra` and `cargo test ngm` to verify initiation, symmetric ratchet, DH ratchet, KEM-768 refresh, and skipped keys.
- [ ] Verify `build_prekey_data()` outputs 1749 bytes and self-verifies both signatures.
- [ ] Verify tampered ciphertexts fail signature checks before decryption runs.

---

[<- Prev: 07. APNs Courier Transport](07-apns-courier-transport.md) · [Cookbook Index](README.md) · [Next: 09. iMessage Wire and Features ->](09-imessage-wire-and-features.md)
