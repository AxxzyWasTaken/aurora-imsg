[<- Prev: 10. MMCS Attachments](10-mmcs-attachments.md) · [Cookbook Index](README.md) · [Next: 12. KT, SenderKey, and Ecosystem ->](12-key-transparency-sender-key-and-ecosystem.md)

# 11. CloudKit Messages in iCloud, PCS, CKKS, and Escrow

| Property | Value |
| --- | --- |
| **Apple Frameworks** | `MessagesCloudSync`, `ProtectedCloudStorage`, `CloudKit` / `cloudd`, `Security` / `secd` |
| **Containers** | `com.apple.messages.cloud`, `com.apple.photos.cloud`, `com.apple.security.keychain` |
| **Crypto** | 3-level PCS unwrap (ECDH + HKDF + AES-GCM/SIV), 4096-bit Escrow SRP, P-384 Octagon |
| **Hardware Required** | No (requires PCS service key or CKKS / Escrow unlock) |
| **Rust Modules** | `src/cloudkit.rs`, `src/pcs*.rs`, `src/ckks.rs`, `src/escrow*.rs`, `src/octagon_join.rs`, `src/photos.rs` |

Messages in iCloud stores synchronized chats, messages, attachments, edits, and recently-deleted records in CloudKit private zones encrypted with Protected Cloud Storage (PCS) keys.

## Three-Level PCS Key Unwrap Chain

```mermaid
flowchart LR
  A["PCS Service Key<br/>pcs_messages3.bin<br/>(or CKKS / Escrow SRP)"] -->|ECDH + HKDF unwrap| B["Zone Private Key<br/>zone.protection_info<br/>(messageManateeZone)"]
  B -->|unwrap_record| C["32 B Record Key<br/>record_protection_info"]
  C -->|"AES-128-GCM (12 B tag)<br/>AAD: header + field_tag"| D["Plaintext Fields<br/>msgProto, chatID, sender, guid, time"]
```

## Apple Binary Locations and CloudKit Zones

### CloudKit Zones in `MessagesCloudSync`

| Zone Name | Change Token Key | Record Contents |
| --- | --- | --- |
| `chatManateeZone` / `chat1ManateeZone` | `chat1ChangeToken` | `ChatRecord` (participants, display name, group ID) |
| `messageManateeZone` | `messagesChangeToken` | `MessageRecord` (`msgProto`, `chatID`, `sender`, `guid`, `time`) |
| `attachmentManateeZone` | `attachmentZoneChangeToken` | `AttachmentRecord` (metadata + MMCS asset reference) |
| `messageUpdateZone` | `messageUpdateZone` | `MessageUpdateRecord` (edits, unsends, tapbacks) |
| `recoverableMessageDeleteZone` | `recoverableMessageChangeToken` | `RecoverableMessageRecord` (Recently Deleted items) |
| `scheduledMessageZone` | `scheduledMessageChangeToken` | `ScheduledMessage` (Send Later queue) |

### Import Pipeline in `MessagesCloudSync`

```mermaid
flowchart TD
  A["IMDMessagesSyncCoordinator<br/>initiateSync:forceRunNow:reply:"] --> B["SyncPreReqsVerifierStep<br/>checkForManateeKeys"]
  B --> C["RecordZoneReader<br/>RecordRetrieveChangesRequest + CKServerChangeToken"]
  C --> D["PCS 3-Level Unwrap + AES-GCM Field Decrypt"]
  D --> E["ImportCoordinator -> DatabaseImporter -> IMMessageItem"]
```

## Step-by-Step Reimplementation Procedure

### Step 1: Authenticate to CloudKit (`ck_app_init`)

1. Use `mmeAuthToken` and `dsid` from MME delegate login (Chapter 05) plus fresh Anisette headers.
2. Initialize the container (`com.apple.messages.cloud` or `com.apple.photos.cloud`) to obtain `cloudKitDatabaseUrl` (append `/api/client` if absent) and `cloudKitUserId` (`owner_id`).
3. Frame CloudKit protobuf RPCs (`proto/apple_cloudkit.proto`) as length-delimited `RequestOperation` messages, sending `X-CloudKit-UserId: <owner_id>` (not numeric `dsid`) and `X-CloudKit-ProtocolVersion` on every request.

### Step 2: Obtain the PCS Service Private Key

| Source | Path / Module | Notes |
| --- | --- | --- |
| Local export | `<state_dir>/pcs_messages3.bin` (`0600`) | 96-byte `pubx \|\| priv_scalar` exported once from a signed-in device |
| CKKS unlock | `src/ckks.rs`, `src/octagon_join.rs` | Reads `PCS iMessage - <id>` from `ProtectedCloudStorage` CKKS zone via TLK |
| Escrow SRP | `src/escrow*.rs`, `src/srp_escrow.rs` | 4096-bit SRP against `escrowProxyUrl` with device passcode / recovery key |

> [!CAUTION]
> Apple enforces strict attempt limits on iCloud Keychain Escrow SRP. Prefer an exported PCS key or Octagon TLK whenever available.

### Step 3: Unwrap Zone, Record Key, and Encrypted Fields

#### PCS Wire Formats and Verbatim KDF Labels

PCS derives keys with **NIST SP 800-108 counter-mode HMAC-SHA256**:

```python
# NIST SP 800-108 KDF (src/pcs.rs):
# K(i) = HMAC-SHA256(key, u32be(i) || label || 0x00 || context || u32be(out_len * 8))
```

> [!IMPORTANT]
> Apple's `__PCSCreateDerivedKey` passes an empty context (`b""`) with these exact 20-byte KDF labels:
> - `"encryption key key m"` — field encryption key derivation
> - `"master key id labell"` — master key identifier derivation
> - `"wrapping key wrap me"` — V1 asset wrapping key derivation
> - `"MsaeEooevaX fooo 012"` — zone share-key KDF when signature version != 5

| Layer | Binary Wire Layout and Crypto Primitives |
| --- | --- |
| **Zone & Record Wrap (`src/pcs_zone.rs`)** | **RFC 6637 OpenPGP ECC**: zone `protection_info` wraps DER tag `0x61` (`APPLICATION 1`) around Apple CoreCrypto compact x-only 83-byte MPIs (`0x01 0x00 \|\| x(32 B) \|\| 0x30 \|\| 48 B AES-KW`) or 65-byte uncompressed points + SHA-256 KDF using `b"fingerprint"` zero-padded to 20 bytes + **RFC 3394 AES-128 Key Wrap** + 40-byte padded frame (`sym_alg = 0x01` or `0x07`, 16-bit additive checksum, PKCS#5 pad). |
| **PCS v3 Field Ciphertext (`src/pcs.rs`)** | `[0x03][keyid1 (2 B)][len (1 B)][keyid2 (len B)][iv (12 B)][gcm_tag (12 B)][aes_128_gcm_ct]`. Compute GCM AAD as `header_bytes \|\| field_tag`. |
| **PCS KeyEnvelope (`src/pcs_envelope.rs`)** | 12-byte header `[0x03][keyid4 (4 B)][0x02][..]` + 16 B IV + ciphertext + 16 B tag. `PCSKeyEnvelopeDecrypt` uses AAD `"payload"`, unwraps seed with **AES-SIV** (`com.apple.ProtectedCloudStorage.PCSKeyEnvelope.AesSivKeyFromMasterKey`), and decrypts payload with **AES-256-GCM** (`com.apple.ProtectedCloudStorage.PCSKeyEnvelope.EncryptionKeyFromSeed`). |
| **Escrow Vault Frame (`src/escrow_enroll.rs`)** | Inner header `{160, 0, rounds, 10}` (`dsid(16) \| salt(64) \| SRP verifier \| AES-128-CBC(record) \| label(80) \| timestamp(24)`). Outer header `{161, 1, 0, 0, 10}` (`HMAC-SHA256 \| iv(16) \|\| AES-256-CBC(inner) \| RSA-OAEP-SHA1(outer_key \|\| hmac_key, club_pub) \| SHA256(club_DER) \| raw_hash`), verified against the 9 embedded Apple `Escrow Service Root CA` certs extracted from macOS (`src/escrow_certs/{100,101,102,103,300,500,510,600,610}.crt`). |
| **Octagon Cuttlefish (`src/octagon_join.rs`)** | `joinWithVoucher` / `establish` on `com.apple.security.keychain`. Uses P-384 signing and encryption identity, peer ID `"SHA256:" + b64(SHA256(perm_info \|\| perm_sig))`, TPPB ECDSA-P384-SHA384 signatures over `type \|\| protobuf_bytes`, and IES-encrypted `NSKeyedArchive` TLK shares. |

```rust
// 1. Fetch zone protection info
let zone_obj = ck.fetch_zone(&mut *ani, "messageManateeZone", &owner)?;
let (_zm, zone_priv) = pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;

// 2. Unwrap 32-byte record template key
let record_key = pcs_zone::unwrap_record(&record_pi_der, &zone_priv)?;

// 3. Decrypt each encrypted record field with its exact AAD
let aad = format!("{zone_name}-{record_name}-{field_name}");
let plaintext = pcs::decrypt(&record_key, &ciphertext, aad.as_bytes())?;
```

### Step 4: Page Changes and Decode `MessageRecord`

1. Call `RecordRetrieveChangesRequest` on `messageManateeZone` with `continuation_token` (empty on first sync).
2. Loop while `RetrieveChangesResponse.status == 1` (`MORE_COMING`), saving `continuation_token` after every page.
3. Decode `msgProto` (`src/msgtext.rs::msgproto_text` and `decode_message_v3_record`) and convert Apple CoreData timestamps:
   ```python
   unix_seconds = (time_ns // 1_000_000_000) + 978_307_200
   ```

> [!TIP]
> The exact same MME -> CloudKit -> PCS unwrap flow works across all 42 iCloud dataclasses, including `com.apple.photos.cloud` (`PrimarySync` zone, `imsg photos --deleted`).

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/cloudkit.rs` | `CloudKitClient`, `ck_app_init`, `list_zones`, `fetch_zone`, `retrieve_changes` |
| `proto/apple_cloudkit.proto` | Apple CloudKit (`CKDP`), DirectPCS, and Cuttlefish protobuf schemas compiled by `build.rs` |
| `src/pcs.rs`, `src/pcs_zone.rs`, `src/pcs_envelope.rs` | PCS key parser, 3-level unwrap, AES-GCM/SIV decryption |
| `src/msgtext.rs`, `src/cloud_records.rs` | `msgProto` and `MessageV3` record decoders |
| `src/ckks.rs`, `src/escrow*.rs`, `src/octagon_join.rs` | CKKS, Octagon trust-circle join, and Escrow SRP recovery |
| `src/photos.rs` | iCloud Photos decryption and Recently Deleted enumeration |

## Verification Checklist

- [ ] Run `cargo test pcs` and `cargo test --test cleanroom_integration` to verify zone/record unwrap and protobuf codecs.
- [ ] Run `imsg zones` to confirm live `com.apple.messages.cloud` and `com.apple.photos.cloud` access.
- [ ] Place `pcs_messages3.bin` (`0600`) in your state directory and run `imsg read` to verify plaintext message decryption.

---

[<- Prev: 10. MMCS Attachments](10-mmcs-attachments.md) · [Cookbook Index](README.md) · [Next: 12. KT, SenderKey, and Ecosystem ->](12-key-transparency-sender-key-and-ecosystem.md)
