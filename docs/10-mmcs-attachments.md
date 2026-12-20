[<- Prev: 09. iMessage Wire and Features](09-imessage-wire-and-features.md) · [Cookbook Index](README.md) · [Next: 11. CloudKit Messages and PCS ->](11-cloudkit-messages-and-pcs.md)

# 10. MMCS Attachment Upload and Download

| Property | Value |
| --- | --- |
| **Apple Daemons / Libs** | `IMTransferAgent`, `MMCS.framework`, `IDSFoundation` (`IDSMMCSAccessRequestMessage`) |
| **Courier Commands** | `c = 150` (`AuthorizePut`), `c = 151` (`FTiMessageRequestMMCSDownloadToken`), `c = 154` (`0x9a`) |
| **Crypto** | AES-256-CTR (32-byte key, 16-byte zero IV) + salted SHA-1/SHA-256 chunk signatures |
| **Hardware Required** | No (uses `ids_cert.der` from Chapter 06) |
| **Rust Modules** | `src/mmcs_upload.rs`, `src/mmcs.rs`, `proto/apple_mmcs.proto` |

iMessage attachments do not travel inside APNs envelopes. The sender encrypts the file with AES-256-CTR, uploads chunks to Apple MMCS, and puts the URL, owner ID, signature, and 32-byte decryption key inside the `c = 100` `<FILE .../>` XML body.

## Upload and Download Sequence

```mermaid
sequenceDiagram
  participant S as Sender
  participant P as APNs Courier (Madrid)
  participant M as Apple MMCS Container
  participant R as Recipient

  Note over S: Generate 32 B key -> AES-256-CTR(iv=0) -> 21 B chunk/file sigs
  S->>P: c=150 AuthorizePut (cV=2, cH headers, cB protobuf, mS, mL)
  P-->>S: c=150 Reply (mR domain, mU owner, cB AuthorizePutResponse)
  S->>M: HTTP PUT encrypted chunks + putComplete (or MD5 footer)
  M-->>S: 200 OK
  S->>P: c=100 E2E Message (FILE mmcs-url, owner, sig, file-size, decryption-key)
  P-->>R: c=100 E2E Message
  R->>P: c=151 FTiMessageRequestMMCSDownloadToken (cV=0, mO, mR, mS)
  P-->>R: c=151 Reply (auth token mA or inline AuthorizeGetResponse cB, owner mU)
  R->>M: HTTP POST authorizeGet + GET container chunks (X-Apple-mmcs-Auth)
  M-->>R: Encrypted bytes -> AES-256-CTR decrypt -> plaintext file
```

## Apple Binary Locations and Disassembly

| Component | Command / Method | Role |
| --- | --- | --- |
| `FTiMessageRequestMMCSFileRefreshToken` | Courier `c = 150` | Requests `AuthorizePut` upload URLs and auth token |
| `FTiMessageRequestMMCSDownloadToken` | Courier `c = 151` | Requests signed MMCS download token (`mT`) for an attachment |
| `IDSMMCSAccessRequestMessage` | Courier `c = 154` (`0x9a`) | Requests attachment access (`dal`, `t`, `sT`, `tP`, `sP`) |
| `IMTransferAgent` | `IMTransferAgent/1000 ...` | Executes chunked HTTPS `PUT` / `GET` against MMCS containers |

### Annotated ARM64 Logic for V1 File and Chunk Signatures

```armasm
; MMCS.framework / IMTransferAgent: V1 chunk and file signatures (21 bytes each)
; File sig  (21 B): 0x81 || SHA1("com.apple.XattrObjectSalt\0com.apple.DataObjectSalt\0" || ciphertext)
; Chunk sig (21 B): d = SHA256(chunk_ct); 0x01 || SHA256(d)[0..20]
; Chunk key (17 B): 0x01 || (d[0..16] XOR d[16..32])
adrp    x1, "com.apple.XattrObjectSalt\0com.apple.DataObjectSalt\0"@PAGE
add     x1, x1, "com.apple.XattrObjectSalt\0com.apple.DataObjectSalt\0"@PAGEOFF
bl      _CC_SHA1_Init                     ; initialize file signature digest
bl      _CC_SHA1_Update                   ; hash 51-byte dual-salt prefix
bl      _CC_SHA1_Update                   ; hash full AES-256-CTR ciphertext
bl      _CC_SHA1_Final                    ; prepend 0x81 tag -> 21-byte file signature
```

## Step-by-Step Reimplementation Procedure

### Part A: Upload an Attachment (V1 and V2 Manifest)

1. Draw a 32-byte random `decryption_key` and encrypt the plaintext file with `AES-256-CTR(key = decryption_key, iv = [0u8; 16])`.
2. Split ciphertext into chunks of **`5 MiB` (`5 * 1024 * 1024` bytes, `MMCS_CHUNK_SIZE`)** and compute exact V1 signatures and chunk keys (`src/mmcs_upload.rs::prepare_attachment`):

```python
FILE_SALTS = b"com.apple.XattrObjectSalt\x00com.apple.DataObjectSalt\x00"
file_sig   = b"\x81" + sha1(FILE_SALTS + ciphertext)                 # 21 bytes

for chunk in split_chunks(ciphertext, 5 * 1024 * 1024):
    d         = sha256(chunk)                                        # 32 bytes
    chunk_sig = b"\x01" + sha256(d)[:20]                             # 21 bytes
    chunk_key = b"\x01" + bytes(a ^ b for a, b in zip(d[:16], d[16:]))  # 17 bytes
```

3. Send `c = 150` on `com.apple.madrid` with `i`, `v = 3`, `ua`, `mL = ciphertext.len()`, `mS = file_sig`, `cV = 2`, `cH` (MMCS 5.0 headers), and `cB` (`AuthorizePut` protobuf from `proto/apple_mmcs.proto` with `protocol_flags = 81`, `footer.profile_type = "kCKProfileTypeFixed"`, and `footer.f103 = 0`). Omit `chunk.encryption_key` for V1 iMessage uploads because the file is already AES-256-CTR encrypted (`ChunkingLibrary::_CSRegisterChunk` aborts on `0x01` chunks if an encryption key is present). Read `mR` (domain), `mU` (owner), and `cB` (`AuthorizePutResponse`) from the `c = 150` reply.
4. Upload encrypted chunks over HTTPS with `redirects(0)` and Apple MMCS host validation:
   - Headers: `X-Apple-Request-UUID`, `X-Apple-mmcs-Proto-Version: 5.0`, `X-MMe-Client-Info`, `X-Apple-mmcs-DataClass: com.apple.Dataclass.Messenger`, `X-Apple-mmcs-Auth`.
   - Finish with `putComplete` (or append the `PutFooter` MD5 edge-completion footer when the target carries `x-apple-put-complete-at-edge-version: 2`).
5. Parse image dimensions (PNG, JPEG, GIF, HEIC) and send an **uncompressed** `c = 100` `x` XML payload. Include `file-size` (required by BlastDoor) and prefix the 32-byte decryption key with `00` (66 uppercase hex characters):

```xml
<html><body>
  <FILE name="photo.png" width="800" height="600" datasize="12345" file-size="12345"
        uti-type="public.png" mime-type="image/png" inline-file="true"
        mmcs-url="https://..." mmcs-owner="..."
        mmcs-signature-hex="..." decryption-key="00..." />
</body></html>
```

> [!WARNING]
> Do not gzip a `c = 100` message plist that carries an `x` XML string. Apple expects XML attachment payloads uncompressed inside the E2E-encrypted inner plist.

### Part B: Download and Decrypt an Attachment (`c = 151`, V2 Manifest, and CloudKit Assets)

```python
# 1. Request download authorization over courier c=151 (com.apple.madrid)
req = {"c": 151, "cV": 0, "i": msg_id, "mO": mmcs_owner, "mR": mmcs_url, "mS": sig_bytes, "ua": mini_ua, "v": 3}
# 2. Receive mA (signed auth token), optional cB (inline AuthorizeGetResponse), and mU (owner)
# 3. If cB is absent, POST {mmcs_url}/authorizeGet with:
#    X-Apple-mmcs-Auth: f"{sig_hex_lower} {mA}"
#    X-Apple-mmcs-Proto-Version: 5.0, X-Apple-mmcs-Plist-Version: v1.0, X-Apple-mme-dsid: mmcs_owner
# 4. Fetch referenced container chunks and decrypt downloaded ciphertext
plaintext = aes_256_ctr(key=decryption_key_32b, iv=b"\x00" * 16, data=ciphertext)
assert len(plaintext) == file_size
```

#### V2 Encrypted Chunk Manifest and CloudKit Asset Key Chain

| Container Format | Key Derivation and Decryption Chain (`src/mmcs.rs`) |
| --- | --- |
| **MMCS V2 (Manifest)** | Derive a 64-byte key via `HKDF-SHA256(salt="PCSMMCS2", ikm=manifest_key, info="", len=64)` and decrypt `[0x04][iv (16 B)][siv_ct]` with **AES-256-SIV** (AAD `[iv, [0x04]]`). Each chunk carries a 33-byte key (`0x04 \|\| 32 B`). Expand `HKDF(chunk_key[1..33], "signature-key", 96)` into `(sig_hmac, iv_hmac, ctr_key)`. Compute CTR IV as `HMAC-SHA256(iv_hmac, chunk_id_40b)[0..16]` (40-byte buffer with encrypted chunk length LE at `32..36`), truncate to `chunk_len`, and verify `HMAC-SHA256(sig_hmac, SHA-256(plaintext))` against the 21-byte (`0x04 \|\| 20 B`) or 33-byte (`0x84 \|\| 32 B`) chunk ID. |
| **CloudKit Record Asset** | Set MMCS 5.0 headers inside `RequestOperation.Header.mmcsHeaders` on `record/retrieve` to receive bundled `AssetGetResponse` payloads (hosted on Apple or `*.content-storage-download.googleapis.com`). For 62-byte PCS v3 `asset.protection_info`, decrypt with `pcs::unwrap_asset_key` using `CKDWrappingContext` AAD `"{zone}-{record}-{field}-{b64(file_sig)}-{b64(ref_sig)}"` to obtain the 32-byte `PCSMMCS2` manifest key. For 24-byte V1 `asset.protection_info`, unwrap via **RFC 3394 AES-KW** using `kdf_ctr_hmac(record_key, "wrapping key wrap me", "")` -> 16-byte `clearAssetKey`, unwrap each chunk's `encryption_key` (`0x02 \|\| 24 B`), and decrypt with **AES-128-CFB** (`IV = [0u8; 16]`). |

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/mmcs_upload.rs` | `MmcsConfig`, `prepare_attachment`, `upload_attachment`, `upload_attachment_v2`, `parse_image_dimensions` |
| `src/mmcs.rs` | `mmcs_agent`, `download_attachment`, `download_record_asset`, host-policy checks |
| `proto/apple_mmcs.proto` | Protobuf schemas for `AuthorizePut`, `AuthorizeGet`, and V2 chunk manifest metadata |

## Verification Checklist

- [ ] Run `cargo test mmcs` to verify AES-256-CTR vectors, salted signatures, V1/V2 uploads, and image dimension parsers.
- [ ] Run `imsg send-file <handle> sample.png --verify-download` and confirm `c=150` upload + `c=151` download yields an identical SHA-256 digest.

---

[<- Prev: 09. iMessage Wire and Features](09-imessage-wire-and-features.md) · [Cookbook Index](README.md) · [Next: 11. CloudKit Messages and PCS ->](11-cloudkit-messages-and-pcs.md)
