[<- Prev: 11. CloudKit Messages and PCS](11-cloudkit-messages-and-pcs.md) · [Cookbook Index](README.md) · [Next: 13. Setup and BAA Helper Guide ->](13-setup-and-baa-helper-guide.md)

# 12. Key Transparency, SenderKey, StatusKit, and Local State

| Property | Value |
| --- | --- |
| **Apple Daemons** | `/usr/libexec/transparencyd` (KT), `identityservicesd` (SenderKey), `StatusKitAgent` |
| **Crypto** | RFC 9381 `ECVRF-ED25519-SHA512-Elligator2` (suite `0x04`), RFC 6962 Merkle Tree, 256-bit Sparse Map, HKDF SenderKey |
| **APNs Packet** | `0x1D` (`SubscribeToChannel` / `UnsubscribeFromChannel`) |
| **Rust Modules** | `src/kt.rs`, `src/sender_key.rs`, `src/statuskit.rs`, `src/store.rs` |

Modern iMessage layers three security and presence subsystems on top of Madrid messaging, backed by an atomic local state store.

## 1. Contact Key Verification / Key Transparency (`src/kt.rs`)

```mermaid
flowchart LR
  U["Handle URI<br/>mailto:peer@example.com"] -->|"RFC 9381 ECVRF (0x04)"| V["32 B Map Index<br/>(verifiable proof)"]
  V -->|"256-bit Sparse Map"| M["Signed Map Head (SMH)"]
  M -->|"RFC 6962 Inclusion + Consistency"| L["Append-Only Log Tree (STH)"]
  L -->|"ktGossipData (field 2)"| G["In-Band PQ3 Gossip<br/>Detects split-view attacks"]
```

Apple's `/usr/libexec/transparencyd` (`TransparencyECVRFVerifier`) uses **suite `0x04` (`ECVRF-ED25519-SHA512-Elligator2`, RFC 9381 §5.4.2.2)** on Edwards25519 (`p = 2^255 - 19`, `l = 2^252 + 27742317777372353535851937790883648493`).

| Component | Exact Value / Specification | Implementation |
| --- | --- | --- |
| Production Bag | `https://init-kt-prod.ess.apple.com/bag` (app ID `"IDS"`) | `rest-public-keys`, `rest-batch-query` |
| ECVRF Suite | RFC 9381 §5.4.2.2 `ECVRF-ED25519-SHA512-Elligator2` (suite byte `0x04`) | `ecvrf_prove`, `ecvrf_verify`, `ecvrf_proof_to_hash` |
| Log Merkle Tree | RFC 6962 (`0x00 \|\| leaf`, `0x01 \|\| left \|\| right`) | `verify_log_inclusion_proof`, `verify_log_consistency_proof` |
| Sparse Verifiable Map | 256-bit depth per-tree-ID keyed hashes | Inclusion and non-inclusion proofs against Signed Map Head |
| In-Band Gossip | `TetraPB_TetraInnerMessage.ktGossipData` (field 2) | Exchanges Signed Tree Heads over the E2E channel |

## 2. Group SenderKey (`src/sender_key.rs`)

For large group chats and StatusKit broadcasts, Apple distributes one shared symmetric `IDSGroupEncryptionKeyMaterial` record per member over existing E2E channels instead of re-encrypting large updates per device.

| `IDSGroupEncryptionKeyMaterial` Field | Type / Size | Meaning |
| --- | --- | --- |
| `groupID` | `string` | Conversation or channel identifier |
| `keyIndex` | `string` (UUID v4) | Unique key identifier for this generation |
| `generationCounter` | `int` | Monotonic counter incremented on every membership change |
| `keyMaterial` | `data` (32 B) | Root symmetric chain key |
| `keySalt` | `data` (16 B) | HKDF salt paired with `keyMaterial` |
| `createdAt` | `date` | Key creation timestamp |
| `isGeneratedLocally` | `bool` | Distinguishes own key from peer-distributed key |
| `participantID` | `string` | Sender URI owning this key |
| `smkil` | `data` | Optional signed key material integrity list |

- **Encryption and Signing:** Each broadcast steps the HKDF symmetric ratchet (`MAX_SKIPPED_STEPS = 256`), encrypts with **AES-256-GCM**, and signs `(group_id, key_index, generation_counter, ratchet_index, ciphertext)` with **ECDSA P-256**.
- **Membership Rotation:** Whenever a participant joins or leaves, increment `generationCounter`, mint a fresh `keyIndex`, clear `sent_to_devices`, and redistribute over per-device E2E channels.

## 3. StatusKit Presence (`src/statuskit.rs`)

StatusKit publishes Focus status ("Notifications Silenced") and availability over APNs pub-sub channels (`0x1D`) on topic `com.apple.statuskit` (status type `com.apple.availability`).

```rust
// Subscribe to a peer's 16-byte StatusKit channel with a nanosecond resume cursor
let pkt = encode_subscribe_channels_packet(&token, index, &[
    ChannelSubscription {
        topic: "com.apple.private.alloy.status.keysharing".into(),
        channel_id,
        last_msg_ns,
    },
], false);
```

Each channel payload is AES-256-GCM encrypted under the shared channel key and decrypts to an `SKStatusPayload` binary plist:

| `SKStatusPayload` Key | Type | Meaning |
| --- | --- | --- |
| `a` | `bool` | `true` = available; `false` = notifications silenced |
| `v` | `int` | Payload schema version (`1`) |
| `m` | `string` | Focus mode ID (for example `com.apple.donotdisturb.mode.default`) |
| `e` | `int` | Expiry timestamp (Unix seconds) |

- Unsubscribe with `encode_unsubscribe_channels_packet` (`unk1 = 2`).
- Decrypt incoming channel payloads with the peer's distributed `SenderKey`.

## 4. Atomic Local Store (`src/store.rs`)

`LocalStore` writes `<state_dir>/store.json` atomically via temp file + `fsync` + `rename` with `0600` Unix permissions:

| Stored State | Purpose |
| --- | --- |
| Conversations & `group_id` map | Canonical participant lists, display names, unread counts |
| Messages by GUID | Plaintext, edits, unsends, reactions, attachment metadata |
| Cached `IDSServerBag` | Endpoint URLs and TTLs |
| Peer target cache | Lets incoming PQ3 initiations verify immediately against IDS |
| Live Tetra ratchet heads | Preserves forward secrecy (never stores initial chain keys) |
| CloudKit sync tokens | Per-zone `continuation_token` cursors |
| Registration schedule | Tracks `next-hbi` / 7-day-pre-expiry auto-renewal window |

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/kt.rs` | RFC 9381 ECVRF, RFC 6962 inclusion/consistency, 256-bit sparse map verifier |
| `src/sender_key.rs` | SenderKey generation, distribution codec, symmetric chain seal/open |
| `src/statuskit.rs` | StatusKit channel subscription and status payload codecs |
| `src/store.rs` | `LocalStore`, `StoredConversation`, `StoredMessage`, `snapshot_messenger` |

## Verification Checklist

- [ ] Run `cargo test kt`, `cargo test sender_key`, `cargo test statuskit`, and `cargo test store`.
- [ ] Confirm `store.json` is written atomically with `0600` permissions on Unix.
- [ ] Run `imsg chats` and `imsg history <chat_id>` and verify persistence across restarts.

---

[<- Prev: 11. CloudKit Messages and PCS](11-cloudkit-messages-and-pcs.md) · [Cookbook Index](README.md) · [Next: 13. Setup and BAA Helper Guide ->](13-setup-and-baa-helper-guide.md)
