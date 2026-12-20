[<- Prev: 08. Message Crypto: Pair, NGM, PQ3](08-message-crypto-ngm-and-pq3.md) · [Cookbook Index](README.md) · [Next: 10. MMCS Attachments ->](10-mmcs-attachments.md)

# 09. iMessage Wire Format, Commands, and Features

| Property | Value |
| --- | --- |
| **Apple Daemons** | `identityservicesd`, `IDSFoundation`, `imagent`, `IMDaemonCore` |
| **APNs Topics** | `com.apple.madrid` (messages), `com.apple.private.ids` (control), `com.apple.private.alloy.sms` |
| **Wire Format** | Binary plist (`bplist`) inside APNs `0x0A` packets; inner `c=100` gzipped unless XML `x` present |
| **Hardware Required** | No (uses `ids_cert.der` from Chapter 06) |
| **Rust Modules** | `src/messages.rs`, `src/message_ops.rs`, `src/balloons.rs`, `src/nsarchive.rs` |

An iMessage travels as a binary property list (`bplist`) inside an APNs `0x0A` courier packet on `com.apple.madrid`. The outer envelope routes per-device encrypted payloads, and the inner plist encodes text, styling, attachments, reactions, edits, group changes, and balloons.

## Apple Binary Locations and Symbols

| Binary | Class / Symbol | Role |
| --- | --- | --- |
| `identityservicesd` | `IDSDeliveryController` (`_queueMessage:`, `_sendMessage:`, `_pipelineHandleMessage:forURIs:service:`) | Orchestrates peer resolution, encryption, and delivery |
| `identityservicesd` | `IDSPeerIDQueryHandler` (`startQueryForURIs:...`), `IDSFanoutSender` | Resolves recipient tokens/keys and multi-device fanout |
| `IDSFoundation` | `IDSMessage` (`D`, `Dc`, `cdv`, `v`), `IDSIncomingMessage` | Base transport envelope and decrypted incoming wrapper |
| `imagent` / `IMDaemonCore` | `IMDServiceSession`, `IMDaemonChatRequestHandler`, `IMDChatRegistry`, `IMDMessageStore` | Chat registry, local history, and daemon dispatch |

### Annotated Send Pipeline in `identityservicesd`

```mermaid
flowchart TD
  A["IDSDaemon<br/>sendMessageWithSendParameters:messageContext:"] --> B["IDSDAccount<br/>_sendRemotelyWithSendParameters:..."]
  B --> C["IDSDeliveryController<br/>_sendMessage:..."]
  C --> D["IDSPeerIDQueryHandler<br/>startQueryForURIs:... (c=96 id-query)"]
  D --> E["MessageProtection<br/>Seal per device (Tetra -> NGM-EC -> Pair)"]
  E --> F["Madrid Envelope bplist<br/>c=100, dtl=[{tP, t, sT, P, D}]"]
  F --> G["apsd Courier<br/>0x0A SendMessage on SHA1(com.apple.madrid)"]
```

## Step-by-Step Reimplementation Procedure

### Step 1: Resolve Peer Devices (`c = 96` Dual-Mode `id-query`)

Resolve every recipient URI plus your own handle (for multi-device self-sync):

1. Build XML plist `{"uris": ["mailto:peer@example.com", "mailto:me@example.com"]}` and gzip-compress it.
2. Sign with your IDS RSA key (`bag_key = "id-query"`, headers `x-id-sig`, `x-id-nonce`, `x-id-cert`).
3. Send the `c = 96` binary plist over APNs `0x0A` on `com.apple.madrid`:

```json5
{
  c:  96,
  v:  2,
  U:  "<16-byte random UUID>",
  u:  "https://query.ess.apple.com/WebObjects/QueryService.woa/wa/query",
  cT: "application/x-apple-plist",
  h:  {
    "x-id-sig":           "<base64 0x0101 || RSA-SHA1 sig>",
    "x-id-nonce":         "<base64 17-byte nonce>",
    "x-id-cert":          "<base64 ids_cert.der>",
    "x-id-self-uri":      "mailto:me@example.com",
    "x-push-token":       "<base64 32-byte push token>",
    "x-protocol-version": "1640",
    "user-agent":         "com.apple.madrid-lookup [macOS,13.4.1,22F82,MacBookPro18,3]",
    "x-required-for-message": "true",
    "x-result-expected":  "true",
    "Content-Encoding":   "gzip"
  },
  b:  "<gzipped XML plist bytes>"
}
```

4. Read the `0x0A` reply (`c = 97`, `hs = 200`, `s = 0`) matching `U`, gunzip `b`, and parse `results[uri].identities[]`:

| Field | Type | Meaning |
| --- | --- | --- |
| `push-token` | `data` (32 B) | Target device APNs token (`t`) |
| `session-token` | `data` | Opaque IDS routing token (`sT`) |
| `client-data.public-message-identity-key` | `data` (249 B) | Legacy Pair public identity |
| `client-data.public-message-ngm-device-prekey-data-key` | `data` (1749 B) | NGM + PQ3/Tetra prekey bundle |
| `kt-loggable-data` | `data` (protobuf) | Top-level `KtLoggableData` wrapping peer NGM device public key + Tetra version |
| `client-data.ngm-message-protection-public-data-registered` | `data` (36 B) | Legacy fallback for peer NGM device public key + version |
| `client-data.supports-*` | `bool` / `int` | Capability flags (`pq3`, `emoji-tapbacks`, `typing`, `balloons`) |

### Step 2: Outer Madrid Envelope (`bplist`)

```json5
{
  fcn: 1,                                      // batch count
  c:   100,                                    // Madrid command number
  E:   "pair-tetra",                           // "pair-tetra" | "pair-ec" | "pair" (omit on receipts)
  ua:  "[macOS,13.4.1,22F82,MacBookPro18,3]",  // user-agent string
  v:   8,                                      // protocol version
  i:   42198301,                               // random positive i32 message ID
  U:   "<16-byte UUID bytes>",                 // message GUID
  sP:  "mailto:me@example.com",                // sender URI
  dtl: [
    {
      tP: "mailto:peer@example.com",           // target URI
      t:  "<32-byte push token>",              // recipient device token
      sT: "<session token bytes>",             // from c=96 id-query
      E:  "pair-tetra",                        // per-device encryption tag
      D:  true,                                // request delivery receipt
      P:  "<encrypted payload bytes>"          // sealed for this exact device
    }
  ]
}
```

### Step 3: Complete Madrid Command Table

| Cmd `c` | Purpose | Payload / Behavior |
| :---: | --- | --- |
| `96` | Dual-mode HTTP tunnel (`id-query`) | Request/response carrying gzipped XML plist |
| `100` | Text, rich text, attachment, tapback, typing, balloon | Encrypted message plist (gzipped unless `x` XML present) |
| `101` | Delivered receipt | Unencrypted bundle without `P` and without `E` |
| `102` | Read receipt | Unencrypted bundle without `P` and without `E` |
| `103` | Played receipt (audio message) | Unencrypted bundle without `P` and without `E` |
| `104` | Saved receipt (expiring media) | Unencrypted bundle without `P` and without `E` |
| `105` | Cross-device message sync | Peer sync across sender's own devices |
| `111` | Cross-device read/state sync | Syncs read markers across own devices |
| `118` | Edit (`et=1`) and Unsend (`et=2`) | Encrypted `{emg, rs, et, epi, v, t, epb}` |
| `119` | Cross-device delete sync | Syncs deletion across own devices |
| `120` | Delivery error | Server returns `fU`, `fR`, `fRM` failure fields |
| `124` / `125` | Cross-device mark-unread / sync | Syncs unread and chat state |
| `127` | Nickname / contact photo update | Syncs shared profile key and photo metadata |
| `130` | Encryption key mismatch / reset | Invalidate cached peer target and Tetra session |
| `131` / `132` | Spam report / junk notification | Reports unwanted sender to Apple IDS |
| `150` | MMCS upload auth (`AuthorizePut`) | Request upload URLs and auth tokens (Chapter 10) |
| `151` | MMCS download token | `FTiMessageRequestMMCSDownloadToken` (Chapter 10) |
| `154` | MMCS access request (`0x9a`) | `IDSMMCSAccessRequestMessage` |
| `160` | Cache flush / storage ack | Sent when `NoStorage` is absent on connect |
| `190` | Group chat management | Rename group, change participants, set/clear photo |
| `255` | Send confirmation (`SendConfirm`) | Per-device status (`s=0` ok; `s=5032` re-query + retry) |

> [!NOTE]
> Also subscribe to `com.apple.private.ids` and handle private JSON control commands: `32` (re-register IDS), `34` (invalidate local device state), and `66` (refresh handles/registration).

### Step 4: Inner Message Plist (`c = 100`)

Serialize with `write_bplist` and gzip with zlib level 9 (`mtime = 0`), **unless `x` is present** (XML payloads travel uncompressed).

| Key | Type | Description |
| --- | --- | --- |
| `t` | `string` | Plaintext message body |
| `x` | `string` | XML rich text or `<FILE .../>` attachment markup (sent uncompressed) |
| `p` | `array<string>` | Canonical participant URIs, with sender URI last |
| `r` | `string` | Message GUID (uppercase UUID) |
| `gid` | `string` | Group conversation GUID (uppercase UUID) |
| `pv` / `gv` / `v` | `int` / `str` / `str` | `0` / `"8"` / `"1"` |
| `s` | `string` | Optional subject line |
| `tg` | `string` | Optional inline reply target (`p:0/<GUID>`) |
| `iid` | `string` | Optional expressive effect ID (e.g., `com.apple.messages.effect.CKConfettiEffect`) |
| `amk` / `amt` / `amrlc` / `amrln` / `msi` / `ame` | `str` / `int` / `int` / `int` / `data` / `str` | Tapback (`amk="p:0/<GUID>"`, `amt` `2000..2007` add or `3000..3007` remove, range `amrlc`/`amrln`, `msi` bplist `{amc:1, ams}`, optional emoji `ame`) |
| `bid` / `bp` | `str` / `data` | Balloon bundle ID (`com.apple.messages.URLBalloonProvider`) + gzipped `NSKeyedArchiver` |
| `ati` | `data` | Gzipped `NSKeyedArchiver` rich-text / iOS 18 text-effect `NSAttributedString` |
| `st` / `sd` | `int` / `date` | Send Later schedule type and scheduled timestamp |

### Step 5: Exact Payload Schemas for Edits, Groups, Tapbacks, and Effects

#### Edit and Unsend (`c = 118`)

| Key | Type | Edit (`et = 1`) | Unsend (`et = 2`) |
| --- | --- | --- | --- |
| `et` | `int` | `1` | `2` |
| `emg` | `string` | Target message GUID (uppercase UUID) | Target message GUID (uppercase UUID) |
| `epi` | `int` | Target message part index (`0` for main body) | Target message part index (`0`) |
| `t` | `string` | Replacement plaintext | Omitted |
| `epb` | `string` | Optional replacement HTML (omitted on plain-text edits) | Omitted |
| `v` | `string` | `"1"` | `"1"` |

#### Group Management (`c = 190`)

Participants inside `sp` and `tp` omit the `mailto:` / `tel:` URI scheme (bare addresses only):

| Key | Type | Rename (`type = "n"`) | Participant Change (`type = "p"`) |
| --- | --- | --- | --- |
| `type` | `string` | `"n"` | `"p"` |
| `nn` / `n` | `string` | New group display name | Optional current group display name |
| `old` | `string` | Optional previous display name | Omitted |
| `sp` | `array<string>` | Current participant list (bare addresses) | Previous participant list |
| `tp` | `array<string>` | Omitted | Updated participant list |
| `pv` | `int` | Omitted | Monotonic participant version counter |
| `gv` | `string` | `"8"` | `"8"` |
| `gid` | `string` | Group conversation GUID | Group conversation GUID |

#### Tapback Type Indices (`amt`)

| Index | Add `amt` | Remove `amt` | Tapback Kind | Extra Field |
| :---: | :---: | :---: | --- | --- |
| `0` | `2000` | `3000` | Heart (Love) | — |
| `1` | `2001` | `3001` | Thumbs Up (Like) | — |
| `2` | `2002` | `3002` | Thumbs Down (Dislike) | — |
| `3` | `2003` | `3003` | HaHa (Laugh) | — |
| `4` | `2004` | `3004` | Exclamation (Emphasize) | — |
| `5` | `2005` | `3005` | Question Mark | — |
| `6` | `2006` | `3006` | Custom Emoji (iOS 18+) | `ame` = emoji string |
| `7` | `2007` | `3007` | Sticker Tapback (iOS 18+) | `x` = `<FILE .../>` XML |

#### Expressive Message Effects (`iid`) and iOS 18 Text Effects (`ati`)

| Effect Kind | Name | Exact Wire Identifier (`iid` / `TextEffect` ID) |
| --- | --- | --- |
| Bubble | Slam / Loud / Gentle / Invisible Ink | `com.apple.MobileSMS.expressivesend.{impact,loud,gentle,invisibleink}` |
| Full-Screen | Echo / Spotlight / Balloons / Confetti | `com.apple.messages.effect.{CKEchoEffect,CKSpotlightEffect,CKHappyBirthdayEffect,CKConfettiEffect}` |
| Full-Screen | Love / Lasers / Fireworks / Shooting Star / Celebration | `com.apple.messages.effect.{CKHeartEffect,CKLasersEffect,CKFireworksEffect,CKShootingStarEffect,CKSparklesEffect}` |
| iOS 18 `TextEffect` | `1..=12` inside `ati` attributed string | `1` ScaleRipple, `2` Stretch, `3` Squish, `4` Bounce, `5` Big, `6` Bloom, `7` Somersault, `8` ShakeVertical, `9` ShakeHorizontal, `10` Jitter, `11` Small, `12` Explode |

### Step 6: Handling `c = 255` Status `5032`

> [!TIP]
> When Apple returns `SendConfirm` (`c = 255`) with `status = 5032`, a recipient device rotated its keys or session token. Re-run `c = 96` `id-query`, re-seal for the updated targets, and re-send once (`--retry-5032`).

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/messages.rs` | `Messenger`, `IMMessage`, `ReceivedEvent`, `write_bplist`, `send_with_5032_retry`, `poll_messages_with_signer` |
| `src/message_ops.rs` | `ReactionPayload`, `EditPayload`, `UnsendPayload`, `TypingPayload`, `RenamePayload`, `ParticipantChange`, `GroupPhotoPayload`, `RichTextRun`, `TextEffect`, `MessageEffect` |
| `src/balloons.rs` | `LPLinkMetadata` and balloon payload builders |
| `src/nsarchive.rs` | Deterministic `NSKeyedArchiver` encoder and decoder |

## Verification Checklist

- [ ] Run `cargo test messages` and `cargo test --test cleanroom_integration` to verify bplist, gzip, envelope, and command codecs.
- [ ] Run `cargo test message_ops` and `cargo test balloons` to verify tapbacks, edits, unsends, rich text, and group operations.
- [ ] Run `imsg send <handle> --bold --text-effect explode "test" --wait 5` and confirm `[confirm] status=0`.

---

[<- Prev: 08. Message Crypto: Pair, NGM, PQ3](08-message-crypto-ngm-and-pq3.md) · [Cookbook Index](README.md) · [Next: 10. MMCS Attachments ->](10-mmcs-attachments.md)
