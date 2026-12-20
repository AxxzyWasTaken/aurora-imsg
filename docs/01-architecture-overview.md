[Cookbook Index](README.md) · [Next: 02. CoreADI and Anisette ->](02-adi-and-anisette.md)

# 01. Architecture Overview

An iMessage client talks to seven Apple backend services. Each service issues credentials that unlock the next layer. Skipping any step causes Apple servers to reject requests or drop message routing.

![imsg Protocol Stack](../media/architecture.svg)

## End-to-End Dependency Chain

```mermaid
flowchart LR
  A["1. ClearADI<br/>MID + OTP"] --> B["2. NAC / Absinthe<br/>v5 / v7 stamp"]
  B --> C["3. GrandSlam SRP + 2FA<br/>spd + GS tokens"]
  C --> D["4. MME Delegates<br/>IDS + CloudKit tokens"]
  D --> E["5. authenticateDS + Albert<br/>auth cert + APNs token"]
  E --> F["6. IDS Register + SEP BAA<br/>ids_cert.der + PQ3 keys"]
  F --> G["7. APNs Courier :5223<br/>PQ3 / MMCS / Madrid"]
  D --> H["CloudKit + PCS<br/>Messages & Photos history"]
```

| Stage | Service | Output | Next Consumer |
| :---: | --- | --- | --- |
| `1` | ClearADI Provisioning (`gsa.apple.com`) | `MID` (60 B) + `OTP` generator | GrandSlam, MME, CloudKit |
| `2` | NAC / Absinthe (`identity.ess.apple.com`) | 517 B (v5) or 597 B (v7) stamp | MME header, `id-register` body |
| `3` | GrandSlam SRP-6a + 2FA (`gsa.apple.com`) | `GsIdmsToken`, `sk`, `adsid`, GS tokens | MME delegate login |
| `4` | MME Delegates (`setup.icloud.com`) | IDS `auth-token` + `mmeAuthToken` | `authenticateDS`, CloudKit |
| `5` | `authenticateDS` + Albert | RSA-2048 auth cert + RSA-1024 push cert + 32 B token | `id-register`, `id-get-handles` |
| `6` | IDS Registration (`identity.ess.apple.com`) | ~90-day `ids_cert.der` + PQ3/NGM prekeys | `id-query`, `c=100` sends |
| `7` | APNs Courier (`courier.push.apple.com:5223`) | Live send/receive, `c=96`, `c=150`/`151`, `c=100`..`190` | Peer devices |

## Apple Local Daemon Stack

On macOS and iOS, Apple splits these layers across private daemons and frameworks:

| Local Binary | System Path | Responsibility |
| --- | --- | --- |
| `akd` | `/System/Library/PrivateFrameworks/AuthKit.framework/Versions/A/Support/akd` | SRP login, 2FA, Anisette IPC, GS token storage |
| `AppleIDAuthSupport` | `/System/Library/PrivateFrameworks/AppleIDAuthSupport.framework/Versions/A/AppleIDAuthSupport` | C-level SRP-6a state machine and `apptokens` RPC |
| `AppleAccount` | `/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount` | MME delegate login and account settings |
| `identityservicesd` | `/System/Library/PrivateFrameworks/IDS.framework/identityservicesd` | IDS registration, peer lookup, delivery queue |
| `IDSFoundation` | `/System/Library/PrivateFrameworks/IDSFoundation.framework/Versions/A/IDSFoundation` | Server bags, message envelopes, BAA PEM encoding |
| `FTServices` | `/System/Library/PrivateFrameworks/FTServices.framework/Versions/A/FTServices` | Signing component digests and HTTP delivery |
| `apsd` | `/System/Library/PrivateFrameworks/ApplePushService.framework/apsd` | Persistent TLS `:5223` packed courier connection |
| `MessageProtection` | `/System/Library/PrivateFrameworks/MessageProtection.framework/Versions/A/MessageProtection` | Legacy Pair, NGM-EC, and PQ3/Tetra crypto |
| `imagent` | `/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/Contents/MacOS/imagent` | Chat registry, message history, file transfers |
| `MessagesCloudSync` | `/System/Library/PrivateFrameworks/MessagesCloudSync.framework/Versions/A/MessagesCloudSync` | CloudKit zone sync and PCS record import |
| `CommCenter` (iOS) | `/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter` | Carrier bundle lookup and silent `REG-REQ`/`REG-RESP` SMS (Chapter 14) |

## Apple Private TLS Root Requirement

> [!WARNING]
> `gsa.apple.com`, `*.ess.apple.com`, and `courier.push.apple.com` chain to Apple's private `Apple Server Authentication CA` under `Apple Root CA`. Standard Linux and cross-platform TLS trust stores omit this root.

Every HTTP and TLS client in your implementation must load the embedded `Apple Root CA` PEM certificate (`src/adi_apple_root.pem`):

```rust
// Pin exclusively to Apple Root CA for GSA and ESS endpoints; disable redirects.
let agent = ureq::AgentBuilder::new()
    .timeout(std::time::Duration::from_secs(30))
    .redirects(0)
    .tls_config(apple_root_only_tls_config())
    .build();
```

| Endpoint Group | Root Trust Policy | Redirects |
| --- | --- | --- |
| `gsa.apple.com`, `*.ess.apple.com` | `Apple Root CA` only (pinned) | Disabled (`0`) |
| CloudKit, MMCS, Albert, APNs `:5223` | WebPKI roots + `Apple Root CA` | Disabled (`0`) on auth calls |

## Hardware Trust Boundary

> [!IMPORTANT]
> Only one step requires Apple hardware: **Secure Enclave BAA headers during `id-register`** (roughly once every 90 days).

- **Without valid SEP BAA headers:** `id-register` returns `status=0`, but `id-query` returns empty `identities: []` and Apple drops delivery.
- **With valid SEP BAA headers:** Apple issues a ~90-day `ids_cert.der`. All subsequent `id-query` calls, `c=100` PQ3 sends, `c=150`/`151` MMCS transfers, and incoming messages run in pure software with no hardware needed.
- **Phone numbers (`tel:` handles):** Adding a cellular phone number also requires an active SIM card for the silent `REG-REQ`/`REG-RESP` SMS handshake and `id-authenticate-P` (`P:` realm). See [Chapter 14](14-phone-number-registration.md).

## Reference Implementation in `imsg`

| Module | Exports |
| --- | --- |
| `src/tls.rs` | `apple_root_store`, `apple_root_only_agent`, `apple_tls_agent` |
| `src/client.rs` | `Client` session orchestrator and atomic JSON persistence |
| `src/lib.rs` | Crate module layout and public re-exports |
| `src/error.rs` | Structured `IMessageError` enum |

## Verification Checklist

- [ ] Parse `src/adi_apple_root.pem` and verify a TLS handshake to `https://gsa.apple.com/grandslam/GsService2/lookup`.
- [ ] Confirm `redirects(0)` is enabled on all authenticated Apple HTTP clients.
- [ ] Verify the local state directory creates key and token files with `0600` Unix permissions.

---

[Cookbook Index](README.md) · [Next: 02. CoreADI and Anisette ->](02-adi-and-anisette.md)
