# AGENTS.md — Integrating `imsg` Into a User's Toolchain

This file instructs automated coding and operations tools on how to install, configure, invoke, and integrate `imsg` safely for a user.

## 1. Golden Rules

1. **Protect account limits.** Apple limits IDS registrations to roughly 10 per hardware serial and burns Anisette machine IDs on repeated logins from scratch. Never run `imsg register --force` or `imsg login` in a loop. Always run `imsg doctor` first.
2. **Never log or commit state files.** The state directory (`$IMSG_STATE_DIR`, else existing `~/.imsg-state`, else `$XDG_DATA_HOME/imsg`, else `~/.local/share/imsg`) holds live tokens, RSA private keys, PQ3 ratchet keys, and certificates (`0600`). Keep it outside every Git repository and outside logs.
3. **Never pass passwords in command arguments.** Let the user run `imsg setup` interactively with hidden echo. For scripts, use ephemeral `APPLE_ID_EMAIL` and `APPLE_ID_PASSWORD` environment variables.
4. **Normalize handles automatically.** `imsg` accepts `alice@example.com`, `mailto:alice@example.com`, `+15550102000`, or `tel:+15550102000`. Prefer explicit `mailto:` or `tel:` URIs in scripts for clarity.
5. **Handle `status=5032` with `--retry-5032`.** Always pass `--retry-5032` on automated `imsg send` calls so rotated peer keys trigger a single fresh `id-query` and retry.

## 2. Installation and Health Check

Install the CLI:

```bash
cargo install --git https://github.com/ehmo/imsg
```

Verify installation and check what setup steps remain:

```bash
imsg --version
imsg doctor
```

Interpret `imsg doctor` exit codes:
- Exit `0`: all credentials, certificates, push tokens, and default handle are valid. Ready to send and listen.
- Exit `1`: one or more prerequisites are missing or expired. Read the `[MISSING]` / `[WARN]` lines and run only the exact missing step (or ask the user to run `imsg setup`).

## 3. Guided Onboarding Sequence (For a New User)

Run these steps only if `imsg doctor` reports them missing:

1. **Interactive wizard (preferred):** Ask the user to run `imsg setup` in their terminal so they enter their Apple ID password and 6-digit 2FA code privately.
2. **Non-interactive step-by-step (only when automating with explicit user consent):**
   ```bash
   imsg provision
   imsg login                  # exits 2 if 2FA is required -> prompt user for 6-digit code
   imsg twofa <6-digit-code>
   imsg auth-cert
   imsg import-push <cert.pem> <key.pem> --connect   # or `imsg enroll-push` with valid FairPlay env vars
   imsg register --handle <uri> --baa-cmd "<signer-command>"
   ```
3. **Verify registration, routing, delivery, and renewal before switching workloads:**
   ```bash
   imsg verify --baa-only   # proves SEP BAA signer works for renewal without spending a slot
   imsg verify              # proves Apple IDS published this exact push token + PQ3 key
   imsg verify --loopback   # sends a live PQ3 probe to self and checks delivery
   ```
   `imsg register` also runs the live reachability check automatically and deletes `ids_cert.der` if Apple returns `status=0` without publishing your token. Any Apple Silicon/T2 Mac (`scripts/baa-signer/build-macos.sh`) or jailbroken iOS device (`scripts/baa-signer/build-ios.sh`) can act as the BAA signer without touching `Messages.app`. See `docs/13-setup-and-baa-helper-guide.md`.

## 4. Standard CLI Integration Patterns

### Send a Message and Wait for Delivery Confirmation

```bash
imsg send peer@example.com "Build completed" --retry-5032 --wait 5
```

Parse stdout:
- `sent guid=<UUID> group_id=<UUID>` confirms submission to APNs courier.
- `[confirm] uuid=... status=0` confirms Apple accepted delivery for the recipient device.
- `[delivered] uuid=...` confirms the recipient device acknowledged delivery.

### Send a File Attachment

```bash
imsg send-file peer@example.com /path/to/report.pdf --caption "Weekly report" --wait 5
```

### Run a Background Receiver Daemon

```bash
imsg listen --interval 10 --download-attachments /path/to/inbox --auto-renew
```

- `--auto-renew` renews `ids_cert.der` automatically using the saved BAA signer command or URL from `config.json` when Apple requests refresh or 7 days before expiry.
- Output lines are prefixed by event type: `[msg]`, `[file]`, `[file-saved]`, `[react]`, `[edit]`, `[unsend]`, `[typing]`, `[delivered]`, `[read]`, `[confirm]`, `[error]`.
- All events update `<state_dir>/store.json` atomically. Query stored state with `imsg chats` and `imsg history <chat_id>`.

### Read Cloud History (Optional)

Requires `<state_dir>/pcs_messages3.bin` (`0600`):

```bash
imsg read --out /path/to/messages.jsonl
imsg poll --interval 15 --out /path/to/messages.jsonl
```

## 5. Rust Library Integration (`Cargo.toml`)

Add `imsg` as a library dependency to build custom daemons, bots, or bridges directly in Rust:

```toml
[dependencies]
imsg = { git = "https://github.com/ehmo/imsg" }
```

Core entry points:
- `imsg::adi_provision::provision_direct` and `imsg::anisette::DirectAnisette`: ClearADI provisioning and OTP headers.
- `imsg::client::Client`: GrandSlam SRP login, 2FA, MME delegate tokens, and `authenticate_ds`.
- `imsg::apns::{obtain_push_identity, PushIdentity, CourierLifecycle}`: Albert enrollment and auto-reconnecting packed courier transport.
- `imsg::ids::{IdsClient, BaaSigner, RemoteBaaSigner, build_register_request}`: IDS registration with SEP BAA signing.
- `imsg::messages::{Messenger, IMMessage, ReceivedEvent}`: PQ3/Tetra + NGM-EC messaging, attachments, reactions, edits, unsends, and groups.
- `imsg::store::LocalStore`: atomic persistence for conversations, messages, sync tokens, and ratchet sessions.

For WebAssembly Anisette-only builds (no native TLS/HTTP runtime):

```toml
imsg = { git = "https://github.com/ehmo/imsg", default-features = false, features = ["adi-wasm"] }
```

## 6. State Directory Layout

| File | Permissions | Purpose |
| --- | --- | --- |
| `config.json` | `0600` | Default handle, Apple ID email, saved BAA signer config |
| `device.json` | `0600` | Persistent `unique_device_id`, `local_user_uuid`, `adi_identifier` |
| `direct-state.json` | `0600` | Provisioned ClearADI state for Anisette OTP generation |
| `client.json` | `0600` | GrandSlam + MME session tokens |
| `ids_auth.json` | `0600` | RSA-2048 registration key and ~90-day `authenticateDS` cert |
| `push_identity.json` | `0600` | RSA-1024 APNs push key, Albert cert, and 32-byte base push token |
| `ids_cert.der` / `ids_key.der` | `0600` | Issued `com.apple.madrid` registration cert and signing key |
| `ngm_identity.json` | `0600` | Persistent NGM P-256 + ML-KEM-1024 PQ3 device identity |
| `store.json` | `0600` | Local conversations, messages, peer caches, and ratchet heads |

Never delete `device.json` or `ngm_identity.json` while keeping `ids_cert.der`; doing so breaks signature and PQ3 prekey consistency.
