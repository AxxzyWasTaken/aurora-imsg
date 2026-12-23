# Changelog

All notable changes to `imsg` are documented in this file.

## [0.1.1] - 2026-12-23

### Security

- Fixed path traversal (CWE-22, `GHSA-phgv-wj85-p9cv`) in `imsg listen --download-attachments` by sanitizing remote-controlled `msg.id`, hardening `sanitize_filename` against `/` and `\` separators and dot-only names, and enforcing single-component target paths inside the attachments directory. Reported by `@hobodave`.

## [0.1.0] - 2026-12-22

### Added

- Pure-Rust ClearADI Anisette provisioning and OTP generation (`adi_provision`, `adi_provision_direct`, `adi_otp_direct`, plus `adi-wasm` WebAssembly target).
- Pure-Rust NAC/Absinthe v5 (517 B) and v7 (597 B) validation-data generation (`nac`, `nac_direct`, `nac_sign_direct`, `nac_v7`).
- GrandSlam RFC 5054 2048-bit SRP-6a authentication, trusted-device 2FA, `spd`/`et` decryption, and `apptokens` (`srp`, `grandslam`).
- MobileMe delegate login (`com.apple.private.ids`, `com.apple.mobileme`) and account settings (`mme`).
- IDS server bag verification, RSA-2048 CSR + `authenticateDS`, Secure Enclave BAA headers (`baa-*` and `x-apple-baa-*`), `id-register`, `id-query`, and SMS registration state machine (`csr`, `ids`, `sms_reg`).
- Albert APNs enrollment, RSA-1024 mTLS client auth, `apns-pack-v1` packed courier framing, auto-reconnect, keepalives, and pub-sub channels (`apns`).
- Legacy Pair (`0x81`/`0x82` DER identity), NGM-EC (`pair-ec`), and PQ3/Tetra (`pair-tetra`: ML-KEM-1024 session start + ML-KEM-768 ratchet + AES-256-CTR + ECDSA-P256-SHA256 with `com.apple.madrid` AAD) end-to-end encryption and `kt-loggable-data` peer discovery (`ngm`, `ngm_ec`, `tetra`, `tetra_session`).
- Madrid wire commands (`c=96`..`c=255`), rich text styles, iOS 18 text animations, `amk`/`msi` tapbacks, custom emoji reactions, edits, unsends, typing indicators, receipts, group management (`c=190`), link previews, balloons, Send Later, spam reporting, nicknames, and cross-device sync (`messages`, `message_ops`, `balloons`, `nsarchive`).
- MMCS 5.0 V1 and V2 encrypted manifest attachment upload (`c=150`), download (`c=151`), BlastDoor `<FILE/>` XML (`file-size`, 66-hex `decryption-key`), and image dimension parsing (`mmcs_upload`, `mmcs`).
- CloudKit Messages in iCloud and Photos protobuf client, 3-level PCS unwrap, CKKS, Octagon, and Escrow SRP recovery (`cloudkit`, `pcs*`, `ckks`, `escrow*`, `photos`).
- Key Transparency RFC 9381 ECVRF + RFC 6962 Merkle + Sparse Map verification, SenderKey, StatusKit, and atomic `0600` `LocalStore` (`kt`, `sender_key`, `statuskit`, `store`).
- Beginner-friendly CLI (`imsg setup`, `imsg doctor`, `imsg verify`, `imsg enroll-push`, fail-closed post-registration reachability check, automatic handle normalization, persistent `config.json`), universal macOS/iOS SEP BAA signer (`scripts/baa-signer/`), Homebrew formula, and 14-part protocol cookbook (`docs/`).
