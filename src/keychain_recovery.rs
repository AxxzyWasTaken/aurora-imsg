//! Full iCloud Keychain recovery pipeline:
//! `Escrow / OTBottle -> P-384 ECIES (IES) TlkShare unwrap -> Octagon / CKKS TLK -> PCS service private keys`.
//!
//! Implements Apple's P-384 ECIES (`SFECIESOperation` / ANSI X9.63 SHA-256 KDF
//! + AES-256-GCM), `NSKeyedArchiver` IES ciphertext encoding/decoding for
//! `TlkShare.wrapped_key`, TLK share unwrapping, and end-to-end PCS service
//! key extraction across CKKS zones and DirectPCS fetch responses.

use crate::anisette::AnisetteProvider;
use crate::ckks::{
    decrypt_zone_records, extract_pcs_service_keys, PcsServiceKey, ZONE_MANATEE,
    ZONE_PROTECTED_CLOUD_STORAGE,
};
use crate::client::Client;
use crate::cloudkit::CloudKitClient;
use crate::cloudkit_proto::{
    CuttlefishSerializedKey, DirectPcsIdentityFetchResponse, OtBottle, Record, TlkShare,
};
use crate::error::{IMessageError, Result};
use crate::escrow::{decrypt_ot_bottle_with_adsid, RecoveredBottleKeys};
use crate::escrow_client::{
    EscrowProxyClient, EscrowRecordSummary, EscrowRequestHeaders, DEFAULT_PCS_ESCROW_LABEL,
    ICDP_RECORD_LABEL_PREFIX, LEGACY_STINGRAY_ESCROW_LABEL,
};
pub use crate::escrow_client::{is_pet_reauth_required, ESCROW_PET_AUTH_REQUIRED_MSG};
use crate::keychain::{SivKey, AES256_SIV_KEY_LEN};
use crate::p384;
use crate::recover::{
    recover_escrow_bottle_with_records, EscrowRecoveryConfig, RecoverySecret,
};
use aes_gcm::aead::generic_array::typenum::U16;
use aes_gcm::aead::{Aead, Nonce, Payload};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit};
use base64::Engine as _;
use prost::Message;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of an uncompressed P-384 SEC-1 public key (`0x04 || x(48) || y(48)`).
pub const P384_UNCOMPRESSED_PUB_LEN: usize = 97;
/// Length of an AES-GCM authentication tag.
pub const IES_TAG_LEN: usize = 16;

/// Parsed P-384 IES (`SFECIESCiphertext`) envelope carried inside `TlkShare.wrappedKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IesCiphertext {
    /// Uncompressed ephemeral P-384 public key (`0x04 || x(48) || y(48)`, 97 bytes).
    pub ephemeral_public_key: Vec<u8>,
    /// AES-256-GCM ciphertext bytes.
    pub ciphertext: Vec<u8>,
    /// 16-byte AES-256-GCM authentication tag.
    pub auth_tag: Vec<u8>,
}

impl IesCiphertext {
    /// Encode as compact binary `ephemeral_public_key(97) || ciphertext || auth_tag(16)`.
    pub fn to_compact_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.ephemeral_public_key.len() + self.ciphertext.len() + self.auth_tag.len(),
        );
        out.extend_from_slice(&self.ephemeral_public_key);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.auth_tag);
        out
    }

    /// Parse compact binary `ephemeral_public_key(97) || ciphertext || auth_tag(16)`.
    pub fn from_compact_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < P384_UNCOMPRESSED_PUB_LEN + IES_TAG_LEN || bytes[0] != 0x04 {
            return Err(IMessageError::Crypto(format!(
                "invalid compact P-384 IES ciphertext ({} bytes)",
                bytes.len()
            )));
        }
        let ct_end = bytes.len() - IES_TAG_LEN;
        Ok(Self {
            ephemeral_public_key: bytes[..P384_UNCOMPRESSED_PUB_LEN].to_vec(),
            ciphertext: bytes[P384_UNCOMPRESSED_PUB_LEN..ct_end].to_vec(),
            auth_tag: bytes[ct_end..].to_vec(),
        })
    }
}

/// ANSI X9.63 KDF with SHA-256: `SHA256(Z || u32be(counter) || shared_info)`.
pub fn x963_kdf_sha256(shared_secret: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 1;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(shared_secret);
        h.update(counter.to_be_bytes());
        h.update(shared_info);
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// Encrypt `plaintext` to a peer's 97-byte uncompressed P-384 encryption
/// public key using Apple's P-384 ECIES (ephemeral ECDH + X9.63-SHA256 KDF
/// producing 32-byte key || 16-byte IV + AES-256-GCM with 16-byte nonce).
pub fn ies_encrypt_p384(receiver_pub_uncompressed: &[u8], plaintext: &[u8]) -> Result<IesCiphertext> {
    if receiver_pub_uncompressed.len() != P384_UNCOMPRESSED_PUB_LEN
        || receiver_pub_uncompressed[0] != 0x04
    {
        return Err(IMessageError::Crypto(
            "receiver P-384 public key must be 97-byte uncompressed SEC-1".into(),
        ));
    }
    let mut eph_priv = [0u8; 48];
    rand::rngs::OsRng.fill_bytes(&mut eph_priv);
    // Keep scalar strictly inside [1, n-1] by clearing the top byte if all 0xFF.
    if eph_priv.iter().all(|&b| b == 0) {
        eph_priv[47] = 1;
    }
    let eph_pub = p384::public_from_scalar(&eph_priv);
    let mut shared = p384::ecdh(&eph_priv, receiver_pub_uncompressed)?;
    eph_priv.zeroize();

    let mut key_iv = x963_kdf_sha256(&shared, &eph_pub, 48);
    shared.zeroize();

    let cipher = AesGcm::<Aes256, U16>::new_from_slice(&key_iv[..32])
        .map_err(|e| IMessageError::Crypto(format!("IES AES-256-GCM init: {e}")))?;
    let ct_and_tag = cipher
        .encrypt(
            Nonce::<AesGcm<Aes256, U16>>::from_slice(&key_iv[32..48]),
            Payload {
                msg: plaintext,
                aad: &[],
            },
        )
        .map_err(|_| IMessageError::Crypto("IES AES-256-GCM encrypt failed".into()))?;
    key_iv.zeroize();

    let split = ct_and_tag.len() - IES_TAG_LEN;
    Ok(IesCiphertext {
        ephemeral_public_key: eph_pub,
        ciphertext: ct_and_tag[..split].to_vec(),
        auth_tag: ct_and_tag[split..].to_vec(),
    })
}

/// Decrypt a P-384 [`IesCiphertext`] using the receiver's 48-byte private scalar
/// (or 145-byte Apple X9.63 EC key blob).
pub fn ies_decrypt_p384(receiver_key_data: &[u8], ct: &IesCiphertext) -> Result<Vec<u8>> {
    if ct.auth_tag.len() != IES_TAG_LEN {
        return Err(IMessageError::Crypto(format!(
            "IES auth tag must be 16 bytes (got {})",
            ct.auth_tag.len()
        )));
    }
    let mut scalar = p384::priv_scalar_from_apple(receiver_key_data)?;
    let mut shared = p384::ecdh(&scalar, &ct.ephemeral_public_key)?;
    scalar.zeroize();

    let mut key_iv = x963_kdf_sha256(&shared, &ct.ephemeral_public_key, 48);
    shared.zeroize();

    let mut combined = Vec::with_capacity(ct.ciphertext.len() + ct.auth_tag.len());
    combined.extend_from_slice(&ct.ciphertext);
    combined.extend_from_slice(&ct.auth_tag);

    let cipher = AesGcm::<Aes256, U16>::new_from_slice(&key_iv[..32])
        .map_err(|e| IMessageError::Crypto(format!("IES AES-256-GCM init: {e}")))?;
    let pt = cipher
        .decrypt(
            Nonce::<AesGcm<Aes256, U16>>::from_slice(&key_iv[32..48]),
            Payload {
                msg: &combined,
                aad: &[],
            },
        )
        .map_err(|_| IMessageError::Crypto("IES AES-256-GCM authentication failed".into()))?;
    key_iv.zeroize();
    Ok(pt)
}

/// Encode an [`IesCiphertext`] into an `NSKeyedArchiver` binary plist matching
/// Apple's `_SFECIESCiphertext` (`SFECIESCiphertext`) format in `TlkShare.wrappedKey`.
pub fn encode_ies_nskeyed_archive(ct: &IesCiphertext) -> Result<Vec<u8>> {
    let mut root_obj = plist::Dictionary::new();
    root_obj.insert("$class".into(), plist::Value::Uid(plist::Uid::new(5)));
    root_obj.insert(
        "SFAuthenticationCode".into(),
        plist::Value::Uid(plist::Uid::new(2)),
    );
    root_obj.insert(
        "SFCiphertext".into(),
        plist::Value::Uid(plist::Uid::new(3)),
    );
    root_obj.insert(
        "SFEphemeralPublicKey".into(),
        plist::Value::Uid(plist::Uid::new(4)),
    );

    let mut class_def = plist::Dictionary::new();
    class_def.insert(
        "$classname".into(),
        plist::Value::String("_SFAuthenticatedCiphertext".into()),
    );
    class_def.insert(
        "$classes".into(),
        plist::Value::Array(vec![
            plist::Value::String("_SFECIESCiphertext".into()),
            plist::Value::String("_SFAuthenticatedCiphertext".into()),
            plist::Value::String("NSObject".into()),
        ]),
    );

    let objects = vec![
        plist::Value::String("$null".into()),
        plist::Value::Dictionary(root_obj),
        plist::Value::Data(ct.auth_tag.clone()),
        plist::Value::Data(ct.ciphertext.clone()),
        plist::Value::Data(ct.ephemeral_public_key.clone()),
        plist::Value::Dictionary(class_def),
    ];

    let mut top = plist::Dictionary::new();
    top.insert("root".into(), plist::Value::Uid(plist::Uid::new(1)));

    let mut archive = plist::Dictionary::new();
    archive.insert(
        "$archiver".into(),
        plist::Value::String("NSKeyedArchiver".into()),
    );
    archive.insert("$objects".into(), plist::Value::Array(objects));
    archive.insert("$top".into(), plist::Value::Dictionary(top));
    archive.insert("$version".into(), plist::Value::Integer(100_000.into()));

    let mut out = Vec::new();
    plist::to_writer_binary(&mut out, &plist::Value::Dictionary(archive))
        .map_err(|e| IMessageError::Plist(format!("encode IES NSKeyedArchive: {e}")))?;
    Ok(out)
}

/// Decode an [`IesCiphertext`] from either an `NSKeyedArchiver` binary plist
/// (`_SFECIESCiphertext`) or compact binary framing (`ephemeral_pub || ct || tag`).
pub fn decode_ies_nskeyed_archive(raw: &[u8]) -> Result<IesCiphertext> {
    if raw.starts_with(b"bplist00") {
        let val = plist::from_bytes::<plist::Value>(raw)
            .map_err(|e| IMessageError::Plist(format!("IES bplist decode: {e}")))?;
        let dict = val
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("IES bplist root is not a dictionary".into()))?;
        let objects = dict
            .get("$objects")
            .and_then(|v| v.as_array())
            .ok_or_else(|| IMessageError::Plist("IES NSKeyedArchive missing $objects".into()))?;
        let root_uid = dict
            .get("$top")
            .and_then(|v| v.as_dictionary())
            .and_then(|t| t.get("root"))
            .and_then(|v| v.as_uid())
            .map(|u| u.get() as usize)
            .ok_or_else(|| IMessageError::Plist("IES NSKeyedArchive missing $top.root".into()))?;
        let root = objects
            .get(root_uid)
            .and_then(|v| v.as_dictionary())
            .ok_or_else(|| IMessageError::Plist("IES NSKeyedArchive root object invalid".into()))?;

        let resolve_bytes = |keys: &[&str]| -> Option<Vec<u8>> {
            for &k in keys {
                let Some(v) = root.get(k) else { continue };
                if let Some(d) = v.as_data() {
                    return Some(d.to_vec());
                }
                if let Some(uid) = v.as_uid() {
                    if let Some(obj) = objects.get(uid.get() as usize) {
                        if let Some(d) = obj.as_data() {
                            return Some(d.to_vec());
                        }
                        // Nested _SFECPublicKey object with NS.data / keyData.
                        if let Some(sub) = obj.as_dictionary() {
                            for sub_k in ["NS.data", "keyData", "SFKeyData", "publicKey"] {
                                if let Some(sv) = sub.get(sub_k) {
                                    if let Some(d) = sv.as_data() {
                                        return Some(d.to_vec());
                                    }
                                    if let Some(suid) = sv.as_uid() {
                                        if let Some(d) =
                                            objects.get(suid.get() as usize).and_then(|o| o.as_data())
                                        {
                                            return Some(d.to_vec());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None
        };

        let ephemeral_public_key = resolve_bytes(&[
            "SFEphemeralPublicKey",
            "ephemeralPublicKey",
            "SFKey",
        ])
        .ok_or_else(|| IMessageError::Plist("IES archive missing ephemeralPublicKey".into()))?;
        let ciphertext = resolve_bytes(&["SFCiphertext", "ciphertext"])
            .ok_or_else(|| IMessageError::Plist("IES archive missing ciphertext".into()))?;
        let auth_tag = resolve_bytes(&[
            "SFAuthenticationCode",
            "authenticationCode",
            "authenticationTag",
        ])
        .ok_or_else(|| IMessageError::Plist("IES archive missing authenticationCode".into()))?;

        return Ok(IesCiphertext {
            ephemeral_public_key,
            ciphertext,
            auth_tag,
        });
    }

    IesCiphertext::from_compact_bytes(raw)
}

/// Unwrap a Cuttlefish [`TlkShare`] using the recovered peer's `OTBottle`
/// P-384 encryption private key, yielding the 64-byte zone TLK [`SivKey`].
pub fn unwrap_tlk_share(
    share: &TlkShare,
    bottle_keys: &RecoveredBottleKeys,
) -> Result<SivKey> {
    let wrapped_b64 = share
        .wrapped_key
        .as_deref()
        .ok_or_else(|| IMessageError::CloudKit("TlkShare missing wrappedKey".into()))?;
    let wrapped_raw = base64::engine::general_purpose::STANDARD
        .decode(wrapped_b64.trim())
        .map_err(|e| IMessageError::Crypto(format!("TlkShare wrappedKey base64: {e}")))?;

    let ies = decode_ies_nskeyed_archive(&wrapped_raw)?;
    let mut plaintext = ies_decrypt_p384(&bottle_keys.encryption_key_data, &ies)?;

    if plaintext.len() == AES256_SIV_KEY_LEN {
        return Ok(SivKey(plaintext));
    }

    // Parse CuttlefishSerializedKey protobuf carrying the 64-byte TLK.
    let serialized = CuttlefishSerializedKey::decode(plaintext.as_slice())
        .map_err(|e| IMessageError::CloudKit(format!("TlkShare CuttlefishSerializedKey: {e}")))?;
    plaintext.zeroize();
    let key_bytes = serialized
        .key
        .ok_or_else(|| IMessageError::CloudKit("CuttlefishSerializedKey missing key bytes".into()))?;
    if key_bytes.len() != AES256_SIV_KEY_LEN {
        return Err(IMessageError::Crypto(format!(
            "unwrapped TLK has invalid length {} (expected 64)",
            key_bytes.len()
        )));
    }
    Ok(SivKey(key_bytes))
}

/// Recovered iCloud Keychain TLKs and PCS service private keys for an account.
pub struct RecoveredKeychainState {
    pub peer_id: String,
    /// Map from CKKS zone/service name (e.g. `"ProtectedCloudStorage"`) to 64-byte TLK.
    pub tlks: BTreeMap<String, SivKey>,
    /// Extracted PCS service keys (`PCS iMessage - *`, `PCS Photos - *`, ...).
    pub pcs_keys: Vec<PcsServiceKey>,
}

impl Drop for RecoveredKeychainState {
    fn drop(&mut self) {
        for key in self.tlks.values_mut() {
            key.zeroize();
        }
        self.tlks.clear();
        self.pcs_keys.clear();
    }
}

impl ZeroizeOnDrop for RecoveredKeychainState {}

impl fmt::Debug for RecoveredKeychainState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveredKeychainState")
            .field("peer_id", &self.peer_id)
            .field("zones", &self.tlks.keys().collect::<Vec<_>>())
            .field("pcs_keys_count", &self.pcs_keys.len())
            .finish()
    }
}

/// End-to-end recovery orchestration:
/// 1. Unwrap every `TlkShare` targeting the recovered peer using `bottle_keys`.
/// 2. Decrypt all CKKS zones whose TLK was recovered.
/// 3. Extract all PCS service private keys (`PCS iMessage - *`, `PCS Photos - *`, ...).
pub fn recover_pcs_keys_from_tlk_shares(
    bottle_keys: &RecoveredBottleKeys,
    shares: &[TlkShare],
    ckks_zones: &[(&str, &[Record])],
) -> Result<RecoveredKeychainState> {
    let mut tlks = BTreeMap::new();
    for share in shares {
        let service = share.service.as_deref().unwrap_or("ProtectedCloudStorage");
        if let Ok(tlk) = unwrap_tlk_share(share, bottle_keys) {
            tlks.insert(service.to_string(), tlk);
        }
    }

    let mut pcs_keys = Vec::new();
    for &(zone_name, records) in ckks_zones {
        let Some(tlk) = tlks.get(zone_name) else {
            continue;
        };
        let (_hierarchy, items) = decrypt_zone_records(zone_name, records, tlk)?;
        pcs_keys.extend(extract_pcs_service_keys(&items));
    }

    Ok(RecoveredKeychainState {
        peer_id: bottle_keys.peer_id.clone(),
        tlks,
        pcs_keys,
    })
}

/// Recover a PCS P-256 `(public_x, private_scalar)` keypair directly from a
/// `TlkShare` and a `DirectPCSIdentityFetchResponse` via [`crate::pcs_sync`].
pub fn recover_direct_pcs_key(
    bottle_keys: &RecoveredBottleKeys,
    share: &TlkShare,
    direct_response: &DirectPcsIdentityFetchResponse,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let tlk = unwrap_tlk_share(share, bottle_keys)?;
    crate::pcs_sync::recover_pcs_private_key(direct_response, tlk.as_bytes())
}

// ---------------------------------------------------------------------------
// High-Level Escrow Device Enumeration & Messages3 PCS Key Recovery
// ---------------------------------------------------------------------------

/// PCS service identifier for Messages in iCloud (`Messages3` / `iMessage`).
pub const PCS_SERVICE_MESSAGES3: i64 = 10;

/// Default CloudKit Keychain zones searched for CKKS `TLKShare` / `synckey` / `item` records.
const DEFAULT_KEYCHAIN_ZONES: &[&str] = &[
    ZONE_PROTECTED_CLOUD_STORAGE,
    ZONE_MANATEE,
    "Engram",
    "Backups",
    "LimitedPeersAllowed",
];

/// Human-friendly, secret-free summary of an iCloud Keychain Escrow device record
/// returned by a safe read-only `GETRECORDS` call.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EscrowDeviceInfo {
    pub record_id: String,
    pub label: String,
    pub device_name: Option<String>,
    pub numeric_passcode: Option<bool>,
    pub passcode_length: Option<u64>,
    pub remaining_attempts: Option<u64>,
    pub silent_attempt_allowed: bool,
}

impl EscrowDeviceInfo {
    /// Extract human-friendly device & passcode metadata from a `GETRECORDS` [`EscrowRecordSummary`].
    ///
    /// Inspects Apple's `ClientMetadata` (and legacy/flat aliases) without ever
    /// exposing serial numbers, MIDs, or credentials.
    pub fn from_record_summary(rec: &EscrowRecordSummary) -> Self {
        let meta = &rec.metadata;
        let client_meta_owned = extract_nested_dict(meta, "ClientMetadata")
            .or_else(|| extract_nested_dict(meta, "client_metadata"))
            .or_else(|| extract_nested_dict(meta, "clientMetadata"))
            .or_else(|| extract_nested_dict(meta, "SecureBackupClientMetadata"));
        let client_meta = client_meta_owned.as_ref();

        let is_legacy_pcs = rec.label == LEGACY_STINGRAY_ESCROW_LABEL
            || rec.label == "com.apple.protectedcloudstorage.record.double";

        let raw_name = client_meta
            .and_then(|cm| {
                first_nonempty_str(
                    cm,
                    &[
                        "device_name",
                        "deviceName",
                        "SecureBackupDeviceName",
                    ],
                )
            })
            .or_else(|| {
                first_nonempty_str(
                    meta,
                    &[
                        "device_name",
                        "deviceName",
                        "SecureBackupDeviceName",
                        "com.apple.securebackup.record.device_name",
                    ],
                )
            });

        let model_version = client_meta
            .and_then(|cm| {
                first_nonempty_str(
                    cm,
                    &[
                        "device_model_version",
                        "deviceModelVersion",
                        "device_model_name",
                        "deviceModelName",
                    ],
                )
            })
            .or_else(|| {
                first_nonempty_str(
                    meta,
                    &[
                        "device_model_version",
                        "deviceModelVersion",
                        "device_model_name",
                        "deviceModelName",
                    ],
                )
            });

        let model_id = client_meta
            .and_then(|cm| {
                first_nonempty_str(cm, &["device_model", "deviceModel", "ProductType", "model"])
            })
            .or_else(|| {
                first_nonempty_str(meta, &["device_model", "deviceModel", "ProductType", "model"])
            });

        let model_class = client_meta
            .and_then(|cm| first_nonempty_str(cm, &["device_model_class", "deviceModelClass"]))
            .or_else(|| first_nonempty_str(meta, &["device_model_class", "deviceModelClass"]));

        let platform_label = client_meta
            .and_then(|cm| extract_platform_label(cm))
            .or_else(|| extract_platform_label(meta));

        let escrow_date = extract_escrow_short_date(meta, client_meta);

        let friendly_model = model_version
            .clone()
            .or_else(|| {
                model_id
                    .as_deref()
                    .and_then(friendly_apple_model_name)
                    .map(str::to_owned)
            })
            .or_else(|| model_class.clone())
            .or_else(|| model_id.clone())
            .or_else(|| platform_label.map(str::to_owned));

        let device_name = if is_legacy_pcs {
            Some("Legacy iCloud Keychain".to_string())
        } else {
            match (raw_name, friendly_model, escrow_date) {
                (Some(name), Some(model), _) if is_generic_device_name(&name) && model.len() > name.len() => {
                    Some(model)
                }
                (Some(name), _, _) => Some(name),
                (None, Some(model), Some(date)) => Some(format!("{model} ({date})")),
                (None, Some(model), None) => Some(model),
                (None, None, Some(date)) => Some(format!("Apple Device ({date})")),
                (None, None, None) => None,
            }
        };

        let explicit_numeric = client_meta
            .and_then(|cm| {
                first_bool(
                    cm,
                    &[
                        "SecureBackupUsesNumericPassphrase",
                        "secure_backup_uses_numeric_passphrase",
                        "UsesNumericPassphrase",
                        "usesNumericPassphrase",
                        "numeric_passcode",
                    ],
                )
            })
            .or_else(|| {
                first_bool(
                    meta,
                    &[
                        "SecureBackupUsesNumericPassphrase",
                        "secure_backup_uses_numeric_passphrase",
                        "UsesNumericPassphrase",
                        "usesNumericPassphrase",
                        "numeric_passcode",
                        "com.apple.securebackup.uses_numeric_passphrase",
                    ],
                )
            });

        let uses_complex = client_meta
            .and_then(|cm| {
                first_bool(
                    cm,
                    &[
                        "SecureBackupUsesComplexPassphrase",
                        "secure_backup_uses_complex_passphrase",
                        "UsesComplexPassphrase",
                        "usesComplexPassphrase",
                    ],
                )
            })
            .or_else(|| {
                first_bool(
                    meta,
                    &[
                        "SecureBackupUsesComplexPassphrase",
                        "secure_backup_uses_complex_passphrase",
                        "UsesComplexPassphrase",
                        "usesComplexPassphrase",
                        "com.apple.securebackup.uses_complex_passphrase",
                    ],
                )
            });

        let uses_random = first_bool(
            meta,
            &[
                "SecureBackupUsesRandomPassphrase",
                "UsesRandomPassphrase",
                "usesRandomPassphrase",
                "com.apple.securebackup.uses_random_passphrase",
            ],
        );

        let passcode_length = client_meta
            .and_then(|cm| {
                first_u64(
                    cm,
                    &[
                        "SecureBackupNumericPassphraseLength",
                        "secure_backup_numeric_passphrase_length",
                        "NumericPassphraseLength",
                        "PassphraseLength",
                        "passphraseLength",
                        "passcode_length",
                        "passphrase_length",
                    ],
                )
            })
            .or_else(|| {
                first_u64(
                    meta,
                    &[
                        "SecureBackupNumericPassphraseLength",
                        "secure_backup_numeric_passphrase_length",
                        "NumericPassphraseLength",
                        "PassphraseLength",
                        "passphraseLength",
                        "passcode_length",
                        "com.apple.securebackup.passphrase_length",
                    ],
                )
            })
            .filter(|&n| n > 0);

        let numeric_passcode = match (explicit_numeric, uses_complex, uses_random) {
            (_, Some(true), _) | (_, _, Some(true)) => Some(false),
            (Some(v), _, _) => Some(v),
            (None, Some(false), _) => Some(true),
            (None, None, _) if passcode_length.is_some() => Some(true),
            (None, None, _) => None,
        };

        Self {
            record_id: rec.record_id.clone(),
            label: rec.label.clone(),
            device_name,
            numeric_passcode,
            passcode_length,
            remaining_attempts: rec.remaining_attempts.map(u64::from),
            silent_attempt_allowed: rec.silent_attempt_allowed,
        }
    }

    /// Concise human-friendly passcode description (e.g. `"6-digit passcode"`,
    /// `"Custom passcode"`).
    pub fn passcode_summary(&self) -> String {
        match (self.numeric_passcode, self.passcode_length) {
            (Some(true), Some(len)) => format!("{len}-digit passcode"),
            (Some(true), None) => "Numeric passcode".to_string(),
            (Some(false), _) => "Custom passcode".to_string(),
            (None, Some(len)) => format!("{len}-digit passcode"),
            (None, None) => "Passcode or recovery key".to_string(),
        }
    }

    /// Single-line display title combining device name and passcode type
    /// (e.g. `"iPhone 16 Pro · 6-digit passcode"`).
    pub fn display_label(&self) -> String {
        let name = self
            .device_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Apple Device");
        if self.label == LEGACY_STINGRAY_ESCROW_LABEL {
            return name.to_string();
        }
        format!("{name} · {}", self.passcode_summary())
    }
}

/// Filter, rank, and convert `GETRECORDS` summaries into human-friendly
/// [`EscrowDeviceInfo`] entries:
/// - Drops internal `.double` companion records (which cannot be unlocked with a
///   user's device passcode).
/// - Drops legacy `com.apple.protectedcloudstorage.record` entries whenever
///   modern `com.apple.icdp.record.*` records exist; keeps legacy entries at
///   the bottom labeled `"Legacy iCloud Keychain"` only if no modern records exist.
/// - Orders modern records with attempts remaining, valid status, and newest
///   metadata timestamps first.
pub fn summarize_and_order_escrow_devices(records: &[EscrowRecordSummary]) -> Vec<EscrowDeviceInfo> {
    let mut modern: Vec<(&EscrowRecordSummary, EscrowDeviceInfo, Option<String>, bool)> =
        Vec::new();
    let mut legacy: Vec<EscrowDeviceInfo> = Vec::new();

    for rec in records {
        if rec.label.ends_with(".double") {
            continue;
        }
        let info = EscrowDeviceInfo::from_record_summary(rec);
        if rec.label.starts_with(ICDP_RECORD_LABEL_PREFIX) {
            let client_meta = extract_nested_dict(&rec.metadata, "ClientMetadata")
                .or_else(|| extract_nested_dict(&rec.metadata, "client_metadata"))
                .or_else(|| extract_nested_dict(&rec.metadata, "clientMetadata"));
            let date = extract_escrow_short_date(&rec.metadata, client_meta.as_ref());
            let is_invalid = rec
                .metadata
                .get("recordStatus")
                .and_then(|v| v.as_string())
                .is_some_and(|s| s.eq_ignore_ascii_case("invalid"))
                || rec
                    .metadata
                    .get("bottleValid")
                    .and_then(|v| v.as_string())
                    .is_some_and(|s| s.eq_ignore_ascii_case("invalid"));
            modern.push((rec, info, date, is_invalid));
        } else {
            legacy.push(info);
        }
    }

    if modern.is_empty() {
        return legacy;
    }

    modern.sort_by(|a, b| {
        let a_has_attempts = a.0.remaining_attempts.unwrap_or(1) > 0;
        let b_has_attempts = b.0.remaining_attempts.unwrap_or(1) > 0;
        b_has_attempts
            .cmp(&a_has_attempts)
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.1.device_name.is_some().cmp(&a.1.device_name.is_some()))
    });

    modern.into_iter().map(|(_, info, _, _)| info).collect()
}

fn is_generic_device_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "iphone" | "ipad" | "mac" | "macbook" | "macbook pro" | "macbook air" | "ipod touch"
    )
}

fn extract_platform_label(dict: &plist::Dictionary) -> Option<&'static str> {
    let v = dict.get("device_platform").or_else(|| dict.get("devicePlatform"))?;
    if let Some(n) = v.as_unsigned_integer().or_else(|| v.as_signed_integer().and_then(|i| u64::try_from(i).ok())) {
        return match n {
            1 => Some("Mac"),
            2 => Some("iPhone / iPad"),
            3 => Some("Apple TV"),
            4 => Some("Apple Watch"),
            6 => Some("Apple Vision Pro"),
            _ => None,
        };
    }
    if let Some(s) = v.as_string() {
        let lower = s.trim().to_ascii_lowercase();
        if lower.contains("mac") || lower.contains("osx") || lower == "1" {
            return Some("Mac");
        }
        if lower.contains("ios") || lower.contains("iphone") || lower == "2" {
            return Some("iPhone / iPad");
        }
    }
    None
}

fn extract_escrow_short_date(
    meta: &plist::Dictionary,
    client_meta: Option<&plist::Dictionary>,
) -> Option<String> {
    let candidates = [
        client_meta.and_then(|cm| cm.get("SecureBackupMetadataTimestamp")),
        client_meta.and_then(|cm| cm.get("secure_backup_metadata_timestamp")),
        meta.get("com.apple.securebackup.timestamp"),
        meta.get("SecureBackupMetadataTimestamp"),
        meta.get("timestamp"),
    ];
    for cand in candidates.into_iter().flatten() {
        if let Some(s) = cand.as_string() {
            if let Some(d) = parse_short_date_str(s) {
                return Some(d);
            }
        }
        if let Some(dt) = cand.as_date() {
            let xml = dt.to_xml_format();
            if let Some(d) = parse_short_date_str(&xml) {
                return Some(d);
            }
        }
    }
    None
}

fn parse_short_date_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() < 10 {
        return None;
    }
    let prefix = &s[..10];
    let bytes = prefix.as_bytes();
    // "YYYY-MM-DD..."
    if bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return Some(prefix.to_string());
    }
    // Apple legacy "dd-MM-yyyy HH:mm:ss"
    if bytes[2] == b'-'
        && bytes[5] == b'-'
        && bytes[0..2].iter().all(|b| b.is_ascii_digit())
        && bytes[3..5].iter().all(|b| b.is_ascii_digit())
        && bytes[6..10].iter().all(|b| b.is_ascii_digit())
    {
        return Some(format!("{}-{}-{}", &prefix[6..10], &prefix[3..5], &prefix[0..2]));
    }
    None
}

fn friendly_apple_model_name(model_id: &str) -> Option<&'static str> {
    let m = model_id.trim();
    match m {
        "iPhone17,1" => Some("iPhone 16 Pro"),
        "iPhone17,2" => Some("iPhone 16 Pro Max"),
        "iPhone17,3" => Some("iPhone 16"),
        "iPhone17,4" => Some("iPhone 16 Plus"),
        "iPhone17,5" => Some("iPhone 16e"),
        "iPhone16,1" => Some("iPhone 15 Pro"),
        "iPhone16,2" => Some("iPhone 15 Pro Max"),
        "iPhone15,4" => Some("iPhone 15"),
        "iPhone15,5" => Some("iPhone 15 Plus"),
        "iPhone15,2" => Some("iPhone 14 Pro"),
        "iPhone15,3" => Some("iPhone 14 Pro Max"),
        "iPhone14,7" => Some("iPhone 14"),
        "iPhone14,8" => Some("iPhone 14 Plus"),
        "iPhone14,2" => Some("iPhone 13 Pro"),
        "iPhone14,3" => Some("iPhone 13 Pro Max"),
        "iPhone14,4" => Some("iPhone 13 mini"),
        "iPhone14,5" => Some("iPhone 13"),
        "Mac16,1" | "Mac16,5" | "Mac16,6" | "Mac16,7" | "Mac16,8" => Some("MacBook Pro (M4)"),
        "Mac16,12" | "Mac16,13" => Some("MacBook Air (M4)"),
        "Mac16,10" | "Mac16,11" => Some("Mac mini (M4)"),
        "Mac15,3" | "Mac15,6" | "Mac15,7" | "Mac15,8" | "Mac15,9" | "Mac15,10" | "Mac15,11" => {
            Some("MacBook Pro (M3)")
        }
        "Mac15,12" | "Mac15,13" => Some("MacBook Air (M3)"),
        "Mac14,5" | "Mac14,6" | "Mac14,9" | "Mac14,10" => Some("MacBook Pro (M2)"),
        "Mac14,2" | "Mac14,15" => Some("MacBook Air (M2)"),
        _ if m.starts_with("iPhone18,") => Some("iPhone 17"),
        _ if m.starts_with("iPhone") => Some("iPhone"),
        _ if m.starts_with("iPad") => Some("iPad"),
        _ if m.starts_with("MacBookPro") => Some("MacBook Pro"),
        _ if m.starts_with("MacBookAir") => Some("MacBook Air"),
        _ if m.starts_with("MacBook") => Some("MacBook"),
        _ if m.starts_with("iMac") => Some("iMac"),
        _ if m.starts_with("Macmini") => Some("Mac mini"),
        _ if m.starts_with("MacStudio") => Some("Mac Studio"),
        _ if m.starts_with("Mac") => Some("Mac"),
        _ => None,
    }
}

fn extract_nested_dict(dict: &plist::Dictionary, key: &str) -> Option<plist::Dictionary> {
    let val = dict.get(key)?;
    if let Some(d) = val.as_dictionary() {
        return Some(d.clone());
    }
    if let Some(bytes) = val.as_data() {
        if let Ok(inner) = plist::from_bytes::<plist::Value>(bytes) {
            if let Some(d) = inner.into_dictionary() {
                return Some(d);
            }
        }
    }
    if let Some(s) = val.as_string() {
        let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()) {
            if let Ok(inner) = plist::from_bytes::<plist::Value>(&bytes) {
                if let Some(d) = inner.into_dictionary() {
                    return Some(d);
                }
            }
        }
    }
    None
}

fn first_nonempty_str(dict: &plist::Dictionary, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = dict.get(k).and_then(plist::Value::as_string) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn first_bool(dict: &plist::Dictionary, keys: &[&str]) -> Option<bool> {
    for &k in keys {
        let Some(v) = dict.get(k) else { continue };
        if let Some(b) = v.as_boolean() {
            return Some(b);
        }
        if let Some(i) = v.as_signed_integer() {
            return Some(i != 0);
        }
        if let Some(s) = v.as_string() {
            if s.eq_ignore_ascii_case("true") || s == "1" {
                return Some(true);
            }
            if s.eq_ignore_ascii_case("false") || s == "0" {
                return Some(false);
            }
        }
    }
    None
}

fn first_u64(dict: &plist::Dictionary, keys: &[&str]) -> Option<u64> {
    for &k in keys {
        let Some(v) = dict.get(k) else { continue };
        if let Some(u) = v.as_unsigned_integer() {
            return Some(u);
        }
        if let Some(i) = v.as_signed_integer() {
            if i >= 0 {
                return Some(i as u64);
            }
        }
    }
    None
}

/// Resolve the account's `escrowProxyUrl`, DSID, and auth tokens from [`Client`].
fn resolve_escrow_connection(
    client: &mut Client,
    anisette: &mut dyn AnisetteProvider,
) -> Result<(String, String, String, Option<String>)> {
    let ck = client
        .cloudkit_session()
        .ok_or_else(|| IMessageError::Auth("escrow recovery requires an active MME session".into()))?;
    let dsid = ck.dsid.clone();
    let mme_auth_token = ck.mme_auth_token.clone();
    let fallback_url = ck.escrow_proxy_url.clone();
    let pet_token = client
        .login_session()
        .map(|l| l.pet_token.clone())
        .filter(|s| !s.is_empty());

    let escrow_url = match client.fetch_account_settings(anisette) {
        Ok(bundle) => bundle.escrow_proxy_url.or(fallback_url),
        Err(err) => {
            if let Some(url) = fallback_url {
                log::debug!("fetch_account_settings failed ({err}); using cached escrowProxyUrl");
                Some(url)
            } else {
                return Err(err);
            }
        }
    }
    .ok_or_else(|| {
        IMessageError::Escrow(
            "account settings did not advertise an escrowProxyUrl (iCloud Keychain may be disabled)"
                .into(),
        )
    })?;

    Ok((escrow_url, dsid, mme_auth_token, pet_token))
}

/// Build an [`EscrowProxyClient`] and fetch `GETRECORDS` safely (read-only,
/// ZERO recovery attempts consumed). Falls back from `mmeAuthToken` to `BasicPet`
/// (or `X-MobileMe-AuthToken` with `PET`) only for this read-only metadata query
/// if the primary token is rejected with HTTP 401/403.
fn open_escrow_and_get_records(
    escrow_url: &str,
    dsid: &str,
    mme_auth_token: &str,
    pet_token: Option<&str>,
    apple_id_email: Option<&str>,
    headers: &EscrowRequestHeaders,
) -> Result<(EscrowProxyClient, Vec<EscrowRecordSummary>)> {
    let primary = EscrowProxyClient::new(escrow_url, dsid, mme_auth_token)?;
    match primary.get_records(headers, DEFAULT_PCS_ESCROW_LABEL) {
        Ok(records) => Ok((primary, records)),
        Err(primary_err) => {
            let auth_rejected = {
                let msg = primary_err.to_string();
                msg.contains("401") || msg.contains("403")
            };
            if auth_rejected {
                if let Some(pet) = pet_token.filter(|p| !p.trim().is_empty()) {
                    if let Some(email) = apple_id_email.filter(|e| !e.trim().is_empty()) {
                        if let Ok(basic_client) =
                            EscrowProxyClient::new_with_pet(escrow_url, email, pet)
                        {
                            if let Ok(records) =
                                basic_client.get_records(headers, DEFAULT_PCS_ESCROW_LABEL)
                            {
                                return Ok((basic_client, records));
                            }
                        }
                    }
                    if pet != mme_auth_token {
                        let secondary = EscrowProxyClient::new(escrow_url, dsid, pet)?;
                        if let Ok(records) =
                            secondary.get_records(headers, DEFAULT_PCS_ESCROW_LABEL)
                        {
                            return Ok((secondary, records));
                        }
                    }
                }
            }
            Err(primary_err)
        }
    }
}

/// Resolve the Apple ID email address needed for Escrow `BasicPet` authentication.
fn resolve_escrow_email(passed: Option<&str>) -> Option<String> {
    let clean = |raw: &str| -> Option<String> {
        let t = raw.trim();
        let stripped = t.strip_prefix("mailto:").unwrap_or(t).trim();
        (!stripped.is_empty()).then(|| stripped.to_string())
    };
    if let Some(email) = passed.and_then(clean) {
        return Some(email);
    }
    if let Ok(env_email) = std::env::var("APPLE_ID_EMAIL") {
        if let Some(email) = clean(&env_email) {
            return Some(email);
        }
    }
    let mut candidate_dirs: Vec<std::path::PathBuf> = Vec::new();
    for var in ["IMSG_STATE_DIR", "LIVE_STATE_DIR"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                candidate_dirs.push(std::path::PathBuf::from(val.trim()));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let legacy = std::path::PathBuf::from(&home).join(".imsg-state");
        if legacy.exists() {
            candidate_dirs.push(legacy);
        }
    }
    if let Ok(default_dir) = crate::store::LocalStore::default_state_dir() {
        candidate_dirs.push(default_dir);
    }
    for dir in candidate_dirs {
        let cfg_path = dir.join("config.json");
        if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(email) = val.get("apple_id_email").and_then(|v| v.as_str()).and_then(clean)
                {
                    return Some(email);
                }
                if let Some(handle) = val.get("default_handle").and_then(|v| v.as_str()).and_then(clean)
                {
                    if handle.contains('@') {
                        return Some(handle);
                    }
                }
            }
        }
    }
    None
}

/// Safely enumerate iCloud Keychain Escrow device records via read-only
/// `GETRECORDS`.
///
/// Never consumes a SecureBackup recovery attempt.
pub fn list_escrow_devices(
    client: &mut Client,
    anisette: &mut dyn AnisetteProvider,
) -> Result<Vec<EscrowDeviceInfo>> {
    let (escrow_url, dsid, mme_auth_token, pet_token) =
        resolve_escrow_connection(client, anisette)?;
    let ani_data = anisette.get_data()?;
    let headers = EscrowRequestHeaders::from_anisette(&ani_data);
    let email = resolve_escrow_email(None);
    let (_escrow_client, records) = open_escrow_and_get_records(
        &escrow_url,
        &dsid,
        &mme_auth_token,
        pet_token.as_deref(),
        email.as_deref(),
        &headers,
    )?;
    Ok(summarize_and_order_escrow_devices(&records))
}

/// Parse a CloudKit CKKS `tlkshare` [`Record`] into a [`TlkShare`] struct ready
/// for [`unwrap_tlk_share`].
pub fn parse_tlk_share_record(record: &Record, zone_name: &str) -> Option<TlkShare> {
    let rtype = record
        .r#type
        .as_ref()
        .and_then(|t| t.name.as_deref())
        .unwrap_or("");
    let has_wrapped = record_field_bytes_or_b64_string(record, "wrappedkey").is_some()
        || record_field_bytes_or_b64_string(record, "wrappedKey").is_some();
    if !rtype.eq_ignore_ascii_case("tlkshare") && !(has_wrapped && record_field_str(record, "receiver").is_some()) {
        return None;
    }

    let wrapped_key = record_field_bytes_or_b64_string(record, "wrappedkey")
        .or_else(|| record_field_bytes_or_b64_string(record, "wrappedKey"))?;
    let receiver = record_field_str(record, "receiver")
        .or_else(|| record_field_str(record, "recv"));
    let sender = record_field_str(record, "sender");
    let receiver_pub = record_field_bytes_or_b64_string(record, "receiverPublicEncryptionKey")
        .or_else(|| record_field_bytes_or_b64_string(record, "recvpubenc"))
        .or_else(|| record_field_bytes_or_b64_string(record, "receiverpubenc"));
    let signature = record_field_bytes_or_b64_string(record, "signature");
    let key_id = record_ref_uuid(record, "parentkeyref")
        .or_else(|| record_field_str(record, "keyid"))
        .or_else(|| record_field_str(record, "keyId"))
        .or_else(|| {
            record
                .record_identifier
                .as_ref()
                .and_then(|id| id.value.as_ref())
                .and_then(|v| v.name.clone())
        });
    let service = record_field_str(record, "service")
        .or_else(|| record_field_str(record, "view"))
        .unwrap_or_else(|| zone_name.to_string());

    Some(TlkShare {
        service: Some(service),
        curve: record_field_u64(record, "curve"),
        epoch: record_field_u64(record, "epoch"),
        key_id,
        poisoned: record_field_u64(record, "poisoned").and_then(|v| u32::try_from(v).ok()),
        receiver,
        receiver_public_encryption_key: receiver_pub,
        sender,
        signature,
        version: record_field_u64(record, "version").and_then(|v| u32::try_from(v).ok()),
        wrapped_key: Some(wrapped_key),
    })
}

fn find_record_field<'a>(
    record: &'a Record,
    name: &str,
) -> Option<&'a crate::cloudkit_proto::record::Field> {
    record.record_field.iter().find(|f| {
        f.identifier
            .as_ref()
            .and_then(|id| id.name.as_deref())
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
    })
}

fn record_field_str(record: &Record, name: &str) -> Option<String> {
    find_record_field(record, name)?
        .value
        .as_ref()?
        .string_value
        .clone()
}

fn record_field_bytes_or_b64_string(record: &Record, name: &str) -> Option<String> {
    let val = find_record_field(record, name)?.value.as_ref()?;
    if let Some(s) = &val.string_value {
        if !s.trim().is_empty() {
            return Some(s.trim().to_string());
        }
    }
    if let Some(b) = &val.bytes_value {
        if !b.is_empty() {
            return Some(base64::engine::general_purpose::STANDARD.encode(b));
        }
    }
    None
}

fn record_field_u64(record: &Record, name: &str) -> Option<u64> {
    let i = find_record_field(record, name)?
        .value
        .as_ref()?
        .signed_value?;
    u64::try_from(i).ok()
}

fn record_ref_uuid(record: &Record, name: &str) -> Option<String> {
    find_record_field(record, name)?
        .value
        .as_ref()?
        .reference_value
        .as_ref()?
        .record_identifier
        .as_ref()?
        .value
        .as_ref()?
        .name
        .clone()
}

/// Select the Messages3 (`iMessage`) PCS service key from recovered CKKS PCS
/// keys, validate it with [`crate::pcs_zone::parse_pcs_private_key`], and encode
/// it in canonical 96-byte `pub_x(32) || pub_y(32) || priv_scalar(32)` format
/// for `pcs_messages3.bin`.
pub fn select_and_encode_messages3_pcs_key(keys: &[PcsServiceKey]) -> Result<Vec<u8>> {
    let chosen = keys
        .iter()
        .find(|k| k.service_id == Some(PCS_SERVICE_MESSAGES3))
        .or_else(|| {
            keys.iter().find(|k| {
                let lower = k.service_name.to_ascii_lowercase();
                lower.contains("imessage")
                    || lower.contains("messages3")
                    || lower.contains("messages")
            })
        })
        .ok_or_else(|| {
            IMessageError::CloudKit(format!(
                "no Messages3 PCS service key found among {} recovered PCS key(s)",
                keys.len()
            ))
        })?;

    encode_validated_pcs_key(&chosen.raw_v_data)
}

/// Validate raw PCS key bytes via [`crate::pcs_zone::parse_pcs_private_key`] and
/// encode them into canonical 96-byte `pub_x(32) || pub_y(32) || priv_scalar(32)`
/// bytes suitable for saving to `pcs_messages3.bin`.
pub fn encode_validated_pcs_key(raw_key: &[u8]) -> Result<Vec<u8>> {
    let (pub_x, mut priv_scalar) = crate::pcs_zone::parse_pcs_private_key(raw_key)?;
    let pub_uncompressed = crate::p256::public_from_scalar(&priv_scalar);
    if pub_uncompressed.len() != 65 || pub_uncompressed[0] != 0x04 {
        priv_scalar.zeroize();
        return Err(IMessageError::Crypto(
            "recovered PCS private scalar failed P-256 public key derivation".into(),
        ));
    }
    let mut canonical = Vec::with_capacity(96);
    canonical.extend_from_slice(&pub_uncompressed[1..33]);
    canonical.extend_from_slice(&pub_uncompressed[33..65]);
    canonical.extend_from_slice(&priv_scalar);
    priv_scalar.zeroize();

    // Round-trip validation through parse_pcs_private_key.
    let (check_x, mut check_d) = crate::pcs_zone::parse_pcs_private_key(&canonical)?;
    let matches_pub = check_x == pub_uncompressed[1..33]
        && (pub_x.len() != 32 || pub_x == pub_uncompressed[1..33]);
    check_d.zeroize();
    if !matches_pub {
        canonical.zeroize();
        return Err(IMessageError::Crypto(
            "recovered PCS key failed round-trip validation".into(),
        ));
    }
    Ok(canonical)
}

fn fetch_all_zone_records(
    kc: &CloudKitClient,
    anisette: &mut dyn AnisetteProvider,
    zone_name: &str,
    owner_id: &str,
) -> Result<Vec<Record>> {
    const MAX_PAGES: usize = 256;
    let mut records = Vec::new();
    let mut token: Option<Vec<u8>> = None;
    for _ in 0..MAX_PAGES {
        let page = kc.retrieve_changes(anisette, zone_name, owner_id, token.as_deref())?;
        for ch in page.changes {
            if let Some(rec) = ch.record {
                records.push(rec);
            }
        }
        let more_coming = match page.status {
            1 => true,
            2 => false,
            _ => false,
        };
        let unchanged = page.continuation_token.as_deref() == token.as_deref();
        if let Some(next) = page.continuation_token.filter(|t| !t.is_empty()) {
            token = Some(next);
        } else {
            break;
        }
        if !more_coming || unchanged {
            break;
        }
    }
    Ok(records)
}

fn find_external_ot_bottle(
    zone_records: &[(String, Vec<Record>)],
    bottle_id: Option<&str>,
) -> Option<OtBottle> {
    for (_zone, recs) in zone_records {
        for rec in recs {
            let rec_name = rec
                .record_identifier
                .as_ref()
                .and_then(|id| id.value.as_ref())
                .and_then(|v| v.name.as_deref())
                .unwrap_or("");
            let rtype = rec
                .r#type
                .as_ref()
                .and_then(|t| t.name.as_deref())
                .unwrap_or("");
            let id_matches = bottle_id.is_some_and(|bid| {
                rec_name == bid || record_field_str(rec, "bottleID").as_deref() == Some(bid)
            });
            if !id_matches && !rtype.to_ascii_lowercase().contains("bottle") {
                continue;
            }
            for fname in ["bottle", "otBottle", "contents", "data"] {
                if let Some(raw) = find_record_field(rec, fname)
                    .and_then(|f| f.value.as_ref())
                    .and_then(|v| v.bytes_value.as_deref())
                {
                    if let Ok(b) = OtBottle::decode(raw) {
                        if b.ciphertext.is_some() {
                            return Some(b);
                        }
                    }
                }
            }
        }
    }
    None
}

/// End-to-end one-shot iCloud Keychain Escrow recovery for the `Messages3` PCS
/// service private key (`pcs_messages3.bin`).
///
/// Uses `X-MobileMe-AuthToken` for read-only `GETRECORDS`, and authenticates
/// `SRP_INIT` + `RECOVER` with `Basic base64(apple_id_email:pet_token)` as
/// required by Apple's SecureBackup Escrow Proxy for iCDP / Octagon records.
///
/// # Safety
/// - **NEVER retries automatically** on wrong passcode or recovery key (Apple
///   SecureBackup enforces a ~10-attempt lockout counter).
/// - Enforces `min_remaining_attempts = 1` so the final attempt is never spent
///   accidentally.
/// - Refuses empty secrets before contacting Escrow Proxy.
/// - Never logs the user's secret or recovered private key bytes.
pub fn recover_messages3_pcs_key(
    client: &mut Client,
    anisette: &mut dyn AnisetteProvider,
    record_id: Option<String>,
    secret: RecoverySecret,
) -> Result<Vec<u8>> {
    recover_messages3_pcs_key_with_pet(client, anisette, None, record_id, secret)
}

/// End-to-end one-shot iCloud Keychain Escrow recovery for the `Messages3` PCS
/// service private key (`pcs_messages3.bin`) with an explicit optional Apple ID
/// email address for `Basic base64(email:pet)` authentication on `SRP_INIT` and
/// `RECOVER`.
///
/// If the GSA `pet_token` is missing/empty or `SRP_INIT` returns HTTP 401 /
/// `errorCode=-3001` (expired PET, 0 escrow passcode attempts consumed), returns
/// an [`IMessageError::Auth`] matching [`is_pet_reauth_required`].
pub fn recover_messages3_pcs_key_with_pet(
    client: &mut Client,
    anisette: &mut dyn AnisetteProvider,
    apple_id_email: Option<&str>,
    record_id: Option<String>,
    secret: RecoverySecret,
) -> Result<Vec<u8>> {
    let mut check_bytes = secret.normalized_bytes();
    let is_empty = check_bytes.is_empty();
    check_bytes.zeroize();
    if is_empty {
        return Err(IMessageError::Escrow(
            "refusing escrow recovery with an empty secret".into(),
        ));
    }

    let email = resolve_escrow_email(apple_id_email).ok_or_else(|| {
        IMessageError::Auth(
            "Escrow unlock requires your Apple ID email (set apple_id_email in config.json or run `imsg login` first)."
                .into(),
        )
    })?;

    let (escrow_url, dsid, mme_auth_token, pet_token) =
        resolve_escrow_connection(client, anisette)?;
    let mut pet = pet_token
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| IMessageError::Auth(ESCROW_PET_AUTH_REQUIRED_MSG.into()))?;
    let adsid = client
        .login_session()
        .map(|l| l.adsid.clone())
        .filter(|s| !s.is_empty());
    let ani_data = anisette.get_data()?;
    let headers = EscrowRequestHeaders::from_anisette(&ani_data);

    // 1. Fetch escrow records via safe read-only GETRECORDS first (0 attempts used).
    let (_records_client, preview_records) = open_escrow_and_get_records(
        &escrow_url,
        &dsid,
        &mme_auth_token,
        Some(&pet),
        Some(&email),
        &headers,
    )?;

    // 2. Authenticate SRP_INIT + RECOVER with Basic base64(apple_id_email:pet_token)
    //    and sbd User-Agent / X-MMe-Client-Info (NEVER retried on RECOVER failure!).
    let pet_client = EscrowProxyClient::new_with_pet(&escrow_url, &email, &pet)?;
    pet.zeroize();

    let mut cfg = EscrowRecoveryConfig::new(dsid, secret);
    cfg.adsid = adsid.clone();
    cfg.record_id = record_id;
    cfg.min_remaining_attempts = 1;
    let escrow_res = recover_escrow_bottle_with_records(&pet_client, &headers, &cfg, &preview_records)?;

    // 3. Connect to CloudKit Keychain container (`com.apple.security.keychain`)
    //    and fetch CKKS zones (`ProtectedCloudStorage`, `Manatee`, `Engram`, `Backups`).
    let mut kc = client.cloudkit_keychain_client()?;
    let kc_ani = anisette.get_data()?;
    kc.ck_app_init(&mme_auth_token, &kc_ani)?;
    let owner_id = kc.owner_id();

    let discovered_zones = kc.list_zones(anisette).unwrap_or_default();
    let mut target_zones: Vec<String> = Vec::new();
    for &z in DEFAULT_KEYCHAIN_ZONES {
        if discovered_zones.is_empty() || discovered_zones.iter().any(|dz| dz == z) {
            target_zones.push(z.to_string());
        }
    }
    for dz in &discovered_zones {
        let lower = dz.to_ascii_lowercase();
        if (lower.contains("pcs")
            || lower.contains("protectedcloudstorage")
            || lower.contains("manatee")
            || lower.contains("engram")
            || lower.contains("backup")
            || lower.contains("message"))
            && !target_zones.iter().any(|z| z == dz)
        {
            target_zones.push(dz.clone());
        }
    }
    if target_zones.is_empty() {
        target_zones = DEFAULT_KEYCHAIN_ZONES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }

    let mut fetched_zones: Vec<(String, Vec<Record>)> = Vec::new();
    for zone_name in &target_zones {
        match fetch_all_zone_records(&kc, anisette, zone_name, &owner_id) {
            Ok(recs) if !recs.is_empty() => fetched_zones.push((zone_name.clone(), recs)),
            Ok(_) => {}
            Err(err) => log::debug!("CKKS zone {zone_name} fetch skipped: {err}"),
        }
    }

    // 4. Obtain RecoveredBottleKeys (inline from escrow plist or external OTBottle in CloudKit).
    let bottle_keys = if let Some(keys) = escrow_res.bottle_keys.clone() {
        keys
    } else if let Some(entropy) = escrow_res.escrow_bottle.bottle_entropy.as_deref() {
        let bottle_id = escrow_res.escrow_bottle.bottle_id.as_deref();
        let ot_bottle = find_external_ot_bottle(&fetched_zones, bottle_id).ok_or_else(|| {
            IMessageError::Escrow(
                "escrow record recovered entropy but no matching OTBottle was found in CloudKit Keychain"
                    .into(),
            )
        })?;
        decrypt_ot_bottle_with_adsid(&ot_bottle, entropy, adsid.as_deref())?
    } else {
        return Err(IMessageError::Escrow(
            "escrow recovery completed but record contained neither OTBottle nor bottle entropy"
                .into(),
        ));
    };

    // 5. Extract & unwrap all CKKS TLKShare records using the recovered peer encryption key.
    let mut shares: Vec<TlkShare> = Vec::new();
    for (zone_name, recs) in &fetched_zones {
        for rec in recs {
            if let Some(share) = parse_tlk_share_record(rec, zone_name) {
                shares.push(share);
            }
        }
    }

    let mut tlks_by_zone: BTreeMap<String, Vec<SivKey>> = BTreeMap::new();
    let mut all_tlks: Vec<SivKey> = Vec::new();
    for share in &shares {
        if let Ok(tlk) = unwrap_tlk_share(share, &bottle_keys) {
            let service = share
                .service
                .as_deref()
                .unwrap_or(ZONE_PROTECTED_CLOUD_STORAGE)
                .to_string();
            tlks_by_zone.entry(service).or_default().push(tlk.clone());
            all_tlks.push(tlk);
        }
    }

    if all_tlks.is_empty() {
        return Err(IMessageError::CloudKit(format!(
            "unlocked escrow bottle for peer {}, but no CKKS TLKShare could be unwrapped across {} zone(s)",
            bottle_keys.peer_id,
            fetched_zones.len()
        )));
    }

    // 6. Decrypt CKKS zones & extract PCS service private keys.
    let mut pcs_keys: Vec<PcsServiceKey> = Vec::new();
    for (zone_name, recs) in &fetched_zones {
        let mut decrypted_ok = false;
        if let Some(zone_tlks) = tlks_by_zone.get(zone_name) {
            for tlk in zone_tlks {
                if let Ok((_hier, items)) = decrypt_zone_records(zone_name, recs, tlk) {
                    pcs_keys.extend(extract_pcs_service_keys(&items));
                    decrypted_ok = true;
                    break;
                }
            }
        }
        if !decrypted_ok {
            for tlk in &all_tlks {
                if let Ok((_hier, items)) = decrypt_zone_records(zone_name, recs, tlk) {
                    pcs_keys.extend(extract_pcs_service_keys(&items));
                    break;
                }
            }
        }
    }

    for k in &mut all_tlks {
        k.zeroize();
    }
    for list in tlks_by_zone.values_mut() {
        for k in list {
            k.zeroize();
        }
    }

    // 7. Select & validate the Messages3 PCS service key.
    select_and_encode_messages3_pcs_key(&pcs_keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escrow::seal_ot_bottle;

    #[test]
    fn p384_ies_encrypt_decrypt_and_nskeyed_archive_roundtrip() {
        let priv_scalar = [0x37u8; 48];
        let pub_key = p384::public_from_scalar(&priv_scalar);

        let pt = b"64-byte-tlk-serialized-payload";
        let ies = ies_encrypt_p384(&pub_key, pt).unwrap();
        assert_eq!(ies.ephemeral_public_key.len(), 97);
        assert_eq!(ies.auth_tag.len(), 16);

        // Direct decrypt
        let dec = ies_decrypt_p384(&priv_scalar, &ies).unwrap();
        assert_eq!(dec, pt);

        // NSKeyedArchiver bplist round-trip
        let archive = encode_ies_nskeyed_archive(&ies).unwrap();
        let decoded = decode_ies_nskeyed_archive(&archive).unwrap();
        assert_eq!(decoded, ies);
        assert_eq!(ies_decrypt_p384(&priv_scalar, &decoded).unwrap(), pt);

        // Compact binary round-trip
        let compact = ies.to_compact_bytes();
        let decoded_compact = decode_ies_nskeyed_archive(&compact).unwrap();
        assert_eq!(decoded_compact, ies);

        // Wrong receiver key fails GCM authentication
        assert!(ies_decrypt_p384(&[0x99u8; 48], &ies).is_err());
    }

    #[test]
    fn unwrap_tlk_share_recovers_serialized_tlk() {
        let sig_scalar = [0x11u8; 48];
        let enc_scalar = [0x22u8; 48];
        let enc_pub = p384::public_from_scalar(&enc_scalar);
        let entropy = [0x55u8; 32];

        let bottle = seal_ot_bottle(
            "SHA256:peer-a",
            "bottle-1",
            &sig_scalar,
            &enc_scalar,
            &entropy,
            None,
            None,
        )
        .unwrap();
        let bottle_keys = crate::escrow::decrypt_ot_bottle(&bottle, &entropy).unwrap();

        let tlk = SivKey::generate_256();
        let serialized = CuttlefishSerializedKey {
            uuid: Some("tlk-uuid-1".into()),
            zone_name: Some("ProtectedCloudStorage".into()),
            keyclass: Some("tlk".into()),
            key: Some(tlk.as_bytes().to_vec()),
        };
        let ies = ies_encrypt_p384(&enc_pub, &serialized.encode_to_vec()).unwrap();
        let archive = encode_ies_nskeyed_archive(&ies).unwrap();

        let share = TlkShare {
            service: Some("ProtectedCloudStorage".into()),
            curve: Some(4),
            epoch: Some(1),
            key_id: Some("tlk-uuid-1".into()),
            poisoned: Some(0),
            receiver: Some("SHA256:peer-a".into()),
            receiver_public_encryption_key: Some(
                base64::engine::general_purpose::STANDARD.encode(&enc_pub),
            ),
            sender: Some("SHA256:peer-sponsor".into()),
            signature: None,
            version: Some(0),
            wrapped_key: Some(base64::engine::general_purpose::STANDARD.encode(&archive)),
        };

        let recovered_tlk = unwrap_tlk_share(&share, &bottle_keys).unwrap();
        assert_eq!(recovered_tlk, tlk);
    }

    #[test]
    fn escrow_device_info_parses_flat_and_nested_client_metadata() {
        // 1. Flat metadata (numeric 6-digit passcode)
        let mut flat_meta = plist::Dictionary::new();
        flat_meta.insert("device_name".into(), plist::Value::String("Deniz's iPhone 16 Pro".into()));
        flat_meta.insert("UsesNumericPassphrase".into(), plist::Value::Boolean(true));
        flat_meta.insert("PassphraseLength".into(), plist::Value::Integer(6.into()));
        let rec1 = EscrowRecordSummary {
            record_id: "REC-IPHONE-01".into(),
            label: DEFAULT_PCS_ESCROW_LABEL.into(),
            bottle_id: Some("bottle-1".into()),
            remaining_attempts: Some(9),
            silent_attempt_allowed: false,
            srp_salt: None,
            pbkdf2_rounds: Some(20_000),
            club_cert_der: None,
            metadata: flat_meta,
        };
        let info1 = EscrowDeviceInfo::from_record_summary(&rec1);
        assert_eq!(info1.record_id, "REC-IPHONE-01");
        assert_eq!(info1.device_name.as_deref(), Some("Deniz's iPhone 16 Pro"));
        assert_eq!(info1.numeric_passcode, Some(true));
        assert_eq!(info1.passcode_length, Some(6));
        assert_eq!(info1.remaining_attempts, Some(9));
        assert!(!info1.silent_attempt_allowed);

        // 2. Binary-plist encoded nested `client_metadata` + complex passcode
        let mut nested = plist::Dictionary::new();
        nested.insert("device_model_name".into(), plist::Value::String("MacBook Pro (M4 Max)".into()));
        nested.insert("UsesComplexPassphrase".into(), plist::Value::Boolean(true));
        nested.insert("passcode_length".into(), plist::Value::Integer(12.into()));
        let mut nested_bplist = Vec::new();
        plist::to_writer_binary(&mut nested_bplist, &plist::Value::Dictionary(nested)).unwrap();

        let mut outer_meta = plist::Dictionary::new();
        outer_meta.insert("client_metadata".into(), plist::Value::Data(nested_bplist));
        let rec2 = EscrowRecordSummary {
            record_id: "REC-MAC-02".into(),
            label: DEFAULT_PCS_ESCROW_LABEL.into(),
            bottle_id: None,
            remaining_attempts: Some(10),
            silent_attempt_allowed: true,
            srp_salt: None,
            pbkdf2_rounds: None,
            club_cert_der: None,
            metadata: outer_meta,
        };
        let info2 = EscrowDeviceInfo::from_record_summary(&rec2);
        assert_eq!(info2.device_name.as_deref(), Some("MacBook Pro (M4 Max)"));
        assert_eq!(info2.numeric_passcode, Some(false));
        assert_eq!(info2.passcode_length, Some(12));
        assert_eq!(info2.remaining_attempts, Some(10));
        assert!(info2.silent_attempt_allowed);
    }

    #[test]
    fn real_apple_metadata_list_extracts_client_metadata_and_filters_legacy_and_double() {
        use crate::escrow_client::parse_get_records_response;

        let make_b64_meta = |dict: plist::Dictionary| -> plist::Value {
            let mut buf = Vec::new();
            plist::to_writer_binary(&mut buf, &plist::Value::Dictionary(dict)).unwrap();
            plist::Value::String(base64::engine::general_purpose::STANDARD.encode(buf))
        };

        // Record 1: modern iPhone with PascalCase ClientMetadata (numeric 6-digit).
        let mut cm1 = plist::Dictionary::new();
        cm1.insert("device_name".into(), plist::Value::String("iPhone".into()));
        cm1.insert("device_model".into(), plist::Value::String("iPhone17,1".into()));
        cm1.insert(
            "device_model_version".into(),
            plist::Value::String("iPhone 16 Pro".into()),
        );
        cm1.insert("device_platform".into(), plist::Value::Integer(2.into()));
        cm1.insert(
            "SecureBackupUsesNumericPassphrase".into(),
            plist::Value::Integer(1.into()),
        );
        cm1.insert(
            "SecureBackupNumericPassphraseLength".into(),
            plist::Value::Integer(6.into()),
        );
        cm1.insert(
            "SecureBackupMetadataTimestamp".into(),
            plist::Value::String("2026-12-20 12:00:00".into()),
        );
        let mut m1 = plist::Dictionary::new();
        m1.insert("ClientMetadata".into(), plist::Value::Dictionary(cm1));
        m1.insert("bottleID".into(), plist::Value::String("BOTTLE-IPHONE".into()));

        // Record 2: modern Mac without custom device_name, complex passphrase (length 0 sentinel).
        let mut cm2 = plist::Dictionary::new();
        cm2.insert("device_model".into(), plist::Value::String("Mac16,5".into()));
        cm2.insert("device_platform".into(), plist::Value::Integer(1.into()));
        cm2.insert(
            "SecureBackupUsesComplexPassphrase".into(),
            plist::Value::Boolean(true),
        );
        cm2.insert(
            "SecureBackupNumericPassphraseLength".into(),
            plist::Value::Integer(0.into()),
        );
        let mut m2 = plist::Dictionary::new();
        m2.insert("ClientMetadata".into(), plist::Value::Dictionary(cm2));
        m2.insert(
            "com.apple.securebackup.timestamp".into(),
            plist::Value::String("15-11-2026 08:30:00".into()),
        );

        let make_entry = |label: &str, meta: plist::Value, rem: u64| -> plist::Value {
            let mut e = plist::Dictionary::new();
            e.insert("label".into(), plist::Value::String(label.into()));
            e.insert("metadata".into(), meta);
            e.insert("remainingAttempts".into(), plist::Value::Integer(rem.into()));
            e.insert("silentAttemptAllowed".into(), plist::Value::Boolean(true));
            plist::Value::Dictionary(e)
        };

        let mut resp = plist::Dictionary::new();
        resp.insert("status".into(), plist::Value::Integer(0.into()));
        resp.insert(
            "metadataList".into(),
            plist::Value::Array(vec![
                make_entry(LEGACY_STINGRAY_ESCROW_LABEL, make_b64_meta(plist::Dictionary::new()), 10),
                make_entry("com.apple.icdp.record.SHA256:mac.double", make_b64_meta(m2.clone()), 10),
                make_entry("com.apple.icdp.record.SHA256:mac", make_b64_meta(m2), 10),
                make_entry("com.apple.icdp.record.SHA256:iphone", make_b64_meta(m1), 9),
            ]),
        );

        let summaries = parse_get_records_response(&resp).unwrap();
        assert_eq!(summaries.len(), 4);

        let devices = summarize_and_order_escrow_devices(&summaries);
        // Legacy PCS and `.double` are filtered when modern iCDP records exist.
        assert_eq!(devices.len(), 2);
        // Newer iPhone (2026-12-20) sorts before older Mac (2026-11-15).
        assert_eq!(devices[0].record_id, "SHA256:iphone");
        assert_eq!(devices[0].device_name.as_deref(), Some("iPhone 16 Pro"));
        assert_eq!(devices[0].numeric_passcode, Some(true));
        assert_eq!(devices[0].passcode_length, Some(6));
        assert_eq!(devices[0].display_label(), "iPhone 16 Pro · 6-digit passcode");

        assert_eq!(devices[1].record_id, "SHA256:mac");
        assert_eq!(
            devices[1].device_name.as_deref(),
            Some("MacBook Pro (M4) (2026-11-15)")
        );
        assert_eq!(devices[1].numeric_passcode, Some(false));
        assert_eq!(devices[1].passcode_length, None);
        assert_eq!(
            devices[1].display_label(),
            "MacBook Pro (M4) (2026-11-15) · Custom passcode"
        );

        // When ONLY legacy PCS record exists, it is retained and clearly labeled.
        let legacy_only = summarize_and_order_escrow_devices(&summaries[..1]);
        assert_eq!(legacy_only.len(), 1);
        assert_eq!(
            legacy_only[0].device_name.as_deref(),
            Some("Legacy iCloud Keychain")
        );
        assert_eq!(legacy_only[0].display_label(), "Legacy iCloud Keychain");
    }

    #[test]
    fn parse_tlk_share_record_and_encode_messages3_pcs_key_roundtrip() {
        use crate::cloudkit_proto::{
            record::field::{Identifier as FieldId, Value as FieldValue},
            record::Type as RecordType,
            Identifier, RecordIdentifier, Reference,
        };
        let rec = Record {
            record_identifier: Some(RecordIdentifier {
                value: Some(Identifier {
                    name: Some("share-1".into()),
                    r#type: None,
                }),
                zone_identifier: None,
            }),
            r#type: Some(RecordType {
                name: Some("tlkshare".into()),
            }),
            record_field: vec![
                crate::cloudkit_proto::record::Field {
                    identifier: Some(FieldId {
                        name: Some("receiver".into()),
                    }),
                    value: Some(FieldValue {
                        string_value: Some("SHA256:peer-a".into()),
                        ..Default::default()
                    }),
                },
                crate::cloudkit_proto::record::Field {
                    identifier: Some(FieldId {
                        name: Some("wrappedkey".into()),
                    }),
                    value: Some(FieldValue {
                        bytes_value: Some(vec![0x01, 0x02, 0x03, 0x04]),
                        ..Default::default()
                    }),
                },
                crate::cloudkit_proto::record::Field {
                    identifier: Some(FieldId {
                        name: Some("parentkeyref".into()),
                    }),
                    value: Some(FieldValue {
                        reference_value: Some(Reference {
                            r#type: None,
                            record_identifier: Some(RecordIdentifier {
                                value: Some(Identifier {
                                    name: Some("tlk-uuid-99".into()),
                                    r#type: None,
                                }),
                                zone_identifier: None,
                            }),
                        }),
                        ..Default::default()
                    }),
                },
            ],
            ..Default::default()
        };
        let share = parse_tlk_share_record(&rec, ZONE_PROTECTED_CLOUD_STORAGE).unwrap();
        assert_eq!(share.service.as_deref(), Some(ZONE_PROTECTED_CLOUD_STORAGE));
        assert_eq!(share.receiver.as_deref(), Some("SHA256:peer-a"));
        assert_eq!(share.key_id.as_deref(), Some("tlk-uuid-99"));
        assert_eq!(share.wrapped_key.as_deref(), Some("AQIDBA=="));

        // Canonical 96-byte PCS Messages3 key encoding + validation
        let priv_scalar: Vec<u8> = (10u8..42).collect();
        let pub_x = crate::p256::public_x_from_scalar(&priv_scalar);
        let mut raw_v_data = vec![0x30, 0x42, 0x04, 0x40];
        raw_v_data.extend_from_slice(&pub_x);
        raw_v_data.extend_from_slice(&priv_scalar);

        let keys = vec![
            PcsServiceKey {
                service_name: "PCS Photos - 1".into(),
                service_id: Some(7),
                public_x: vec![0u8; 32],
                private_scalar: vec![0u8; 32],
                raw_v_data: vec![0u8; 32],
            },
            PcsServiceKey {
                service_name: "PCS iMessage - 10".into(),
                service_id: Some(PCS_SERVICE_MESSAGES3),
                public_x: pub_x.clone(),
                private_scalar: priv_scalar.clone(),
                raw_v_data,
            },
        ];
        let encoded = select_and_encode_messages3_pcs_key(&keys).unwrap();
        assert_eq!(encoded.len(), 96);
        let (parsed_x, parsed_d) = crate::pcs_zone::parse_pcs_private_key(&encoded).unwrap();
        assert_eq!(parsed_x, pub_x);
        assert_eq!(parsed_d, priv_scalar);
    }
}
