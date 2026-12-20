//! Full iCloud Keychain recovery pipeline:
//! `Escrow / OTBottle -> P-384 ECIES (IES) TlkShare unwrap -> Octagon / CKKS TLK -> PCS service private keys`.
//!
//! Implements Apple's P-384 ECIES (`SFECIESOperation` / ANSI X9.63 SHA-256 KDF
//! + AES-256-GCM), `NSKeyedArchiver` IES ciphertext encoding/decoding for
//! `TlkShare.wrapped_key`, TLK share unwrapping, and end-to-end PCS service
//! key extraction across CKKS zones and DirectPCS fetch responses.

use crate::ckks::{decrypt_zone_records, extract_pcs_service_keys, PcsServiceKey};
use crate::cloudkit_proto::{
    CuttlefishSerializedKey, DirectPcsIdentityFetchResponse, Record, TlkShare,
};
use crate::error::{IMessageError, Result};
use crate::escrow::RecoveredBottleKeys;
use crate::keychain::{SivKey, AES256_SIV_KEY_LEN};
use crate::p384;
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
}
