//! Apple SecureBackup Escrow record and `OTBottle` decryption.
//!
//! Bridges an authenticated Escrow SRP-4096 session key (`K`) and passcode
//! entropy into decrypted SecureBackup escrow record plists and Octagon
//! `OTBottle` P-384 peer signing/encryption keypairs.

use crate::cloudkit_proto::{
    ot_bottle::OtAuthenticatedCiphertext, Bottle, OtBottle, OtInternalBottle, OtPrivateKey,
};
use crate::error::{IMessageError, Result};
use crate::keychain::{constant_time_eq, hkdf_sha256, hkdf_sha384};
use crate::p384;
use aes_gcm::aead::consts::{U12, U16, U32};
use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, AesGcm, KeyInit, Nonce};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use prost::Message;
use rand::RngCore;
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_ASN1};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// Default HKDF info string for deriving the 32-byte escrow record unwrap key
/// from the SRP session key `K`.
pub const ESCROW_RECORD_KEY_INFO: &[u8] = b"com.apple.securebackup.escrow.record-key";
/// Default HKDF info string for deriving the 32-byte `OTBottle` symmetric key
/// from escrow bottle entropy (legacy SHA-256 fallback).
pub const OT_BOTTLE_KEY_INFO: &[u8] = b"com.apple.security.octagon.bottle.key";
/// Apple Octagon HKDF-SHA384 info string for deriving the 32-byte `OTBottle`
/// AES-256-GCM symmetric key from `BottledPeerEntropy` salted with `adsid`.
pub const OT_BOTTLE_SYMMETRIC_KEY_INFO: &[u8] = b"Escrow Symmetric Key";
/// Standard `OTPrivateKey.keyType` for P-384 EC keys (`OTPrivateKey_KeyType_EC_NESTED_CURVE`).
pub const OT_PRIVATE_KEY_TYPE_P384: u32 = 1;

/// Symmetric cipher mode used for SecureBackup escrow record blobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowCipherMode {
    /// `iv(12) || ciphertext || tag(16)` with AES-256-GCM.
    Aes256Gcm,
    /// `iv(16) || pkcs7_ciphertext` with AES-256-CBC.
    Aes256Cbc,
    /// `iv(16) || pkcs7_ciphertext` with AES-128-CBC.
    Aes128Cbc,
}

/// Decrypted P-384 signing and encryption identity recovered from an `OTBottle`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveredBottleKeys {
    #[zeroize(skip)]
    pub peer_id: String,
    #[zeroize(skip)]
    pub bottle_id: String,
    /// Raw Apple X9.63 (145 bytes) or 48-byte private scalar for signing.
    pub signing_key_data: Vec<u8>,
    /// Raw Apple X9.63 (145 bytes) or 48-byte private scalar for encryption.
    pub encryption_key_data: Vec<u8>,
    /// Public P-384 signing key recorded on the outer `OTBottle` (if present).
    #[zeroize(skip)]
    pub peer_signing_public_key: Vec<u8>,
    /// Public P-384 encryption key recorded on the outer `OTBottle` (if present).
    #[zeroize(skip)]
    pub peer_encryption_public_key: Vec<u8>,
}

impl fmt::Debug for RecoveredBottleKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveredBottleKeys")
            .field("peer_id", &self.peer_id)
            .field("bottle_id", &self.bottle_id)
            .field("signing_key_data", &"<redacted>")
            .field("encryption_key_data", &"<redacted>")
            .finish()
    }
}

impl RecoveredBottleKeys {
    /// Extract the raw 48-byte P-384 signing private scalar.
    pub fn signing_private_scalar(&self) -> Result<Vec<u8>> {
        p384::priv_scalar_from_apple(&self.signing_key_data)
    }

    /// Extract the raw 48-byte P-384 encryption private scalar.
    pub fn encryption_private_scalar(&self) -> Result<Vec<u8>> {
        p384::priv_scalar_from_apple(&self.encryption_key_data)
    }

    /// Derive the 97-byte uncompressed P-384 signing public key (`0x04 || x || y`).
    pub fn signing_public_key(&self) -> Result<Vec<u8>> {
        let mut scalar = self.signing_private_scalar()?;
        let pub_key = p384::public_from_scalar(&scalar);
        scalar.zeroize();
        if pub_key.len() != 97 {
            return Err(IMessageError::Crypto(
                "failed to derive P-384 signing public key from bottle".into(),
            ));
        }
        Ok(pub_key)
    }

    /// Derive the 97-byte uncompressed P-384 encryption public key (`0x04 || x || y`).
    pub fn encryption_public_key(&self) -> Result<Vec<u8>> {
        let mut scalar = self.encryption_private_scalar()?;
        let pub_key = p384::public_from_scalar(&scalar);
        scalar.zeroize();
        if pub_key.len() != 97 {
            return Err(IMessageError::Crypto(
                "failed to derive P-384 encryption public key from bottle".into(),
            ));
        }
        Ok(pub_key)
    }
}

/// Decoded SecureBackup escrow record plist fields extracted after decryption.
#[derive(Clone, ZeroizeOnDrop)]
pub struct SecureBackupBottle {
    #[zeroize(skip)]
    pub bottle_id: Option<String>,
    /// Raw bottle entropy (`escrowedKey` / `bottleEntropy` / `sosBackupKey`).
    pub bottle_entropy: Option<Vec<u8>>,
    /// Serialized `OTBottle` protobuf bytes when embedded in the escrow record.
    #[zeroize(skip)]
    pub ot_bottle_bytes: Option<Vec<u8>>,
    /// Full decrypted plist dictionary for callers inspecting extra metadata.
    #[zeroize(skip)]
    pub raw_plist: plist::Dictionary,
}

impl fmt::Debug for SecureBackupBottle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureBackupBottle")
            .field("bottle_id", &self.bottle_id)
            .field("has_bottle_entropy", &self.bottle_entropy.is_some())
            .field(
                "ot_bottle_len",
                &self.ot_bottle_bytes.as_ref().map(|b| b.len()),
            )
            .finish()
    }
}

/// Derive a 32-byte symmetric key from an Escrow SRP session key `K` using
/// HKDF-SHA256.
pub fn derive_escrow_record_key(srp_session_key: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let mut derived = hkdf_sha256(&[], srp_session_key, info, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&derived);
    derived.zeroize();
    Ok(out)
}

/// Encrypt an escrow record blob with the specified [`EscrowCipherMode`].
pub fn encrypt_escrow_blob(
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    mode: EscrowCipherMode,
) -> Result<Vec<u8>> {
    match mode {
        EscrowCipherMode::Aes256Gcm => {
            if key.len() != 32 {
                return Err(IMessageError::Crypto(format!(
                    "AES-256-GCM key must be 32 bytes (got {})",
                    key.len()
                )));
            }
            let mut iv = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut iv);
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("escrow GCM init: {e}")))?;
            let ct = cipher
                .encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad })
                .map_err(|_| IMessageError::Crypto("escrow GCM encrypt failed".into()))?;
            let mut out = Vec::with_capacity(12 + ct.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        EscrowCipherMode::Aes256Cbc => {
            if key.len() != 32 {
                return Err(IMessageError::Crypto(format!(
                    "AES-256-CBC key must be 32 bytes (got {})",
                    key.len()
                )));
            }
            let mut iv = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut iv);
            let enc = Aes256CbcEnc::new_from_slices(key, &iv)
                .map_err(|e| IMessageError::Crypto(format!("escrow AES-256-CBC init: {e}")))?;
            let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
            let mut out = Vec::with_capacity(16 + ct.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        EscrowCipherMode::Aes128Cbc => {
            if key.len() != 16 {
                return Err(IMessageError::Crypto(format!(
                    "AES-128-CBC key must be 16 bytes (got {})",
                    key.len()
                )));
            }
            let mut iv = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut iv);
            let enc = Aes128CbcEnc::new_from_slices(key, &iv)
                .map_err(|e| IMessageError::Crypto(format!("escrow AES-128-CBC init: {e}")))?;
            let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
            let mut out = Vec::with_capacity(16 + ct.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

/// Decrypt an escrow record blob encrypted with [`EscrowCipherMode`].
pub fn decrypt_escrow_blob(
    key: &[u8],
    blob: &[u8],
    aad: &[u8],
    mode: EscrowCipherMode,
) -> Result<Vec<u8>> {
    match mode {
        EscrowCipherMode::Aes256Gcm => {
            if key.len() != 32 {
                return Err(IMessageError::Crypto(format!(
                    "AES-256-GCM key must be 32 bytes (got {})",
                    key.len()
                )));
            }
            if blob.len() < 12 + 16 {
                return Err(IMessageError::Escrow(format!(
                    "escrow GCM blob too short ({} bytes)",
                    blob.len()
                )));
            }
            let iv = &blob[..12];
            let ct = &blob[12..];
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("escrow GCM init: {e}")))?;
            cipher
                .decrypt(Nonce::from_slice(iv), Payload { msg: ct, aad })
                .map_err(|_| {
                    IMessageError::Escrow("escrow AES-256-GCM authentication failed".into())
                })
        }
        EscrowCipherMode::Aes256Cbc => {
            if key.len() != 32 {
                return Err(IMessageError::Crypto(format!(
                    "AES-256-CBC key must be 32 bytes (got {})",
                    key.len()
                )));
            }
            if blob.len() < 32 || (blob.len() - 16) % 16 != 0 {
                return Err(IMessageError::Escrow(format!(
                    "escrow AES-256-CBC blob has invalid length {}",
                    blob.len()
                )));
            }
            let iv = &blob[..16];
            let ct = &blob[16..];
            let dec = Aes256CbcDec::new_from_slices(key, iv)
                .map_err(|e| IMessageError::Crypto(format!("escrow AES-256-CBC init: {e}")))?;
            dec.decrypt_padded_vec_mut::<Pkcs7>(ct)
                .map_err(|_| IMessageError::Escrow("escrow AES-256-CBC PKCS#7 unpad failed".into()))
        }
        EscrowCipherMode::Aes128Cbc => {
            if key.len() != 16 {
                return Err(IMessageError::Crypto(format!(
                    "AES-128-CBC key must be 16 bytes (got {})",
                    key.len()
                )));
            }
            if blob.len() < 32 || (blob.len() - 16) % 16 != 0 {
                return Err(IMessageError::Escrow(format!(
                    "escrow AES-128-CBC blob has invalid length {}",
                    blob.len()
                )));
            }
            let iv = &blob[..16];
            let ct = &blob[16..];
            let dec = Aes128CbcDec::new_from_slices(key, iv)
                .map_err(|e| IMessageError::Crypto(format!("escrow AES-128-CBC init: {e}")))?;
            dec.decrypt_padded_vec_mut::<Pkcs7>(ct)
                .map_err(|_| IMessageError::Escrow("escrow AES-128-CBC PKCS#7 unpad failed".into()))
        }
    }
}

/// Parse a decrypted SecureBackup escrow record plist into a
/// [`SecureBackupBottle`].
pub fn parse_escrow_record_plist(plist_bytes: &[u8]) -> Result<SecureBackupBottle> {
    let val = plist::from_bytes::<plist::Value>(plist_bytes)
        .map_err(|e| IMessageError::Plist(format!("escrow record plist: {e}")))?;
    let dict = val
        .into_dictionary()
        .ok_or_else(|| IMessageError::Plist("escrow record plist is not a dictionary".into()))?;

    let bottle_id = dict
        .get("bottleID")
        .or_else(|| dict.get("bottle_id"))
        .and_then(|v| v.as_string())
        .map(str::to_owned);

    let bottle_entropy = dict
        .get("BottledPeerEntropy")
        .or_else(|| dict.get("escrowedKey"))
        .or_else(|| dict.get("bottleEntropy"))
        .or_else(|| dict.get("entropy"))
        .or_else(|| dict.get("com.apple.securebackup.entropy"))
        .and_then(|v| v.as_data())
        .map(|b| b.to_vec());

    let ot_bottle_bytes = dict
        .get("bottle")
        .or_else(|| dict.get("OTBottle"))
        .and_then(|v| v.as_data())
        .map(|b| b.to_vec());

    Ok(SecureBackupBottle {
        bottle_id,
        bottle_entropy,
        ot_bottle_bytes,
        raw_plist: dict,
    })
}

/// Seal a peer's P-384 signing and encryption keys into an encrypted
/// [`OtBottle`] protobuf using `bottle_entropy` (derived into a 32-byte
/// AES-256-GCM key via HKDF-SHA256).
pub fn seal_ot_bottle(
    peer_id: &str,
    bottle_id: &str,
    signing_key_data: &[u8],
    encryption_key_data: &[u8],
    bottle_entropy: &[u8],
    escrowed_signing_pub: Option<&[u8]>,
    escrowed_encryption_pub: Option<&[u8]>,
) -> Result<OtBottle> {
    let mut sig_scalar = p384::priv_scalar_from_apple(signing_key_data)?;
    let mut enc_scalar = p384::priv_scalar_from_apple(encryption_key_data)?;
    let peer_signing_key = p384::public_from_scalar(&sig_scalar);
    let peer_encryption_key = p384::public_from_scalar(&enc_scalar);
    sig_scalar.zeroize();
    enc_scalar.zeroize();

    let internal = OtInternalBottle {
        signing_key: Some(OtPrivateKey {
            key_type: Some(OT_PRIVATE_KEY_TYPE_P384),
            key_data: Some(signing_key_data.to_vec()),
        }),
        encryption_key: Some(OtPrivateKey {
            key_type: Some(OT_PRIVATE_KEY_TYPE_P384),
            key_data: Some(encryption_key_data.to_vec()),
        }),
    };
    let mut plaintext = internal.encode_to_vec();

    let mut aes_key = derive_ot_bottle_key(bottle_entropy, bottle_id)?;
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);

    let cipher = Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|e| IMessageError::Crypto(format!("OTBottle GCM init: {e}")))?;
    let ct_with_tag = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &plaintext,
                aad: bottle_id.as_bytes(),
            },
        )
        .map_err(|_| IMessageError::Crypto("OTBottle GCM encrypt failed".into()))?;
    plaintext.zeroize();
    aes_key.zeroize();

    let split = ct_with_tag.len() - 16;
    Ok(OtBottle {
        peer_id: Some(peer_id.to_string()),
        bottle_id: Some(bottle_id.to_string()),
        escrowed_signing_key: escrowed_signing_pub.map(|b| b.to_vec()),
        escrowed_encryption_key: escrowed_encryption_pub.map(|b| b.to_vec()),
        peer_signing_key: Some(peer_signing_key),
        peer_encryption_key: Some(peer_encryption_key),
        ciphertext: Some(OtAuthenticatedCiphertext {
            ciphertext: Some(ct_with_tag[..split].to_vec()),
            authentication_code: Some(ct_with_tag[split..].to_vec()),
            initialization_vector: Some(iv.to_vec()),
        }),
    })
}

/// Decrypt an [`OtBottle`] protobuf using `bottle_entropy` (legacy helper
/// without `adsid`; prefers `decrypt_ot_bottle_with_adsid` when the account
/// `adsid` is available).
pub fn decrypt_ot_bottle(bottle: &OtBottle, bottle_entropy: &[u8]) -> Result<RecoveredBottleKeys> {
    decrypt_ot_bottle_with_adsid(bottle, bottle_entropy, None)
}

/// Decrypt an [`OtBottle`] protobuf using `bottle_entropy` (`BottledPeerEntropy`)
/// and optional account `adsid`.
///
/// When `adsid` is provided, tries Apple's live Octagon derivation first:
/// `HKDF-SHA384(salt = UTF8(adsid), ikm = bottle_entropy, info = "Escrow Symmetric Key", L = 32)`
/// with AES-256-GCM (supporting 12-, 16-, and 32-byte IVs) and empty AAD.
/// Falls back to legacy `HKDF-SHA256` / direct 32-byte key for offline fixtures.
pub fn decrypt_ot_bottle_with_adsid(
    bottle: &OtBottle,
    bottle_entropy: &[u8],
    adsid: Option<&str>,
) -> Result<RecoveredBottleKeys> {
    let bottle_id = bottle.bottle_id.clone().unwrap_or_default();
    let peer_id = bottle.peer_id.clone().unwrap_or_default();
    let auth_ct = bottle
        .ciphertext
        .as_ref()
        .ok_or_else(|| IMessageError::Escrow("OTBottle missing ciphertext field".into()))?;
    let ct = auth_ct
        .ciphertext
        .as_deref()
        .ok_or_else(|| IMessageError::Escrow("OTBottle ciphertext bytes missing".into()))?;
    let tag = auth_ct
        .authentication_code
        .as_deref()
        .ok_or_else(|| IMessageError::Escrow("OTBottle authenticationCode missing".into()))?;
    let iv = auth_ct
        .initialization_vector
        .as_deref()
        .ok_or_else(|| IMessageError::Escrow("OTBottle initializationVector missing".into()))?;
    if !matches!(iv.len(), 12 | 16 | 32) || tag.len() != 16 {
        return Err(IMessageError::Escrow(format!(
            "OTBottle invalid IV ({}) or GCM tag ({}) length",
            iv.len(),
            tag.len()
        )));
    }

    let mut combined = Vec::with_capacity(ct.len() + tag.len());
    combined.extend_from_slice(ct);
    combined.extend_from_slice(tag);

    // 1. Try Apple's real Octagon HKDF-SHA384(salt=adsid, info="Escrow Symmetric Key") first.
    let mut plaintext_opt: Option<Vec<u8>> = None;
    if let Some(adsid_str) = adsid.filter(|s| !s.is_empty()) {
        if let Ok(mut apple_key) = derive_apple_ot_bottle_key(bottle_entropy, adsid_str) {
            if let Ok(pt) = decrypt_escrow_gcm_any_iv(&apple_key, iv, &combined, &[]) {
                plaintext_opt = Some(pt);
            }
            apple_key.zeroize();
        }
    }

    // 2. Fallback to HKDF-SHA256 / direct 32-byte key (offline fixtures / tests).
    let mut plaintext = match plaintext_opt {
        Some(pt) => pt,
        None => {
            let mut derived_key = derive_ot_bottle_key(bottle_entropy, &bottle_id)?;
            let res = decrypt_escrow_gcm_any_iv(&derived_key, iv, &combined, bottle_id.as_bytes())
                .or_else(|_| decrypt_escrow_gcm_any_iv(&derived_key, iv, &combined, &[]))
                .or_else(|e| {
                    if bottle_entropy.len() == 32 {
                        decrypt_escrow_gcm_any_iv(bottle_entropy, iv, &combined, &[])
                    } else {
                        Err(e)
                    }
                });
            derived_key.zeroize();
            res?
        }
    };

    let internal = OtInternalBottle::decode(plaintext.as_slice())
        .map_err(|e| IMessageError::Escrow(format!("OTInternalBottle decode: {e}")))?;
    plaintext.zeroize();

    let signing_key_data = internal
        .signing_key
        .and_then(|k| k.key_data)
        .ok_or_else(|| IMessageError::Escrow("OTInternalBottle missing signingKey".into()))?;
    let encryption_key_data = internal
        .encryption_key
        .and_then(|k| k.key_data)
        .ok_or_else(|| IMessageError::Escrow("OTInternalBottle missing encryptionKey".into()))?;

    let recovered = RecoveredBottleKeys {
        peer_id,
        bottle_id,
        signing_key_data,
        encryption_key_data,
        peer_signing_public_key: bottle.peer_signing_key.clone().unwrap_or_default(),
        peer_encryption_public_key: bottle.peer_encryption_key.clone().unwrap_or_default(),
    };

    // Verify recovered private scalars match advertised public keys when present.
    // Apple's live OTBottle stores peer/escrowed public keys as X.509 SPKI DER
    // (120 bytes for P-384) whereas offline fixtures may pass raw 97-byte X9.63.
    if !recovered.peer_signing_public_key.is_empty() {
        let derived_pub = recovered.signing_public_key()?;
        let advertised = extract_p384_uncompressed_point(&recovered.peer_signing_public_key)
            .ok_or_else(|| {
                IMessageError::Crypto(format!(
                    "OTBottle peerSigningKey has unsupported P-384 format ({} bytes)",
                    recovered.peer_signing_public_key.len()
                ))
            })?;
        if !constant_time_eq(&derived_pub, advertised) {
            return Err(IMessageError::Crypto(
                "OTBottle signing private key does not match peerSigningKey".into(),
            ));
        }
    }
    if !recovered.peer_encryption_public_key.is_empty() {
        let derived_pub = recovered.encryption_public_key()?;
        let advertised = extract_p384_uncompressed_point(&recovered.peer_encryption_public_key)
            .ok_or_else(|| {
                IMessageError::Crypto(format!(
                    "OTBottle peerEncryptionKey has unsupported P-384 format ({} bytes)",
                    recovered.peer_encryption_public_key.len()
                ))
            })?;
        if !constant_time_eq(&derived_pub, advertised) {
            return Err(IMessageError::Crypto(
                "OTBottle encryption private key does not match peerEncryptionKey".into(),
            ));
        }
    }

    Ok(recovered)
}

/// Extract the 97-byte uncompressed NIST P-384 SEC-1 point (`0x04 || x(48) || y(48)`)
/// from either a raw X9.63 point or an X.509 SubjectPublicKeyInfo (SPKI) DER blob.
pub fn extract_p384_uncompressed_point(key_bytes: &[u8]) -> Option<&[u8]> {
    if key_bytes.len() == 97 && key_bytes[0] == 0x04 {
        return Some(key_bytes);
    }
    // Standard RFC 5480 P-384 SPKI DER:
    // 30 76 30 10 06 07 2a 86 48 ce 3d 02 01 06 05 2b 81 04 00 22 03 62 00 <97-byte point>
    const P384_SPKI_PREFIX: [u8; 23] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
    ];
    if key_bytes.len() == P384_SPKI_PREFIX.len() + 97
        && key_bytes[..P384_SPKI_PREFIX.len()] == P384_SPKI_PREFIX
        && key_bytes[P384_SPKI_PREFIX.len()] == 0x04
    {
        return Some(&key_bytes[P384_SPKI_PREFIX.len()..]);
    }
    // General SPKI fallback: outer SEQUENCE ending with BIT STRING (03 62 00 04 <96 bytes>).
    if key_bytes.len() >= 100 && key_bytes[0] == 0x30 {
        let tail = &key_bytes[key_bytes.len() - 100..];
        if tail[0] == 0x03 && tail[1] == 0x62 && tail[2] == 0x00 && tail[3] == 0x04 {
            return Some(&tail[3..]);
        }
    }
    None
}

/// Verify both the peer signing signature and escrowed signing signature on a
/// Cuttlefish [`Bottle`] envelope using ECDSA-P384-SHA384.
pub fn verify_bottle_signatures(
    bottle_envelope: &Bottle,
    peer_signing_pub: &[u8],
) -> Result<OtBottle> {
    let raw = bottle_envelope
        .bottle
        .as_deref()
        .ok_or_else(|| IMessageError::Escrow("Bottle envelope missing inner bottle bytes".into()))?;

    if let Some(peer_sig) = bottle_envelope.peer_key_signature.as_deref() {
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, peer_signing_pub)
            .verify(raw, peer_sig)
            .map_err(|_| {
                IMessageError::Crypto("Bottle peerKeySignature verification failed".into())
            })?;
    } else {
        return Err(IMessageError::Crypto(
            "Bottle envelope missing peerKeySignature".into(),
        ));
    }

    if let (Some(escrow_pub), Some(escrow_sig)) = (
        bottle_envelope.escrowed_signing_key.as_deref(),
        bottle_envelope.escrowed_key_signature.as_deref(),
    ) {
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, escrow_pub)
            .verify(raw, escrow_sig)
            .map_err(|_| {
                IMessageError::Crypto("Bottle escrowedKeySignature verification failed".into())
            })?;
    }

    OtBottle::decode(raw)
        .map_err(|e| IMessageError::Escrow(format!("decode inner OTBottle protobuf: {e}")))
}

/// Derive Apple's 32-byte Octagon `OTBottle` symmetric key via HKDF-SHA384:
/// `salt = UTF8(adsid)`, `ikm = BottledPeerEntropy`, `info = "Escrow Symmetric Key"`.
pub fn derive_apple_ot_bottle_key(entropy: &[u8], adsid: &str) -> Result<[u8; 32]> {
    let mut okm = hkdf_sha384(adsid.as_bytes(), entropy, OT_BOTTLE_SYMMETRIC_KEY_INFO, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    okm.zeroize();
    Ok(key)
}

fn derive_ot_bottle_key(entropy: &[u8], bottle_id: &str) -> Result<[u8; 32]> {
    let mut okm = hkdf_sha256(bottle_id.as_bytes(), entropy, OT_BOTTLE_KEY_INFO, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    okm.zeroize();
    Ok(key)
}

/// Decrypt an AES-256-GCM ciphertext (`ct || tag(16)`) supporting Apple's
/// 12-, 16-, and 32-byte GCM nonce sizes used in Escrow v2 and `OTBottle`.
pub fn decrypt_escrow_gcm_any_iv(
    key: &[u8],
    iv: &[u8],
    ct_and_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != 32 {
        return Err(IMessageError::Crypto(format!(
            "AES-256-GCM key must be 32 bytes (got {})",
            key.len()
        )));
    }
    if ct_and_tag.len() < 16 {
        return Err(IMessageError::Escrow(format!(
            "AES-256-GCM ciphertext too short ({} bytes)",
            ct_and_tag.len()
        )));
    }
    let payload = Payload {
        msg: ct_and_tag,
        aad,
    };
    match iv.len() {
        12 => {
            let cipher = AesGcm::<aes::Aes256, U12>::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("AES-256-GCM-12 init: {e}")))?;
            cipher
                .decrypt(GenericArray::<u8, U12>::from_slice(iv), payload)
                .map_err(|_| IMessageError::Escrow("AES-256-GCM authentication failed".into()))
        }
        16 => {
            let cipher = AesGcm::<aes::Aes256, U16>::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("AES-256-GCM-16 init: {e}")))?;
            cipher
                .decrypt(GenericArray::<u8, U16>::from_slice(iv), payload)
                .map_err(|_| IMessageError::Escrow("AES-256-GCM authentication failed".into()))
        }
        32 => {
            let cipher = AesGcm::<aes::Aes256, U32>::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("AES-256-GCM-32 init: {e}")))?;
            cipher
                .decrypt(GenericArray::<u8, U32>::from_slice(iv), payload)
                .map_err(|_| IMessageError::Escrow("AES-256-GCM authentication failed".into()))
        }
        other => Err(IMessageError::Escrow(format!(
            "unsupported AES-256-GCM IV length {other} (expected 12, 16, or 32)"
        ))),
    }
}

/// Encrypt plaintext with AES-256-GCM using an explicit 12-, 16-, or 32-byte IV,
/// returning `ciphertext || tag(16)`.
pub fn encrypt_escrow_gcm_with_iv(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != 32 {
        return Err(IMessageError::Crypto(format!(
            "AES-256-GCM key must be 32 bytes (got {})",
            key.len()
        )));
    }
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match iv.len() {
        12 => {
            let cipher = AesGcm::<aes::Aes256, U12>::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("AES-256-GCM-12 init: {e}")))?;
            cipher
                .encrypt(GenericArray::<u8, U12>::from_slice(iv), payload)
                .map_err(|_| IMessageError::Crypto("AES-256-GCM encrypt failed".into()))
        }
        16 => {
            let cipher = AesGcm::<aes::Aes256, U16>::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("AES-256-GCM-16 init: {e}")))?;
            cipher
                .encrypt(GenericArray::<u8, U16>::from_slice(iv), payload)
                .map_err(|_| IMessageError::Crypto("AES-256-GCM encrypt failed".into()))
        }
        32 => {
            let cipher = AesGcm::<aes::Aes256, U32>::new_from_slice(key)
                .map_err(|e| IMessageError::Crypto(format!("AES-256-GCM-32 init: {e}")))?;
            cipher
                .encrypt(GenericArray::<u8, U32>::from_slice(iv), payload)
                .map_err(|_| IMessageError::Crypto("AES-256-GCM encrypt failed".into()))
        }
        other => Err(IMessageError::Crypto(format!(
            "unsupported AES-256-GCM IV length {other} (expected 12, 16, or 32)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escrow_blob_roundtrip_all_cipher_modes() {
        let key32 = [0x42u8; 32];
        let key16 = [0x24u8; 16];
        let pt = b"securebackup-escrow-record-plist";
        let aad = b"record-id-001";

        let gcm = encrypt_escrow_blob(&key32, pt, aad, EscrowCipherMode::Aes256Gcm).unwrap();
        assert_eq!(
            decrypt_escrow_blob(&key32, &gcm, aad, EscrowCipherMode::Aes256Gcm).unwrap(),
            pt
        );
        assert!(decrypt_escrow_blob(&key32, &gcm, b"wrong-aad", EscrowCipherMode::Aes256Gcm).is_err());

        let cbc256 = encrypt_escrow_blob(&key32, pt, &[], EscrowCipherMode::Aes256Cbc).unwrap();
        assert_eq!(
            decrypt_escrow_blob(&key32, &cbc256, &[], EscrowCipherMode::Aes256Cbc).unwrap(),
            pt
        );

        let cbc128 = encrypt_escrow_blob(&key16, pt, &[], EscrowCipherMode::Aes128Cbc).unwrap();
        assert_eq!(
            decrypt_escrow_blob(&key16, &cbc128, &[], EscrowCipherMode::Aes128Cbc).unwrap(),
            pt
        );
    }

    #[test]
    fn ot_bottle_seal_and_decrypt_verifies_keys() {
        let sig_scalar = [0x11u8; 48];
        let enc_scalar = [0x22u8; 48];
        let entropy = [0x77u8; 32];

        let mut sig_x963 = p384::public_from_scalar(&sig_scalar);
        sig_x963.extend_from_slice(&sig_scalar);
        assert_eq!(sig_x963.len(), 145);

        let mut enc_x963 = p384::public_from_scalar(&enc_scalar);
        enc_x963.extend_from_slice(&enc_scalar);

        let bottle = seal_ot_bottle(
            "SHA256:testpeer",
            "bottle-uuid-1",
            &sig_x963,
            &enc_x963,
            &entropy,
            None,
            None,
        )
        .unwrap();

        let recovered = decrypt_ot_bottle(&bottle, &entropy).unwrap();
        assert_eq!(recovered.peer_id, "SHA256:testpeer");
        assert_eq!(recovered.bottle_id, "bottle-uuid-1");
        assert_eq!(recovered.signing_private_scalar().unwrap(), sig_scalar);
        assert_eq!(recovered.encryption_private_scalar().unwrap(), enc_scalar);

        // Wrong entropy fails GCM authentication.
        assert!(decrypt_ot_bottle(&bottle, &[0x88u8; 32]).is_err());

        // Mismatched advertised peer public key must be rejected.
        let mut tampered = bottle.clone();
        tampered.peer_signing_key = Some(p384::public_from_scalar(&[0x33u8; 48]));
        assert!(decrypt_ot_bottle(&tampered, &entropy).is_err());
    }

    #[test]
    fn apple_hkdf_sha384_ot_bottle_decrypt_with_32_byte_iv() {
        let sig_scalar = [0x13u8; 48];
        let enc_scalar = [0x24u8; 48];
        let entropy = [0x66u8; 72];
        let adsid = "000123-4567-89AB-CDEF-0123456789AB";

        let mut sig_x963 = p384::public_from_scalar(&sig_scalar);
        sig_x963.extend_from_slice(&sig_scalar);
        let mut enc_x963 = p384::public_from_scalar(&enc_scalar);
        enc_x963.extend_from_slice(&enc_scalar);

        let internal = OtInternalBottle {
            signing_key: Some(OtPrivateKey {
                key_type: Some(OT_PRIVATE_KEY_TYPE_P384),
                key_data: Some(sig_x963),
            }),
            encryption_key: Some(OtPrivateKey {
                key_type: Some(OT_PRIVATE_KEY_TYPE_P384),
                key_data: Some(enc_x963),
            }),
        };
        let key = derive_apple_ot_bottle_key(&entropy, adsid).unwrap();
        let iv32 = [0x9Au8; 32];
        let ct_and_tag = encrypt_escrow_gcm_with_iv(&key, &iv32, &internal.encode_to_vec(), &[])
            .unwrap();
        let split = ct_and_tag.len() - 16;

        let bottle = OtBottle {
            peer_id: Some("SHA256:applepeer".into()),
            bottle_id: Some("bottle-apple-1".into()),
            escrowed_signing_key: None,
            escrowed_encryption_key: None,
            peer_signing_key: Some(p384::public_from_scalar(&sig_scalar)),
            peer_encryption_key: Some(p384::public_from_scalar(&enc_scalar)),
            ciphertext: Some(OtAuthenticatedCiphertext {
                ciphertext: Some(ct_and_tag[..split].to_vec()),
                authentication_code: Some(ct_and_tag[split..].to_vec()),
                initialization_vector: Some(iv32.to_vec()),
            }),
        };

        let recovered = decrypt_ot_bottle_with_adsid(&bottle, &entropy, Some(adsid)).unwrap();
        assert_eq!(recovered.peer_id, "SHA256:applepeer");
        assert_eq!(recovered.signing_private_scalar().unwrap(), sig_scalar);
        assert_eq!(recovered.encryption_private_scalar().unwrap(), enc_scalar);

        // Wrong ADSID must fail.
        assert!(decrypt_ot_bottle_with_adsid(&bottle, &entropy, Some("wrong-adsid")).is_err());

        // Live Apple OTBottle also stores peerSigningKey / peerEncryptionKey as 120-byte SPKI DER
        // (or omits them completely). Both must succeed!
        let spki_prefix: [u8; 23] = [
            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
        ];
        let mut sig_spki = spki_prefix.to_vec();
        sig_spki.extend_from_slice(&p384::public_from_scalar(&sig_scalar));
        let mut enc_spki = spki_prefix.to_vec();
        enc_spki.extend_from_slice(&p384::public_from_scalar(&enc_scalar));

        let mut spki_bottle = bottle.clone();
        spki_bottle.peer_signing_key = Some(sig_spki);
        spki_bottle.peer_encryption_key = Some(enc_spki);
        let spki_rec = decrypt_ot_bottle_with_adsid(&spki_bottle, &entropy, Some(adsid)).unwrap();
        assert_eq!(spki_rec.signing_private_scalar().unwrap(), sig_scalar);
        assert_eq!(spki_rec.encryption_private_scalar().unwrap(), enc_scalar);

        let mut bare_bottle = bottle;
        bare_bottle.peer_signing_key = None;
        bare_bottle.peer_encryption_key = None;
        let bare_rec = decrypt_ot_bottle_with_adsid(&bare_bottle, &entropy, Some(adsid)).unwrap();
        assert_eq!(bare_rec.encryption_private_scalar().unwrap(), enc_scalar);
    }
}
