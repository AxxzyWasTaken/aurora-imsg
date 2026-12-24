//! Core cryptographic primitives for Apple iCloud Keychain and CKKS.
//!
//! Provides RFC 5297 AES-SIV (`SivKey`, supporting 64-byte AES-256-SIV and
//! 32-byte AES-128-SIV keys with multi-slice associated data), CKKS key-class
//! definitions (`tlk`, `classA`, `classC`), self-wrapped TLK validation
//! (`trySelfWrappedKeyCandidate`), and HKDF-SHA256 subkey derivation.

use crate::error::{IMessageError, Result};
use aes9::{Aes128, Aes256};
use aes_siv::siv::CmacSiv;
use aes_siv::KeyInit;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Sha256, Sha384};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Expected byte length of an AES-256-SIV key (two 32-byte halves: K1 || K2).
pub const AES256_SIV_KEY_LEN: usize = 64;
/// Expected byte length of an AES-128-SIV key (two 16-byte halves: K1 || K2).
pub const AES128_SIV_KEY_LEN: usize = 32;
/// Byte length of the RFC 5297 synthetic initialization vector (SIV) tag.
pub const SIV_TAG_LEN: usize = 16;

/// Symmetric key for RFC 5297 AES-SIV key wrapping and CKKS record encryption.
///
/// Key material is zeroized automatically when dropped and redacted in `Debug`
/// output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SivKey(pub Vec<u8>);

impl fmt::Debug for SivKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SivKey(<redacted {} bytes>)", self.0.len())
    }
}

impl PartialEq for SivKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for SivKey {}

impl SivKey {
    /// Construct a validated AES-SIV key (32 bytes for AES-128-SIV or 64 bytes
    /// for AES-256-SIV).
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != AES256_SIV_KEY_LEN && bytes.len() != AES128_SIV_KEY_LEN {
            return Err(IMessageError::Crypto(format!(
                "invalid AES-SIV key length: {} (expected 32 or 64)",
                bytes.len()
            )));
        }
        Ok(Self(bytes))
    }

    /// Generate a fresh random 64-byte AES-256-SIV key using OS entropy.
    pub fn generate_256() -> Self {
        let mut bytes = vec![0u8; AES256_SIV_KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Borrow the underlying key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encrypt `plaintext` with AES-SIV and empty associated data.
    ///
    /// Returns `SIV_tag (16 B) || ciphertext`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_with_aad(&[], plaintext)
    }

    /// Decrypt `ciphertext` (`SIV_tag (16 B) || ciphertext`) with AES-SIV and
    /// empty associated data.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_with_aad(&[], ciphertext)
    }

    /// Encrypt `plaintext` with AES-SIV over an ordered slice of associated
    /// data components (`AD_0, AD_1, ...`).
    pub fn encrypt_with_aad(&self, aad: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>> {
        match self.0.len() {
            AES256_SIV_KEY_LEN => {
                let mut cipher = CmacSiv::<Aes256>::new_from_slice(&self.0)
                    .map_err(|e| IMessageError::Crypto(format!("AES-256-SIV init: {e}")))?;
                cipher
                    .encrypt(aad, plaintext)
                    .map_err(|_| IMessageError::Crypto("AES-256-SIV encrypt failed".into()))
            }
            AES128_SIV_KEY_LEN => {
                let mut cipher = CmacSiv::<Aes128>::new_from_slice(&self.0)
                    .map_err(|e| IMessageError::Crypto(format!("AES-128-SIV init: {e}")))?;
                cipher
                    .encrypt(aad, plaintext)
                    .map_err(|_| IMessageError::Crypto("AES-128-SIV encrypt failed".into()))
            }
            n => Err(IMessageError::Crypto(format!(
                "unsupported AES-SIV key length: {n} (expected 32 or 64)"
            ))),
        }
    }

    /// Decrypt `ciphertext` with AES-SIV over an ordered slice of associated
    /// data components (`AD_0, AD_1, ...`).
    pub fn decrypt_with_aad(&self, aad: &[&[u8]], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < SIV_TAG_LEN {
            return Err(IMessageError::Crypto(format!(
                "AES-SIV ciphertext too short ({} bytes)",
                ciphertext.len()
            )));
        }
        match self.0.len() {
            AES256_SIV_KEY_LEN => {
                let mut cipher = CmacSiv::<Aes256>::new_from_slice(&self.0)
                    .map_err(|e| IMessageError::Crypto(format!("AES-256-SIV init: {e}")))?;
                cipher.decrypt(aad, ciphertext).map_err(|_| {
                    IMessageError::Crypto("AES-256-SIV authentication failed".into())
                })
            }
            AES128_SIV_KEY_LEN => {
                let mut cipher = CmacSiv::<Aes128>::new_from_slice(&self.0)
                    .map_err(|e| IMessageError::Crypto(format!("AES-128-SIV init: {e}")))?;
                cipher.decrypt(aad, ciphertext).map_err(|_| {
                    IMessageError::Crypto("AES-128-SIV authentication failed".into())
                })
            }
            n => Err(IMessageError::Crypto(format!(
                "unsupported AES-SIV key length: {n} (expected 32 or 64)"
            ))),
        }
    }
}

/// CKKS synchronization key classes stored in `synckey` records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CkksKeyClass {
    /// Top-Level Key (self-wrapped in CloudKit, distributed via `TlkShare`).
    Tlk,
    /// Protection class A (`kSecAttrAccessibleWhenUnlocked`).
    ClassA,
    /// Protection class C (`kSecAttrAccessibleAfterFirstUnlock`).
    ClassC,
}

impl CkksKeyClass {
    /// Wire name used in CloudKit `synckey` records (`class` field).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tlk => "tlk",
            Self::ClassA => "classA",
            Self::ClassC => "classC",
        }
    }

    /// Parse the CloudKit `synckey` `class` field.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tlk" => Some(Self::Tlk),
            "classA" => Some(Self::ClassA),
            "classC" => Some(Self::ClassC),
            _ => None,
        }
    }
}

/// Constant-time byte-slice comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify a candidate 64-byte TLK against a self-wrapped TLK ciphertext
/// (`trySelfWrappedKeyCandidate`).
///
/// The candidate must both authenticate the SIV ciphertext and decrypt it to
/// the exact same 64-byte key.
pub fn verify_self_wrapped_tlk(wrapped_tlk: &[u8], candidate_tlk: &SivKey) -> Result<()> {
    if candidate_tlk.0.len() != AES256_SIV_KEY_LEN {
        return Err(IMessageError::Crypto(format!(
            "TLK candidate must be 64 bytes (got {})",
            candidate_tlk.0.len()
        )));
    }
    let mut unwrapped = candidate_tlk.decrypt(wrapped_tlk)?;
    let matches = constant_time_eq(&unwrapped, &candidate_tlk.0);
    unwrapped.zeroize();
    if !matches {
        return Err(IMessageError::Crypto(
            "self-wrapped TLK did not reproduce candidate key".into(),
        ));
    }
    Ok(())
}

/// Wrap a child 64-byte CKKS key (`classA`, `classC`, or self-wrapped `tlk`)
/// under `parent_key` using AES-256-SIV with empty AAD.
pub fn wrap_ckks_key(parent_key: &SivKey, child_key: &SivKey) -> Result<Vec<u8>> {
    if child_key.0.len() != AES256_SIV_KEY_LEN {
        return Err(IMessageError::Crypto(format!(
            "child CKKS key must be 64 bytes (got {})",
            child_key.0.len()
        )));
    }
    parent_key.encrypt(&child_key.0)
}

/// Unwrap a 64-byte CKKS class key (`classA` or `classC`) under `parent_key`.
pub fn unwrap_ckks_key(parent_key: &SivKey, wrapped: &[u8]) -> Result<SivKey> {
    let raw = parent_key.decrypt(wrapped)?;
    if raw.len() != AES256_SIV_KEY_LEN {
        let mut raw = raw;
        raw.zeroize();
        return Err(IMessageError::Crypto(format!(
            "unwrapped CKKS key has unexpected length {} (expected 64)",
            raw.len()
        )));
    }
    Ok(SivKey(raw))
}

/// HKDF-SHA256 (RFC 5869) extract-and-expand helper used for Keychain and
/// Escrow subkey derivation.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>> {
    if out_len == 0 || out_len > 255 * 32 {
        return Err(IMessageError::Crypto(format!(
            "invalid HKDF-SHA256 output length: {out_len}"
        )));
    }
    let effective_salt = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    let mut extract = <Hmac<Sha256> as Mac>::new_from_slice(effective_salt)
        .map_err(|e| IMessageError::Crypto(format!("HKDF extract init: {e}")))?;
    extract.update(ikm);
    let mut prk = extract.finalize().into_bytes();

    let mut okm = Vec::with_capacity(out_len);
    let mut prev = Vec::<u8>::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut expand = <Hmac<Sha256> as Mac>::new_from_slice(&prk)
            .map_err(|e| IMessageError::Crypto(format!("HKDF expand init: {e}")))?;
        expand.update(&prev);
        expand.update(info);
        expand.update(&[counter]);
        let block = expand.finalize().into_bytes();
        prev.clear();
        prev.extend_from_slice(&block);
        okm.extend_from_slice(&block);
        counter = counter
            .checked_add(1)
            .ok_or_else(|| IMessageError::Crypto("HKDF counter overflow".into()))?;
    }
    prk.zeroize();
    prev.zeroize();
    okm.truncate(out_len);
    Ok(okm)
}

/// HKDF-SHA384 (RFC 5869) extract-and-expand helper used for Apple Octagon
/// `OTBottle` symmetric key derivation (`info = "Escrow Symmetric Key"`,
/// `salt = UTF8(adsid)`).
pub fn hkdf_sha384(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>> {
    if out_len == 0 || out_len > 255 * 48 {
        return Err(IMessageError::Crypto(format!(
            "invalid HKDF-SHA384 output length: {out_len}"
        )));
    }
    let effective_salt = if salt.is_empty() {
        &[0u8; 48][..]
    } else {
        salt
    };
    let mut extract = <Hmac<Sha384> as Mac>::new_from_slice(effective_salt)
        .map_err(|e| IMessageError::Crypto(format!("HKDF-SHA384 extract init: {e}")))?;
    extract.update(ikm);
    let mut prk = extract.finalize().into_bytes();

    let mut okm = Vec::with_capacity(out_len);
    let mut prev = Vec::<u8>::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut expand = <Hmac<Sha384> as Mac>::new_from_slice(&prk)
            .map_err(|e| IMessageError::Crypto(format!("HKDF-SHA384 expand init: {e}")))?;
        expand.update(&prev);
        expand.update(info);
        expand.update(&[counter]);
        let block = expand.finalize().into_bytes();
        prev.clear();
        prev.extend_from_slice(&block);
        okm.extend_from_slice(&block);
        counter = counter
            .checked_add(1)
            .ok_or_else(|| IMessageError::Crypto("HKDF-SHA384 counter overflow".into()))?;
    }
    prk.zeroize();
    prev.zeroize();
    okm.truncate(out_len);
    Ok(okm)
}

/// Derive a deterministic 64-byte CKKS class subkey from a TLK and context label.
pub fn derive_ckks_subkey(tlk: &SivKey, class: CkksKeyClass, zone_name: &str) -> Result<SivKey> {
    let info = format!("com.apple.security.ckks.{}.{}", zone_name, class.as_str());
    let derived = hkdf_sha256(&[], &tlk.0, info.as_bytes(), AES256_SIV_KEY_LEN)?;
    Ok(SivKey(derived))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_siv_roundtrip_and_aad_binding() {
        let key = SivKey::generate_256();
        let pt = b"protected cloud storage secret";
        let aad: &[&[u8]] = &[b"iv-16-bytes-here", b"ProtectedCloudStorage", b"item-uuid"];

        let ct = key.encrypt_with_aad(aad, pt).unwrap();
        assert_eq!(ct.len(), SIV_TAG_LEN + pt.len());

        let recovered = key.decrypt_with_aad(aad, &ct).unwrap();
        assert_eq!(recovered, pt);

        // Tampered AAD must fail authentication.
        let bad_aad: &[&[u8]] = &[b"iv-16-bytes-here", b"ProtectedCloudStorage", b"wrong-uuid"];
        assert!(key.decrypt_with_aad(bad_aad, &ct).is_err());

        // Tampered ciphertext must fail authentication.
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(key.decrypt_with_aad(aad, &tampered).is_err());
    }

    #[test]
    fn aes128_siv_roundtrip() {
        let key = SivKey::new(vec![0x55; 32]).unwrap();
        let ct = key.encrypt(b"short-key-test").unwrap();
        let pt = key.decrypt(&ct).unwrap();
        assert_eq!(pt, b"short-key-test");
    }

    #[test]
    fn self_wrapped_tlk_and_class_key_hierarchy() {
        let tlk = SivKey::generate_256();
        let class_a = SivKey::generate_256();
        let class_c = SivKey::generate_256();

        let wrapped_tlk = wrap_ckks_key(&tlk, &tlk).unwrap();
        verify_self_wrapped_tlk(&wrapped_tlk, &tlk).unwrap();

        let wrong_tlk = SivKey::generate_256();
        assert!(verify_self_wrapped_tlk(&wrapped_tlk, &wrong_tlk).is_err());

        let wrapped_a = wrap_ckks_key(&tlk, &class_a).unwrap();
        let wrapped_c = wrap_ckks_key(&tlk, &class_c).unwrap();
        assert_eq!(unwrap_ckks_key(&tlk, &wrapped_a).unwrap(), class_a);
        assert_eq!(unwrap_ckks_key(&tlk, &wrapped_c).unwrap(), class_c);
    }

    #[test]
    fn debug_redacts_key_material() {
        let key = SivKey(vec![0xAA; 64]);
        let dbg = format!("{key:?}");
        assert!(dbg.contains("redacted"));
        assert!(!dbg.contains("aa"));
    }

    #[test]
    fn hkdf_rfc5869_test_case_1() {
        // RFC 5869 Appendix A.1 (SHA-256)
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256(&salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}
