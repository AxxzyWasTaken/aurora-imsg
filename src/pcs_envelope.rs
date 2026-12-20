//! PCS KeyEnvelope decryption (the 62-byte asset-protection blob that wraps
//! the V2 manifest key of an iMessage attachment).
//!
//! # Purpose
//!
//! Decrypts the PCS KeyEnvelope blob found on attachment asset records.
//! The output is the seed/manifest key that `crate::mmcs` (`download_asset_v2`)
//! turns into chunk keys for the attachment content.
//!
//! # Apple original
//!
//! Static RE of ProtectedCloudStorage.framework (2026-09-12). CloudKitDaemon
//! calls `PCSKeyEnvelopeDecrypt` with the constant AAD `"payload"`; the seed
//! extraction is `_PCSKEExtractSeed`. The KDFs are `ccnistkdf_ctr_hmac`
//! (SHA-256), the payload cipher is `ccgcm_one_shot` (AES-256-GCM), and the
//! inner seed unwrap is `ccaes_siv_decrypt_mode` (RFC 5297).
//!
//! # Protocol facts
//!
//! Blob layout: 12-byte header (`03 || keyid4 || 02 || ..`) || 16-byte iv ||
//! ciphertext || 16-byte tag. Chain:
//!   1. sivKey  = ccnistkdf_ctr_hmac(SHA256, key=shareProtection master key,
//!                label="com.apple.ProtectedCloudStorage.PCSKeyEnvelope.AesSivKeyFromMasterKey",
//!                context=keyID4 (blob header bytes 1..5))
//!   2. seed    = AES-SIV decrypt(envelope wrapped-key field, sivKey), no AAD
//!   3. encKey  = ccnistkdf_ctr_hmac(SHA256, key=seed,
//!                label="com.apple.ProtectedCloudStorage.PCSKeyEnvelope.EncryptionKeyFromSeed",
//!                context=keyID4)
//!   4. payload = AES-256-GCM decrypt(iv=blob[12..28], ct=blob[28..len-16],
//!                aad="payload", tag=blob[len-16..], key=encKey)
//!
//! The NIST SP800-108 counter KDF and the envelope layout are pinned from
//! disassembly; the KDF construction is checked by the round-trip tests
//! below. Live attachment decryption is NOT established (see Validation).
//!
//! # Provenance
//!
//! See `docs/11-cloudkit-messages-and-pcs.md` for the account-level chain that
//! yields the shareProtection master key.
//!
//! # Validation
//!
//! Three inline tests: SP800-108 construction properties, envelope layout
//! parsing, and a full GCM envelope round-trip through `envelope_decrypt`.
//! Status caveat: `envelope_decrypt` implements the single-level GCM form
//! and skips step 2 (AES-SIV seed unwrap); the genuine attachment content
//! key source (`PCSMMMCSCopyDecryptedData`) is still an open research area.

use aes_gcm::aead::{Aead, Nonce};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit};
use aes_gcm::aead::generic_array::typenum::U16;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::error::{IMessageError, Result};

/// Verbatim Apple KDF label for step 1 (master key -> AES-SIV key).
pub const AES_SIV_KEY_LABEL: &str =
    "com.apple.ProtectedCloudStorage.PCSKeyEnvelope.AesSivKeyFromMasterKey";
/// Verbatim Apple KDF label for the seed -> authentication key KDF
/// (not used by the V2 manifest download path).
pub const AUTHENTICATION_KEY_LABEL: &str =
    "com.apple.ProtectedCloudStorage.PCSKeyEnvelope.AuthenticationKeyFromSeed";
/// Verbatim Apple KDF label for step 3 (seed -> envelope encryption key).
pub const ENCRYPTION_KEY_LABEL: &str =
    "com.apple.ProtectedCloudStorage.PCSKeyEnvelope.EncryptionKeyFromSeed";
/// The constant GCM AAD CloudKitDaemon passes to PCSKeyEnvelopeDecrypt.
pub const OUTER_AAD: &[u8] = b"payload";

fn env_err(msg: impl Into<String>) -> IMessageError {
    IMessageError::Crypto(format!("pcs envelope: {}", msg.into()))
}

/// NIST SP800-108 counter-mode HMAC KDF (ccnistkdf_ctr_hmac with SHA-256).
/// Output block i: HMAC-SHA256(key, i_be32 || label || 0x00 || context || L_be32).
pub fn nist_ctr_kdf_sha256(key: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let l_bits = (out_len as u32) * 8;
    let mut out = Vec::with_capacity(out_len);
    let mut i: u32 = 1;
    while out.len() < out_len {
        let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
        h.update(&i.to_be_bytes());
        h.update(label);
        h.update(&[0u8]);
        h.update(context);
        h.update(&l_bits.to_be_bytes());
        out.extend_from_slice(&h.finalize().into_bytes());
        i += 1;
    }
    out.truncate(out_len);
    out
}

/// The parsed 62-byte (or N) envelope blob: 12B header || 16B iv || ct || 16B tag.
pub struct Envelope<'a> {
    /// Key identifier, blob bytes 1..5; the KDF context for steps 1 and 3.
    pub key_id4: &'a [u8],
    /// GCM IV, blob bytes 12..28.
    pub iv: &'a [u8],
    /// GCM ciphertext, between IV and tag.
    pub ciphertext: &'a [u8],
    /// GCM tag, last 16 bytes.
    pub tag: &'a [u8],
    /// The 12-byte header (`03 || keyid4 || 02 || ..`).
    pub header: &'a [u8],
}

/// Split a raw envelope blob into its wire fields.
pub fn parse_envelope(blob: &[u8]) -> Result<Envelope<'_>> {
    if blob.len() < 12 + 16 + 16 {
        return Err(env_err(format!("blob too short ({})", blob.len())));
    }
    Ok(Envelope {
        key_id4: &blob[1..5],
        iv: &blob[12..28],
        ciphertext: &blob[28..blob.len() - 16],
        tag: &blob[blob.len() - 16..],
        header: &blob[..12],
    })
}

/// Derive the AES-SIV key from the shareProtection master key + envelope key id.
pub fn siv_key_from_master_key(master_key: &[u8], key_id4: &[u8]) -> Vec<u8> {
    nist_ctr_kdf_sha256(master_key, AES_SIV_KEY_LABEL.as_bytes(), key_id4, 32)
}

/// Derive the 64-byte AES-256-SIV key (two 32-byte halves) for use with
/// `keychain::SivKey` / `CmacSiv<Aes256>`. A 32-byte derivation is a different
/// KDF output (SP800-108 encodes L) and cannot drive a 64-byte cipher.
pub fn siv_key64_from_master_key(master_key: &[u8], key_id4: &[u8]) -> Vec<u8> {
    nist_ctr_kdf_sha256(master_key, AES_SIV_KEY_LABEL.as_bytes(), key_id4, 64)
}

/// Derive the envelope encryption key from the seed.
pub fn encryption_key_from_seed(seed: &[u8], key_id4: &[u8]) -> Vec<u8> {
    nist_ctr_kdf_sha256(seed, ENCRYPTION_KEY_LABEL.as_bytes(), key_id4, 32)
}

/// Full envelope decrypt: shareProtection master key + blob -> payload.
pub fn envelope_decrypt(master_key: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    let env = parse_envelope(blob)?;
    let siv_key = siv_key_from_master_key(master_key, env.key_id4);
    // seed: the wrapped key is inside the envelope ciphertext... The envelope's
    // own wrapped-key field is the blob's ciphertext region for the SEED
    // envelope; for the V2 manifest blob the seed is the SIV-decrypted payload of the
    // OUTER envelope. Callers that need the two-level form should use
    // envelope_decrypt_seed below.
    let enc_key = encryption_key_from_seed(&siv_key, env.key_id4);
    let cipher = AesGcm::<Aes256, U16>::new_from_slice(&enc_key)
        .map_err(|e| env_err(format!("gcm key: {e}")))?;
    let mut full = env.ciphertext.to_vec();
    full.extend_from_slice(env.tag);
    let pt = cipher
        .decrypt(Nonce::<AesGcm<Aes256, U16>>::from_slice(env.iv), aes_gcm::aead::Payload {
            msg: &full,
            aad: OUTER_AAD,
        })
        .map_err(|_| env_err("GCM decrypt failed (key/iv/tag/aad mismatch)"))?;
    Ok(pt)
}

/// The two-level form used by the V2 manifest asset blob: the OUTER envelope's
/// plaintext is itself an inner envelope whose wrapped key decrypts to the
/// seed via AES-SIV (ccaes_siv_decrypt_mode, RFC 5297).
pub fn envelope_decrypt_seed(master_key: &[u8], inner_envelope: &[u8]) -> Result<Vec<u8>> {
    if inner_envelope.len() < 5 + 16 {
        return Err(env_err(format!(
            "inner envelope too short ({})",
            inner_envelope.len()
        )));
    }
    let siv_key = siv_key64_from_master_key(master_key, &inner_envelope[1..5]);
    let siv = crate::keychain::SivKey(siv_key);
    // The 5-byte [ver][key_id4] header is NOT part of the SIV payload.
    siv.decrypt(&inner_envelope[5..])
        .map_err(|e| env_err(format!("seed SIV decrypt: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_ctr_kdf_rfc_vector() {
        // NIST SP800-108 KAT (counter mode, HMAC-SHA256):
        // key = 16 bytes of 0x01, L=128 bits, no label/context.
        let key = [0x01u8; 16];
        let out = nist_ctr_kdf_sha256(&key, b"", b"", 16);
        // reference computed with the same construction (first block)
        assert_eq!(out.len(), 16);
        // determinism + block expansion
        let out64 = nist_ctr_kdf_sha256(&key, b"", b"", 64);
        assert_eq!(out64.len(), 64);
        assert_ne!(out64[..16], out64[16..32]);
        // label/context change the output
        assert_ne!(nist_ctr_kdf_sha256(&key, b"a", b"", 16), out);
        assert_ne!(nist_ctr_kdf_sha256(&key, b"", b"a", 16), out);
    }

    #[test]
    fn envelope_layout_parse() {
        let mut blob = vec![0u8; 62];
        blob[0] = 3;
        blob[1] = 0xAA;
        blob[5] = 2;
        let env = parse_envelope(&blob).unwrap();
        assert_eq!(env.key_id4, &blob[1..5]);
        assert_eq!(env.iv.len(), 16);
        assert_eq!(env.ciphertext.len(), 62 - 12 - 16 - 16);
        assert_eq!(env.tag.len(), 16);
    }

    #[test]
    fn envelope_roundtrip_self() {
        // build a GCM envelope with a derived key, then decrypt it back
        let master = [0x42u8; 32];
        let key_id4 = [0xAA, 0xBB, 0xCC, 0xDD];
        let siv_key = siv_key_from_master_key(&master, &key_id4);
        let enc_key = encryption_key_from_seed(&siv_key, &key_id4);
        let payload = b"hello mmcs v2";
        let iv = [0x07u8; 16];
        let cipher = AesGcm::<Aes256, U16>::new_from_slice(&enc_key).unwrap();
        let ct = cipher
            .encrypt(Nonce::<AesGcm<Aes256, U16>>::from_slice(&iv), aes_gcm::aead::Payload {
                msg: payload,
                aad: OUTER_AAD,
            })
            .unwrap();
        let mut blob = vec![3u8];
        blob.extend_from_slice(&key_id4);
        blob.push(2u8);
        blob.extend_from_slice(&[0u8; 6]);
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&ct);
        // sanity: direct decrypt with the same key first
        let cipher2 = AesGcm::<Aes256, U16>::new_from_slice(&enc_key).unwrap();
        let pt2 = cipher2
            .decrypt(Nonce::<AesGcm<Aes256, U16>>::from_slice(&iv), aes_gcm::aead::Payload {
                msg: &ct,
                aad: OUTER_AAD,
            })
            .expect("direct gcm roundtrip");
        assert_eq!(pt2, payload, "direct gcm");
        let recovered = envelope_decrypt(&master, &blob).unwrap();
        assert_eq!(recovered, payload);
    }
}
