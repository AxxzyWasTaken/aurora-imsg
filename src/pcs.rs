//! Protected Cloud Storage (`ProtectedCloudStorage.framework`) KDF and PCS v3
//! record-field encryption/decryption.
//!
//! # Wire Format (PCS v3)
//!
//! ```text
//! [0x03][keyid1 (2 B)][len (1 B)][keyid2 (len B)][iv (12 B)][gcm_tag (12 B)][aes_128_gcm_ct]
//! ```
//!
//! - Header bytes: `ct[0 .. 4 + len]` (6 bytes when `len == 2`).
//! - AES-128-GCM with 12-byte IV and 12-byte authentication tag.
//! - GCM AAD: `header_bytes || field_tag` (e.g. `field_tag = "{zone}-{record}-{field}"`).
//!
//! # Key Derivation
//!
//! - [`hkdf_sha256`]: RFC 5869 HKDF-SHA256 used by MMCS V2 and Sender Keys.
//! - [`kdf_ctr_hmac`]: NIST SP 800-108 counter-mode HMAC-SHA256 (`ccnistkdf_ctr_hmac`)
//!   using Apple's verbatim 20-byte fixed-width PCS labels and context.

use crate::error::{IMessageError, Result};
use aes_gcm::aead::generic_array::typenum::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::Aes128;
use aes_gcm::{AesGcm, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

/// PCS v3 wire format version byte.
pub const PCS_V3_VERSION: u8 = 0x03;

/// PCS v3 GCM initialization vector length in bytes.
pub const PCS_V3_IV_LEN: usize = 12;

/// PCS v3 truncated GCM authentication tag length in bytes.
pub const PCS_V3_TAG_LEN: usize = 12;

/// Verbatim Apple PCS KDF label for field encryption key derivation (20 bytes).
pub const LABEL_ENCRYPTION_KEY: &[u8] = b"encryption key key m";

/// Verbatim Apple PCS KDF label for master key identifier derivation (20 bytes).
pub const LABEL_MASTER_KEY_ID: &[u8] = b"master key id labell";

/// Verbatim Apple PCS KDF context ("master key input data", 20 bytes).
pub const CONTEXT_MASTER_KEY_INPUT: &[u8] = b"M key input data 2 u";

/// Verbatim Apple PCS KDF label for zone share-key derivation when signature version != 5 (20 bytes).
pub const LABEL_SHARE_KEY: &[u8] = b"MsaeEooevaX fooo 012";

/// Verbatim Apple PCS KDF label for CloudKit asset key wrapping (20 bytes).
pub const LABEL_WRAPPING_KEY: &[u8] = b"wrapping key wrap me";

type HmacSha256 = Hmac<Sha256>;
type Aes128GcmTag12 = AesGcm<Aes128, U12, U12>;

/// RFC 5869 HKDF-SHA256 (Extract-and-Expand).
///
/// When `salt` is `None` or empty, a 32-byte all-zero salt is used per RFC 5869 §2.2.
/// Panics if `len > 255 * 32` (RFC 5869 maximum output length).
pub fn hkdf_sha256(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    assert!(
        len <= 255 * 32,
        "HKDF-SHA256 output length {len} exceeds RFC 5869 maximum (8160)"
    );
    if len == 0 {
        return Vec::new();
    }

    let zero_salt = [0u8; 32];
    let salt_bytes = match salt {
        Some(s) if !s.is_empty() => s,
        _ => &zero_salt[..],
    };

    // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
    let mut extract =
        <HmacSha256 as Mac>::new_from_slice(salt_bytes).expect("HMAC-SHA256 accepts any key");
    extract.update(ikm);
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&extract.finalize().into_bytes());

    // HKDF-Expand: T(i) = HMAC-SHA256(PRK, T(i-1) || info || i)
    let mut out = Vec::with_capacity(len);
    let mut prev = Zeroizing::new(Vec::<u8>::new());
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&prk[..]).expect("HMAC-SHA256 accepts 32-byte PRK");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        out.extend_from_slice(&block);
        prev.clear();
        prev.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// NIST SP 800-108 counter-mode HMAC-SHA256 KDF (`ccnistkdf_ctr_hmac`).
///
/// Computes `K(i) = HMAC-SHA256(key, u32be(i) || label || 0x00 || context || u32be(out_len * 8))`
/// for `i = 1, 2, ...` and truncates to `out_len` bytes.
pub fn kdf_ctr_hmac(key: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    if out_len == 0 {
        return Vec::new();
    }
    let l_bits = u32::try_from(out_len)
        .ok()
        .and_then(|n| n.checked_mul(8))
        .expect("SP 800-108 output bit length fits in u32");
    let l_be = l_bits.to_be_bytes();

    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 1;
    while out.len() < out_len {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
        mac.update(&counter.to_be_bytes());
        mac.update(label);
        mac.update(&[0x00]);
        mac.update(context);
        mac.update(&l_be);
        out.extend_from_slice(&mac.finalize().into_bytes());
        counter = counter
            .checked_add(1)
            .expect("SP 800-108 counter overflow");
    }
    out.truncate(out_len);
    out
}

/// Derive the 20-byte PCS master key identifier (`PCSMasterKeyID`).
pub fn key_id(master_key: &[u8]) -> Vec<u8> {
    kdf_ctr_hmac(master_key, LABEL_MASTER_KEY_ID, b"", 20)
}

/// Derive the 16-byte AES-128-GCM field encryption key from a PCS master/record key.
pub fn derive_encryption_key(master_key: &[u8]) -> Zeroizing<[u8; 16]> {
    let raw = Zeroizing::new(kdf_ctr_hmac(master_key, LABEL_ENCRYPTION_KEY, b"", 16));
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&raw[..16]);
    out
}

/// Derive the 16-byte AES-128-KW wrapping key from a PCS record key for CloudKit assets.
pub fn derive_wrapping_key(record_key: &[u8]) -> Zeroizing<[u8; 16]> {
    let raw = Zeroizing::new(kdf_ctr_hmac(record_key, LABEL_WRAPPING_KEY, b"", 16));
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&raw[..16]);
    out
}

/// Derive the 16-byte PCS zone share key used when a zone's signature version != 5.
pub fn derive_share_key(master_key: &[u8]) -> Zeroizing<[u8; 16]> {
    let raw = Zeroizing::new(kdf_ctr_hmac(master_key, LABEL_SHARE_KEY, b"", 16));
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&raw[..16]);
    out
}

/// Encrypt a CloudKit record field using PCS v3 framing:
/// `[0x03][keyid1 (2 B)][0x02][keyid2 (2 B)][iv (12 B)][gcm_tag (12 B)][aes_128_gcm_ct]`.
///
/// The GCM AAD is `header_bytes || field_tag`.
pub fn encrypt(master_key: &[u8], plaintext: &[u8], field_tag: &[u8]) -> Result<Vec<u8>> {
    if master_key.is_empty() {
        return Err(IMessageError::Crypto("PCS master key is empty".into()));
    }
    let kid = key_id(master_key);
    let enc_key = derive_encryption_key(master_key);

    // 6-byte PCS v3 header: [0x03][keyid1: 2B][len: 0x02][keyid2: 2B]
    let header = [PCS_V3_VERSION, kid[0], kid[1], 0x02, kid[0], kid[1]];

    let mut iv = [0u8; PCS_V3_IV_LEN];
    rand::rngs::OsRng.fill_bytes(&mut iv);

    let mut aad = Vec::with_capacity(header.len() + field_tag.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(field_tag);

    let cipher = Aes128GcmTag12::new_from_slice(&enc_key[..])
        .map_err(|e| IMessageError::Crypto(format!("PCS v3 AES-128-GCM key: {e}")))?;
    let ct_and_tag = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| IMessageError::Crypto("PCS v3 AES-128-GCM encrypt failed".into()))?;

    if ct_and_tag.len() < PCS_V3_TAG_LEN {
        return Err(IMessageError::Crypto(
            "PCS v3 ciphertext missing GCM tag".into(),
        ));
    }
    let split = ct_and_tag.len() - PCS_V3_TAG_LEN;
    let (body, tag) = ct_and_tag.split_at(split);

    let mut out = Vec::with_capacity(header.len() + PCS_V3_IV_LEN + PCS_V3_TAG_LEN + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&iv);
    out.extend_from_slice(tag);
    out.extend_from_slice(body);
    Ok(out)
}

/// Decrypt a PCS v3 CloudKit record field blob:
/// `[0x03][keyid1 (2 B)][len (1 B)][keyid2 (len B)][iv (12 B)][gcm_tag (12 B)][aes_128_gcm_ct]`.
///
/// Verifies the 12-byte GCM tag over `AAD = header_bytes || field_tag` before returning plaintext.
pub fn decrypt(master_key: &[u8], ciphertext: &[u8], field_tag: &[u8]) -> Result<Vec<u8>> {
    if master_key.is_empty() {
        return Err(IMessageError::Crypto("PCS master key is empty".into()));
    }
    if ciphertext.len() < 4 {
        return Err(IMessageError::Crypto(format!(
            "PCS v3 blob too short ({} bytes)",
            ciphertext.len()
        )));
    }
    if ciphertext[0] != PCS_V3_VERSION {
        return Err(IMessageError::Crypto(format!(
            "unsupported PCS version 0x{:02x} (expected 0x03)",
            ciphertext[0]
        )));
    }
    let id_len = ciphertext[3] as usize;
    let header_len = 4 + id_len;
    let min_len = header_len + PCS_V3_IV_LEN + PCS_V3_TAG_LEN;
    if ciphertext.len() < min_len {
        return Err(IMessageError::Crypto(format!(
            "PCS v3 blob truncated: {} bytes < minimum {}",
            ciphertext.len(),
            min_len
        )));
    }

    let header = &ciphertext[..header_len];
    let iv = &ciphertext[header_len..header_len + PCS_V3_IV_LEN];
    let tag = &ciphertext[header_len + PCS_V3_IV_LEN..header_len + PCS_V3_IV_LEN + PCS_V3_TAG_LEN];
    let body = &ciphertext[header_len + PCS_V3_IV_LEN + PCS_V3_TAG_LEN..];

    let enc_key = derive_encryption_key(master_key);

    let mut aad = Vec::with_capacity(header.len() + field_tag.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(field_tag);

    let mut ct_and_tag = Vec::with_capacity(body.len() + PCS_V3_TAG_LEN);
    ct_and_tag.extend_from_slice(body);
    ct_and_tag.extend_from_slice(tag);

    let cipher = Aes128GcmTag12::new_from_slice(&enc_key[..])
        .map_err(|e| IMessageError::Crypto(format!("PCS v3 AES-128-GCM key: {e}")))?;
    cipher
        .decrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: &ct_and_tag,
                aad: &aad,
            },
        )
        .map_err(|_| {
            IMessageError::Crypto("PCS v3 AES-128-GCM authentication failed".into())
        })
}

/// Build the CloudKit `-[CKDWrappingContext assetContextString]` AAD used by
/// `-[CKDPCSManager unwrapAssetKey:withRecordPCS:inContext:withError:]`:
/// `"{zone_name}-{record_name}-{field_name}-{base64(file_sig)}-{base64(ref_sig)}"`.
pub fn asset_context_aad(
    zone_name: &str,
    record_name: &str,
    field_name: &str,
    file_signature: &[u8],
    reference_signature: &[u8],
) -> String {
    use base64::Engine as _;
    let fsig = base64::engine::general_purpose::STANDARD.encode(file_signature);
    let rsig = base64::engine::general_purpose::STANDARD.encode(reference_signature);
    format!("{zone_name}-{record_name}-{field_name}-{fsig}-{rsig}")
}

/// Unwrap a PCS v3 wrapped CloudKit asset key (`asset.protection_info`, 62 bytes for a
/// 32-byte `PCSMMCS2` manifest key) using `record_key` and `CKDWrappingContext` AAD.
pub fn unwrap_asset_key(
    record_key: &[u8],
    zone_name: &str,
    record_name: &str,
    field_name: &str,
    file_signature: &[u8],
    reference_signature: &[u8],
    wrapped_protection_info: &[u8],
) -> Result<Vec<u8>> {
    let aad = asset_context_aad(
        zone_name,
        record_name,
        field_name,
        file_signature,
        reference_signature,
    );
    decrypt(record_key, wrapped_protection_info, aad.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_sha256_rfc5869_case1() {
        // RFC 5869 Appendix A.1 Test Case 1
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256(Some(&salt), &ikm, &info, 42);
        assert_eq!(
            hex::encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_sha256_rfc5869_case3_empty_salt_and_info() {
        // RFC 5869 Appendix A.3 Test Case 3
        let ikm = [0x0bu8; 22];
        let okm = hkdf_sha256(None, &ikm, b"", 42);
        assert_eq!(
            hex::encode(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn apple_kdf_labels_are_verbatim_20_bytes() {
        assert_eq!(LABEL_ENCRYPTION_KEY.len(), 20);
        assert_eq!(LABEL_MASTER_KEY_ID.len(), 20);
        assert_eq!(CONTEXT_MASTER_KEY_INPUT.len(), 20);
        assert_eq!(LABEL_SHARE_KEY.len(), 20);
        assert_eq!(LABEL_WRAPPING_KEY.len(), 20);
    }

    #[test]
    fn kdf_ctr_hmac_properties() {
        let key = [0x42u8; 16];
        let k1 = kdf_ctr_hmac(&key, LABEL_ENCRYPTION_KEY, CONTEXT_MASTER_KEY_INPUT, 16);
        let k2 = kdf_ctr_hmac(&key, LABEL_ENCRYPTION_KEY, CONTEXT_MASTER_KEY_INPUT, 16);
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 16);

        // Multi-block expansion (> 32 bytes) yields distinct blocks
        let k64 = kdf_ctr_hmac(&key, LABEL_ENCRYPTION_KEY, CONTEXT_MASTER_KEY_INPUT, 64);
        assert_eq!(k64.len(), 64);
        assert_ne!(&k64[..32], &k64[32..64]);

        // Different label or output length yields different output (L is mixed in)
        let k_id = key_id(&key);
        assert_eq!(k_id.len(), 20);
        assert_ne!(&k_id[..16], &k1[..]);
        assert_ne!(&k64[..16], &k1[..]);
    }

    #[test]
    fn pcs_v3_encrypt_decrypt_roundtrip_and_tamper_checks() {
        let master = [0x7au8; 16];
        let aad = b"messageManateeZone-REC123-msgProto";

        for pt in [&b""[..], b"hello", &[0x5au8; 4096]] {
            let ct = encrypt(&master, pt, aad).unwrap();
            assert_eq!(ct[0], PCS_V3_VERSION);
            assert_eq!(ct[3], 2);
            assert_eq!(ct.len(), 6 + PCS_V3_IV_LEN + PCS_V3_TAG_LEN + pt.len());
            let dec = decrypt(&master, &ct, aad).unwrap();
            assert_eq!(dec, pt);
        }

        let ct = encrypt(&master, b"secret payload", aad).unwrap();

        // Wrong AAD must fail
        assert!(decrypt(&master, &ct, b"messageManateeZone-REC123-other").is_err());

        // Wrong key must fail
        let wrong_key = [0x7bu8; 16];
        assert!(decrypt(&wrong_key, &ct, aad).is_err());

        // Tampered header byte (bound via AAD) must fail
        let mut bad_hdr = ct.clone();
        bad_hdr[1] ^= 0x01;
        assert!(decrypt(&master, &bad_hdr, aad).is_err());

        // Tampered tag byte must fail
        let mut bad_tag = ct.clone();
        bad_tag[6 + 12] ^= 0x80;
        assert!(decrypt(&master, &bad_tag, aad).is_err());

        // Tampered ciphertext byte must fail
        let mut bad_body = ct.clone();
        let last = bad_body.len() - 1;
        bad_body[last] ^= 0x01;
        assert!(decrypt(&master, &bad_body, aad).is_err());

        // Unsupported version fails
        let mut bad_ver = ct.clone();
        bad_ver[0] = 0x02;
        assert!(decrypt(&master, &bad_ver, aad).is_err());

        // Truncated input fails
        assert!(decrypt(&master, &ct[..10], aad).is_err());
    }

    #[test]
    fn pcs_v3_decrypts_variable_keyid2_length() {
        // Verify decrypt handles non-2-byte keyid2 lengths cleanly.
        let master = [0x33u8; 32];
        let enc_key = derive_encryption_key(&master);
        let header = [0x03u8, 0xaa, 0xbb, 0x04, 0x11, 0x22, 0x33, 0x44];
        let iv = [0x55u8; 12];
        let field_tag = b"PrimarySync-Asset1-encData";
        let mut aad = header.to_vec();
        aad.extend_from_slice(field_tag);

        let cipher = Aes128GcmTag12::new_from_slice(&enc_key[..]).unwrap();
        let ct_tag = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: b"variable-header",
                    aad: &aad,
                },
            )
            .unwrap();
        let (body, tag) = ct_tag.split_at(ct_tag.len() - 12);
        let mut wire = Vec::new();
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&iv);
        wire.extend_from_slice(tag);
        wire.extend_from_slice(body);

        let pt = decrypt(&master, &wire, field_tag).unwrap();
        assert_eq!(pt, b"variable-header");
    }

    #[test]
    fn unwrap_asset_key_binds_ckd_wrapping_context_aad() {
        let record_key = [0x22u8; 32];
        let manifest_key = [0x99u8; 32];
        let fsig = [0x04u8, 0xaa, 0xbb, 0xcc];
        let rsig = [0x01u8, 0x11, 0x22, 0x33];
        let aad = asset_context_aad("attachmentManateeZone", "rec-1", "lqa", &fsig, &rsig);
        let wrapped = encrypt(&record_key, &manifest_key, aad.as_bytes()).unwrap();
        assert_eq!(wrapped.len(), 62);

        let unwrapped = unwrap_asset_key(
            &record_key,
            "attachmentManateeZone",
            "rec-1",
            "lqa",
            &fsig,
            &rsig,
            &wrapped,
        )
        .unwrap();
        assert_eq!(unwrapped, manifest_key);
        assert!(unwrap_asset_key(
            &record_key,
            "attachmentManateeZone",
            "rec-1",
            "other",
            &fsig,
            &rsig,
            &wrapped,
        )
        .is_err());
    }
}
