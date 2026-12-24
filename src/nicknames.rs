//! iMessage Name & Photo Sharing (`com.apple.messages.nicknames`, Public DB).
//!
//! Implements Apple Platform Security nickname key derivation and authenticated
//! field decryption:
//! - `HKDF-HMAC-SHA256(salt = b"", ikm = nk, info = b"nicknames")` deriving
//!   three independent keys (`key1` field encryption, `key2` field HMAC,
//!   `key3` record HMAC).
//! - Per-field `HMAC-SHA256(key2, field_name || iv || ciphertext)` verification
//!   followed by AES-CTR decryption.
//! - `IMNickname` bplist / `NSKeyedArchiver` decoding (`firstName`, `lastName`,
//!   `avatar` image bytes) and public CloudKit record retrieval.

use crate::anisette::AnisetteProvider;
use crate::cloudkit::CloudKitClient;
use crate::error::{IMessageError, Result};
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::Read as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// HKDF info label defined by Apple Platform Security for shared nicknames.
pub const NICKNAMES_HKDF_INFO: &[u8] = b"nicknames";

/// CloudKit Public database default zone name.
const PUBLIC_DEFAULT_ZONE: &str = "_defaultZone";

/// CloudKit Public database default owner name.
const PUBLIC_DEFAULT_OWNER: &str = "_defaultOwner";

/// Maximum shared avatar payload size accepted (10 MiB).
const MAX_AVATAR_BYTES: usize = 10 * 1024 * 1024;

/// Decoded iMessage shared name and photo payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedNickname {
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub avatar_bytes: Option<Vec<u8>>,
}

/// Three 128-bit keys derived from `nk` via
/// `HKDF-HMAC-SHA256(salt = b"", ikm = nk, info = b"nicknames")`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NicknameKeys {
    /// Field AES-128-CTR encryption key (`okm[0..16]`).
    pub key1: [u8; 16],
    /// Field HMAC-SHA256 authentication key (`okm[16..32]`).
    pub key2: [u8; 16],
    /// Record-level HMAC-SHA256 authentication key (`okm[32..48]`).
    pub key3: [u8; 16],
}

/// Three 256-bit keys derived from `nk` via
/// `HKDF-HMAC-SHA256(salt = b"", ikm = nk, info = b"nicknames")` (fallback for
/// 256-bit key schedules).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NicknameKeys256 {
    /// Field AES-256-CTR encryption key (`okm[0..32]`).
    pub key1: [u8; 32],
    /// Field HMAC-SHA256 authentication key (`okm[32..64]`).
    pub key2: [u8; 32],
    /// Record-level HMAC-SHA256 authentication key (`okm[64..96]`).
    pub key3: [u8; 32],
}

/// RFC 5869 HKDF-HMAC-SHA256 extract + expand.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let effective_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    let mut extract = <HmacSha256 as Mac>::new_from_slice(effective_salt)
        .expect("HMAC-SHA256 accepts any key size");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();

    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut expand = <HmacSha256 as Mac>::new_from_slice(&prk)
            .expect("HMAC-SHA256 accepts 32-byte PRK");
        expand.update(&prev);
        expand.update(info);
        expand.update(&[counter]);
        let block = expand.finalize().into_bytes();
        let take = (out_len - okm.len()).min(block.len());
        okm.extend_from_slice(&block[..take]);
        prev = block.to_vec();
        counter = counter.wrapping_add(1);
    }
    okm
}

/// Derive Apple's three 16-byte nickname keys `(key1, key2, key3)` from `nk`.
pub fn derive_nickname_keys(record_key: &[u8]) -> Result<NicknameKeys> {
    if record_key.is_empty() {
        return Err(IMessageError::Crypto(
            "nickname record key must not be empty".into(),
        ));
    }
    let mut okm = hkdf_sha256(b"", record_key, NICKNAMES_HKDF_INFO, 48);
    let mut key1 = [0u8; 16];
    let mut key2 = [0u8; 16];
    let mut key3 = [0u8; 16];
    key1.copy_from_slice(&okm[0..16]);
    key2.copy_from_slice(&okm[16..32]);
    key3.copy_from_slice(&okm[32..48]);
    okm.zeroize();
    Ok(NicknameKeys { key1, key2, key3 })
}

/// Derive three 32-byte nickname keys `(key1, key2, key3)` from `nk`.
pub fn derive_nickname_keys_256(record_key: &[u8]) -> Result<NicknameKeys256> {
    if record_key.is_empty() {
        return Err(IMessageError::Crypto(
            "nickname record key must not be empty".into(),
        ));
    }
    let mut okm = hkdf_sha256(b"", record_key, NICKNAMES_HKDF_INFO, 96);
    let mut key1 = [0u8; 32];
    let mut key2 = [0u8; 32];
    let mut key3 = [0u8; 32];
    key1.copy_from_slice(&okm[0..32]);
    key2.copy_from_slice(&okm[32..64]);
    key3.copy_from_slice(&okm[64..96]);
    okm.zeroize();
    Ok(NicknameKeys256 { key1, key2, key3 })
}

/// Compute `HMAC-SHA256(key2, field_name || iv || ciphertext)`.
pub fn compute_field_hmac(key2: &[u8], field_name: &str, iv: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key2).expect("HMAC-SHA256 accepts any key size");
    mac.update(field_name.as_bytes());
    mac.update(iv);
    mac.update(ciphertext);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn iv_to_ctr_block(iv: &[u8]) -> Result<[u8; 16]> {
    match iv.len() {
        12 => {
            let mut blk = [0u8; 16];
            blk[..12].copy_from_slice(iv);
            Ok(blk)
        }
        16 => {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(iv);
            Ok(blk)
        }
        other => Err(IMessageError::Crypto(format!(
            "unsupported nickname AES-CTR IV length {other} (expected 12 or 16)"
        ))),
    }
}

fn increment_be_128(ctr: &mut [u8; 16]) {
    for b in ctr.iter_mut().rev() {
        let (next, carry) = b.overflowing_add(1);
        *b = next;
        if !carry {
            break;
        }
    }
}

fn aes_ctr_xor(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut ctr = iv_to_ctr_block(iv)?;
    let mut out = Vec::with_capacity(data.len());
    match key.len() {
        16 => {
            let cipher = aes::Aes128::new(GenericArray::from_slice(key));
            for chunk in data.chunks(16) {
                let mut ks = GenericArray::clone_from_slice(&ctr);
                cipher.encrypt_block(&mut ks);
                for (b, k) in chunk.iter().zip(ks.iter()) {
                    out.push(b ^ k);
                }
                increment_be_128(&mut ctr);
            }
        }
        32 => {
            let cipher = aes::Aes256::new(GenericArray::from_slice(key));
            for chunk in data.chunks(16) {
                let mut ks = GenericArray::clone_from_slice(&ctr);
                cipher.encrypt_block(&mut ks);
                for (b, k) in chunk.iter().zip(ks.iter()) {
                    out.push(b ^ k);
                }
                increment_be_128(&mut ctr);
            }
        }
        other => {
            return Err(IMessageError::Crypto(format!(
                "unsupported AES key length {other}"
            )));
        }
    }
    Ok(out)
}

/// Encrypt a nickname field under `keys` (128-bit AES-CTR + HMAC-SHA256 tag over
/// `field_name || iv || ciphertext`), returning `(ciphertext, tag_32)`.
pub fn encrypt_nickname_field(
    keys: &NicknameKeys,
    field_name: &str,
    iv: &[u8; 12],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    let ciphertext = aes_ctr_xor(&keys.key1, iv, plaintext)?;
    let tag = compute_field_hmac(&keys.key2, field_name, iv, &ciphertext);
    Ok((ciphertext, tag))
}

/// Verify `HMAC-SHA256(key2, field_name || iv || ciphertext)` (supporting full
/// 32-byte or truncated 16-byte tags) and decrypt `ciphertext` with AES-CTR.
pub fn decrypt_nickname_field(
    keys: &NicknameKeys,
    field_name: &str,
    iv: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    if tag.len() != 32 && tag.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "invalid nickname HMAC tag length {} (expected 16 or 32)",
            tag.len()
        )));
    }
    let expected = compute_field_hmac(&keys.key2, field_name, iv, ciphertext);
    if !ct_eq(&expected[..tag.len()], tag) {
        return Err(IMessageError::Crypto(format!(
            "nickname field '{field_name}' HMAC verification failed"
        )));
    }
    aes_ctr_xor(&keys.key1, iv, ciphertext)
}

/// Decrypt a nickname field trying the standard 128-bit HKDF split first and
/// falling back to the 256-bit HKDF split if its HMAC authenticates.
pub fn decrypt_nickname_field_with_key(
    record_key: &[u8],
    field_name: &str,
    iv: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    let keys128 = derive_nickname_keys(record_key)?;
    if let Ok(pt) = decrypt_nickname_field(&keys128, field_name, iv, ciphertext, tag) {
        return Ok(pt);
    }
    if tag.len() != 32 && tag.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "invalid nickname HMAC tag length {}",
            tag.len()
        )));
    }
    let keys256 = derive_nickname_keys_256(record_key)?;
    let expected = compute_field_hmac(&keys256.key2, field_name, iv, ciphertext);
    if !ct_eq(&expected[..tag.len()], tag) {
        return Err(IMessageError::Crypto(format!(
            "nickname field '{field_name}' HMAC verification failed"
        )));
    }
    aes_ctr_xor(&keys256.key1, iv, ciphertext)
}

/// Parse an `IMNickname` bplist (flat plist dictionary or `NSKeyedArchiver`
/// archive) into a [`SharedNickname`].
pub fn parse_nickname_bplist(raw: &[u8]) -> Result<SharedNickname> {
    let expanded = crate::nsarchive::expand_root(raw)
        .or_else(|_| {
            plist::from_bytes::<plist::Value>(raw)
                .map_err(|e| IMessageError::Plist(format!("nickname bplist: {e}")))
        })?;
    let dict = expanded
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("nickname payload is not a plist dictionary".into()))?;

    let first_name = dict
        .get("firstName")
        .or_else(|| dict.get("fn"))
        .or_else(|| dict.get("first_name"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let last_name = dict
        .get("lastName")
        .or_else(|| dict.get("ln"))
        .or_else(|| dict.get("last_name"))
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let avatar_bytes = extract_avatar_from_plist_dict(dict);

    Ok(SharedNickname {
        first_name,
        last_name,
        avatar_bytes,
    })
}

fn extract_avatar_from_plist_dict(dict: &plist::Dictionary) -> Option<Vec<u8>> {
    for key in ["avatar", "avatarData", "imageData", "av"] {
        let Some(val) = dict.get(key) else { continue };
        if let Some(bytes) = extract_bytes_from_value(val) {
            if !bytes.is_empty() && bytes.len() <= MAX_AVATAR_BYTES {
                return Some(bytes);
            }
        }
    }
    None
}

fn extract_bytes_from_value(val: &plist::Value) -> Option<Vec<u8>> {
    if let Some(b) = val.as_data() {
        return Some(b.to_vec());
    }
    if let Some(d) = val.as_dictionary() {
        for k in ["imageData", "data", "NS.data", "bytes"] {
            if let Some(sub) = d.get(k) {
                if let Some(b) = extract_bytes_from_value(sub) {
                    return Some(b);
                }
            }
        }
    }
    None
}

/// Unpack a cipher-field blob encoded either as an Apple bplist dictionary
/// (`c`/`cipherData`, `i`/`IV`, `t`/`tag`) or packed `iv(12) || ct || tag(32|16)`.
fn decrypt_cipher_blob(record_key: &[u8], field_name: &str, blob: &[u8]) -> Result<Vec<u8>> {
    if let Ok(val) = plist::from_bytes::<plist::Value>(blob) {
        if let Some(d) = val.as_dictionary() {
            let ct = d
                .get("c")
                .or_else(|| d.get("cipherData"))
                .or_else(|| d.get("ciphertext"))
                .and_then(plist::Value::as_data);
            let iv = d
                .get("i")
                .or_else(|| d.get("IV"))
                .or_else(|| d.get("iv"))
                .and_then(plist::Value::as_data);
            let tag = d
                .get("t")
                .or_else(|| d.get("tag"))
                .or_else(|| d.get("hmac"))
                .and_then(plist::Value::as_data);
            if let (Some(ct), Some(iv), Some(tag)) = (ct, iv, tag) {
                return decrypt_nickname_field_with_key(record_key, field_name, iv, ct, tag);
            }
        }
    }
    // Packed binary fallback: 12-byte IV || ciphertext || 32-byte (or 16-byte) tag.
    if blob.len() >= 12 + 32 {
        let iv = &blob[..12];
        let ct = &blob[12..blob.len() - 32];
        let tag = &blob[blob.len() - 32..];
        if let Ok(pt) = decrypt_nickname_field_with_key(record_key, field_name, iv, ct, tag) {
            return Ok(pt);
        }
    }
    if blob.len() >= 12 + 16 {
        let iv = &blob[..12];
        let ct = &blob[12..blob.len() - 16];
        let tag = &blob[blob.len() - 16..];
        return decrypt_nickname_field_with_key(record_key, field_name, iv, ct, tag);
    }
    Err(IMessageError::Crypto(format!(
        "unrecognized encrypted nickname field layout for '{field_name}'"
    )))
}

fn looks_like_image(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || (bytes.len() >= 12 && &bytes[4..8] == b"ftyp")
        || bytes.starts_with(b"GIF8")
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
}

fn fetch_public_asset_bytes(asset: &crate::cloudkit_proto::Asset) -> Option<Vec<u8>> {
    if let Some(inline) = asset.data.as_deref().filter(|d| !d.is_empty() && d.len() <= MAX_AVATAR_BYTES) {
        return Some(inline.to_vec());
    }
    let url = asset
        .download_base_url
        .as_deref()
        .or(asset.content_base_url.as_deref())?;
    if crate::mmcs::validate_apple_mmcs_url(url, false).is_err() {
        return None;
    }
    let agent = crate::tls::apple_no_redirect_agent();
    let mut req = agent.get(url);
    if let (Some(sig), Some(tok)) = (asset.signature.as_deref(), asset.download_token.as_deref()) {
        if !sig.is_empty() && !tok.is_empty() {
            req = req.set("X-Apple-mmcs-Auth", &format!("{} {}", hex::encode(sig), tok));
        }
    }
    let resp = req.call().ok()?;
    let mut raw = Vec::new();
    resp.into_reader()
        .take((MAX_AVATAR_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.is_empty() || raw.len() > MAX_AVATAR_BYTES {
        return None;
    }
    Some(raw)
}

/// Fetch and decrypt a peer's shared iMessage name and photo from the public
/// `com.apple.messages.nicknames` CloudKit database.
///
/// Missing or expired public records return an `Err` cleanly without panicking.
pub fn fetch_shared_nickname(
    ck_public: &CloudKitClient,
    anisette: &mut dyn AnisetteProvider,
    record_id: &str,
    record_key: &[u8],
) -> Result<SharedNickname> {
    let trimmed_id = record_id.trim();
    if trimmed_id.is_empty() {
        return Err(IMessageError::CloudKit(
            "nickname record_id must not be empty".into(),
        ));
    }
    let _ = derive_nickname_keys(record_key)?;

    let (record, _bundled) = ck_public.fetch_record_with_assets(
        anisette,
        PUBLIC_DEFAULT_ZONE,
        PUBLIC_DEFAULT_OWNER,
        trimmed_id,
        true,
    )?;

    let mut nick = SharedNickname::default();
    let mut avatar_iv_tag: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut avatar_asset_raw: Option<Vec<u8>> = None;

    for field in &record.record_field {
        let fname = field
            .identifier
            .as_ref()
            .and_then(|id| id.name.as_deref())
            .unwrap_or("");
        let Some(val) = &field.value else { continue };

        if let Some(bytes) = val.bytes_value.as_deref().filter(|b| !b.is_empty()) {
            match fname {
                "encryptedData" | "publicData" | "nicknameData" | "data" => {
                    if let Ok(pt) = decrypt_cipher_blob(record_key, fname, bytes) {
                        if let Ok(parsed) = parse_nickname_bplist(&pt) {
                            if nick.first_name.is_none() {
                                nick.first_name = parsed.first_name;
                            }
                            if nick.last_name.is_none() {
                                nick.last_name = parsed.last_name;
                            }
                            if nick.avatar_bytes.is_none() {
                                nick.avatar_bytes = parsed.avatar_bytes;
                            }
                        }
                    }
                }
                "firstName" => {
                    if let Ok(pt) = decrypt_cipher_blob(record_key, "firstName", bytes) {
                        if let Ok(s) = std::str::from_utf8(&pt) {
                            let t = s.trim();
                            if !t.is_empty() {
                                nick.first_name = Some(t.to_owned());
                            }
                        }
                    }
                }
                "lastName" => {
                    if let Ok(pt) = decrypt_cipher_blob(record_key, "lastName", bytes) {
                        if let Ok(s) = std::str::from_utf8(&pt) {
                            let t = s.trim();
                            if !t.is_empty() {
                                nick.last_name = Some(t.to_owned());
                            }
                        }
                    }
                }
                "avatar" | "avatarData" => {
                    if let Ok(pt) = decrypt_cipher_blob(record_key, fname, bytes) {
                        if !pt.is_empty() && pt.len() <= MAX_AVATAR_BYTES {
                            nick.avatar_bytes = Some(pt);
                        }
                    } else if let Ok(v) = plist::from_bytes::<plist::Value>(bytes) {
                        if let Some(d) = v.as_dictionary() {
                            if let (Some(iv), Some(tag)) = (
                                d.get("i").or_else(|| d.get("IV")).and_then(plist::Value::as_data),
                                d.get("t").or_else(|| d.get("tag")).and_then(plist::Value::as_data),
                            ) {
                                avatar_iv_tag = Some((iv.to_vec(), tag.to_vec()));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(asset) = &val.asset_value {
            if fname.to_ascii_lowercase().contains("avatar") || avatar_asset_raw.is_none() {
                avatar_asset_raw = fetch_public_asset_bytes(asset);
            }
        }
    }

    if nick.avatar_bytes.is_none() {
        if let Some(raw_asset) = avatar_asset_raw {
            if let Some((iv, tag)) = avatar_iv_tag {
                if let Ok(pt) =
                    decrypt_nickname_field_with_key(record_key, "avatar", &iv, &raw_asset, &tag)
                {
                    nick.avatar_bytes = Some(pt);
                }
            } else if let Ok(pt) = decrypt_cipher_blob(record_key, "avatar", &raw_asset) {
                nick.avatar_bytes = Some(pt);
            } else if looks_like_image(&raw_asset) {
                nick.avatar_bytes = Some(raw_asset);
            }
        }
    }

    Ok(nick)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_hmac_aes_ctr_roundtrip_and_tamper_rejection() {
        let nk = [0x42u8; 16];
        let keys = derive_nickname_keys(&nk).unwrap();
        // Distinct keys from HKDF expansion
        assert_ne!(keys.key1, keys.key2);
        assert_ne!(keys.key2, keys.key3);
        assert_ne!(keys.key1, keys.key3);

        let iv = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C];
        let plaintext = b"Alice Appleseed - multi-block AES-CTR payload test 0123456789abcdef";
        let (ct, tag) = encrypt_nickname_field(&keys, "firstName", &iv, plaintext).unwrap();
        assert_ne!(ct.as_slice(), plaintext.as_slice());

        // Full 32-byte tag succeeds
        let pt = decrypt_nickname_field(&keys, "firstName", &iv, &ct, &tag).unwrap();
        assert_eq!(pt, plaintext);

        // Truncated 16-byte tag succeeds
        let pt16 = decrypt_nickname_field(&keys, "firstName", &iv, &ct, &tag[..16]).unwrap();
        assert_eq!(pt16, plaintext);

        // Wrong field_name is rejected
        assert!(decrypt_nickname_field(&keys, "lastName", &iv, &ct, &tag).is_err());

        // Tampered ciphertext is rejected
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(decrypt_nickname_field(&keys, "firstName", &iv, &bad_ct, &tag).is_err());

        // Tampered IV is rejected
        let mut bad_iv = iv;
        bad_iv[11] ^= 0x80;
        assert!(decrypt_nickname_field(&keys, "firstName", &bad_iv, &ct, &tag).is_err());

        // Tampered tag is rejected
        let mut bad_tag = tag;
        bad_tag[0] ^= 0xFF;
        assert!(decrypt_nickname_field(&keys, "firstName", &iv, &ct, &bad_tag).is_err());
    }

    #[test]
    fn nickname_bplist_and_cipher_blob_roundtrip() {
        let mut dict = plist::Dictionary::new();
        dict.insert("firstName".into(), plist::Value::String("Jane".into()));
        dict.insert("lastName".into(), plist::Value::String("Doe".into()));
        let fake_png = b"\x89PNG\r\n\x1a\nfake-avatar-bytes".to_vec();
        dict.insert("avatar".into(), plist::Value::Data(fake_png.clone()));
        let mut bplist_bytes = Vec::new();
        plist::to_writer_binary(&mut bplist_bytes, &plist::Value::Dictionary(dict)).unwrap();

        let nk = [0x99u8; 16];
        let keys = derive_nickname_keys(&nk).unwrap();
        let iv = [0xAAu8; 12];
        let (ct, tag) = encrypt_nickname_field(&keys, "publicData", &iv, &bplist_bytes).unwrap();

        let mut env = plist::Dictionary::new();
        env.insert("c".into(), plist::Value::Data(ct));
        env.insert("i".into(), plist::Value::Data(iv.to_vec()));
        env.insert("t".into(), plist::Value::Data(tag.to_vec()));
        let mut env_bytes = Vec::new();
        plist::to_writer_binary(&mut env_bytes, &plist::Value::Dictionary(env)).unwrap();

        let decrypted = decrypt_cipher_blob(&nk, "publicData", &env_bytes).unwrap();
        let nick = parse_nickname_bplist(&decrypted).unwrap();
        assert_eq!(nick.first_name.as_deref(), Some("Jane"));
        assert_eq!(nick.last_name.as_deref(), Some("Doe"));
        assert_eq!(nick.avatar_bytes.as_deref(), Some(fake_png.as_slice()));
    }
}
