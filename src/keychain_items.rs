//! CKKS encrypted Keychain item (`item` record) decryption and `encitem` entry
//! unwrapping.
//!
//! Each CKKS `item` record in CloudKit wraps a per-item 64-byte AES-256-SIV
//! key (`wrappedkey`, base64-encoded) under its parent class key (`classA` or
//! `classC`). The `data` field holds a 16-byte random IV followed by the
//! AES-256-SIV ciphertext of the ISO/IEC 7816-4 padded binary plist (`encver >= 2`).
//! The SIV associated data vector is `[iv, sorted_aad_field_values...]`, where
//! `"wrappedkey"` carries the parent class key UUID bytes.

use crate::error::{IMessageError, Result};
use crate::keychain::{SivKey, AES256_SIV_KEY_LEN, SIV_TAG_LEN};
use base64::Engine as _;
use std::collections::BTreeMap;

/// Block granularity used by CKKS v2 ISO/IEC 7816-4 plaintext padding.
pub const CKKS_PADDING_BLOCK_SIZE: usize = 20;
/// Length of the random IV prepended to CKKS v2 `data` fields.
pub const CKKS_ITEM_IV_LEN: usize = 16;

/// Parsed fields of an encrypted CKKS `item` CloudKit record.
///
/// Field names match the CloudKit `item` record schema used by `secd` / CKKS
/// and consumed by [`crate::pcs_sync`] and [`crate::ckks`].
#[derive(Clone, Debug)]
pub struct EncItem {
    /// CloudKit record UUID (`UUID` in SIV AAD).
    pub uuid: String,
    /// Generation counter (`gen`, 64-bit little-endian in SIV AAD).
    pub gen: i64,
    /// Optional PCS public key bytes (`pcspublickey` in SIV AAD when present).
    pub pcspublickey: Option<Vec<u8>>,
    /// Encrypted item payload (`iv(16) || siv_ciphertext` for `encver >= 2`).
    pub data: Vec<u8>,
    /// Optional PCS service identifier (`pcsservice`, LE i64 in SIV AAD).
    pub pcsservice: Option<i64>,
    /// Optional PCS public identity blob (`pcspublicidentity` in SIV AAD).
    pub pcspublicidentity: Option<Vec<u8>>,
    /// UUID of the parent `synckey` record (`classA` or `classC`); hashed into
    /// SIV AAD under the key `"wrappedkey"`.
    pub parent_key_id: String,
    /// Base64-encoded AES-256-SIV wrapped 64-byte per-item key.
    pub wrappedkey: String,
    /// CKKS item encryption version (`1` legacy, `2` padded + prepended IV).
    pub encver: i64,
    /// Additional authenticated non-server record fields (`name -> encoded bytes`).
    pub aad_fields: BTreeMap<String, Vec<u8>>,
}

impl EncItem {
    /// Assemble the complete lexicographically ordered SIV AAD map for this item.
    pub fn build_aad_map(&self) -> BTreeMap<String, Vec<u8>> {
        let mut aad = self.aad_fields.clone();
        aad.insert("UUID".to_string(), self.uuid.as_bytes().to_vec());
        aad.insert("encver".to_string(), self.encver.to_le_bytes().to_vec());
        aad.insert("gen".to_string(), self.gen.to_le_bytes().to_vec());
        aad.insert(
            "wrappedkey".to_string(),
            self.parent_key_id.as_bytes().to_vec(),
        );
        if let Some(ref pk) = self.pcspublickey {
            aad.insert("pcspublickey".to_string(), pk.clone());
        }
        if let Some(svc) = self.pcsservice {
            aad.insert("pcsservice".to_string(), svc.to_le_bytes().to_vec());
        }
        if let Some(ref pid) = self.pcspublicidentity {
            aad.insert("pcspublicidentity".to_string(), pid.clone());
        }
        aad
    }

    /// Unwrap the per-item key using `class_key` and decrypt the item's binary
    /// plist payload.
    pub fn decrypt(&self, class_key: &SivKey) -> Result<Vec<u8>> {
        let wrapped_bytes = base64::engine::general_purpose::STANDARD
            .decode(self.wrappedkey.trim())
            .map_err(|e| IMessageError::Crypto(format!("item wrappedkey base64: {e}")))?;
        let item_key_raw = class_key.decrypt(&wrapped_bytes)?;
        if item_key_raw.len() != AES256_SIV_KEY_LEN {
            return Err(IMessageError::Crypto(format!(
                "unwrapped item key has invalid length {} (expected 64)",
                item_key_raw.len()
            )));
        }
        let item_key = SivKey(item_key_raw);
        let aad_map = self.build_aad_map();

        if self.encver >= 2 {
            if self.data.len() < CKKS_ITEM_IV_LEN + SIV_TAG_LEN {
                return Err(IMessageError::Crypto(format!(
                    "CKKS v2 item data too short ({} bytes)",
                    self.data.len()
                )));
            }
            let iv = &self.data[..CKKS_ITEM_IV_LEN];
            let ct = &self.data[CKKS_ITEM_IV_LEN..];

            let mut headers: Vec<&[u8]> = Vec::with_capacity(1 + aad_map.len());
            headers.push(iv);
            for value in aad_map.values() {
                headers.push(value.as_slice());
            }

            let padded = item_key.decrypt_with_aad(&headers, ct)?;
            unpad_ckks_plaintext(&padded)
        } else {
            let mut headers: Vec<&[u8]> = Vec::with_capacity(aad_map.len());
            for value in aad_map.values() {
                headers.push(value.as_slice());
            }
            item_key.decrypt_with_aad(&headers, &self.data)
        }
    }

    /// Encrypt `plaintext` into a CKKS v2 `EncItem`, wrapping `item_key` under
    /// `class_key` and authenticating all metadata fields plus `iv`.
    pub fn encrypt_v2(
        &self,
        class_key: &SivKey,
        item_key: &SivKey,
        iv: &[u8; CKKS_ITEM_IV_LEN],
        plaintext: &[u8],
    ) -> Result<Self> {
        let wrapped = class_key.encrypt(item_key.as_bytes())?;
        let wrappedkey = base64::engine::general_purpose::STANDARD.encode(wrapped);
        let mut out = self.clone();
        out.encver = 2;
        out.wrappedkey = wrappedkey;

        let aad_map = out.build_aad_map();
        let mut headers: Vec<&[u8]> = Vec::with_capacity(1 + aad_map.len());
        headers.push(iv.as_slice());
        for value in aad_map.values() {
            headers.push(value.as_slice());
        }

        let padded = pad_ckks_plaintext(plaintext);
        let ct = item_key.encrypt_with_aad(&headers, &padded)?;
        let mut data = Vec::with_capacity(CKKS_ITEM_IV_LEN + ct.len());
        data.extend_from_slice(iv);
        data.extend_from_slice(&ct);
        out.data = data;
        Ok(out)
    }
}

/// Apply CKKS v2 ISO/IEC 7816-4 padding (20-byte blocks, minimum 40 bytes).
pub fn pad_ckks_plaintext(plaintext: &[u8]) -> Vec<u8> {
    let mut padded = Vec::with_capacity(plaintext.len() + CKKS_PADDING_BLOCK_SIZE);
    padded.extend_from_slice(plaintext);
    padded.push(0x80);
    let mut blocks = padded.len().div_ceil(CKKS_PADDING_BLOCK_SIZE);
    if blocks == 1 {
        blocks += 1;
    }
    padded.resize(blocks * CKKS_PADDING_BLOCK_SIZE, 0);
    padded
}

/// Strip CKKS v2 ISO/IEC 7816-4 padding (`0x80 0x00*`).
pub fn unpad_ckks_plaintext(padded: &[u8]) -> Result<Vec<u8>> {
    let mut end = padded.len();
    while end > 0 && padded[end - 1] == 0x00 {
        end -= 1;
    }
    if end == 0 || padded[end - 1] != 0x80 {
        return Err(IMessageError::Crypto(
            "invalid CKKS ISO 7816-4 padding delimiter".into(),
        ));
    }
    Ok(padded[..end - 1].to_vec())
}

/// Decrypt a Keychain entry dictionary if it contains an encrypted `encitem`
/// payload, or return the dictionary unchanged when `v_Data` is already
/// exposed at the top level.
///
/// Supports both:
/// - Plain decrypted CKKS item dictionaries (directly containing `v_Data`,
///   `labl`, `svce`, `agrp`, etc.).
/// - Nested Keychain entry envelopes carrying `encitem` (AES-256-SIV ciphertext
///   of a binary plist, optionally accompanied by a `wrappedkey` field).
pub fn decrypt_entry(entry: &plist::Dictionary, class_key: &SivKey) -> Result<plist::Dictionary> {
    let Some(encitem_bytes) = entry.get("encitem").and_then(|v| v.as_data()) else {
        return Ok(entry.clone());
    };

    let effective_key = if let Some(wrapped) = extract_wrapped_key(entry)? {
        let raw = class_key.decrypt(&wrapped)?;
        SivKey::new(raw)?
    } else {
        class_key.clone()
    };

    let plaintext = match effective_key.decrypt(encitem_bytes) {
        Ok(pt) => pt,
        Err(_) if encitem_bytes.len() >= CKKS_ITEM_IV_LEN + SIV_TAG_LEN => {
            // Fallback for IV-prefixed SIV blobs with ISO 7816-4 padding.
            let iv = &encitem_bytes[..CKKS_ITEM_IV_LEN];
            let ct = &encitem_bytes[CKKS_ITEM_IV_LEN..];
            let padded = effective_key.decrypt_with_aad(&[iv], ct)?;
            unpad_ckks_plaintext(&padded)?
        }
        Err(e) => return Err(e),
    };

    let inner_val = plist::from_bytes::<plist::Value>(&plaintext)
        .map_err(|e| IMessageError::Plist(format!("encitem inner bplist: {e}")))?;
    let inner_dict = inner_val
        .into_dictionary()
        .ok_or_else(|| IMessageError::Plist("encitem bplist root is not a dictionary".into()))?;

    let mut merged = entry.clone();
    merged.remove("encitem");
    for (k, v) in inner_dict {
        merged.insert(k, v);
    }
    Ok(merged)
}

fn extract_wrapped_key(entry: &plist::Dictionary) -> Result<Option<Vec<u8>>> {
    let Some(val) = entry.get("wrappedkey") else {
        return Ok(None);
    };
    if let Some(bytes) = val.as_data() {
        return Ok(Some(bytes.to_vec()));
    }
    if let Some(s) = val.as_string() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .map_err(|e| IMessageError::Crypto(format!("entry wrappedkey base64: {e}")))?;
        return Ok(Some(bytes));
    }
    Ok(None)
}

/// Extract the raw `v_Data` secret payload from a decrypted Keychain entry.
pub fn extract_v_data(entry: &plist::Dictionary) -> Option<&[u8]> {
    entry.get("v_Data").and_then(|v| v.as_data())
}

/// Extract the human-readable Keychain item label (`labl`).
pub fn item_label(entry: &plist::Dictionary) -> Option<&str> {
    entry.get("labl").and_then(|v| v.as_string())
}

/// Extract the Keychain service name (`svce`).
pub fn item_service(entry: &plist::Dictionary) -> Option<&str> {
    entry.get("svce").and_then(|v| v.as_string())
}

/// Extract the Keychain access group (`agrp`).
pub fn item_access_group(entry: &plist::Dictionary) -> Option<&str> {
    entry.get("agrp").and_then(|v| v.as_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_roundtrip_and_minimum_two_blocks() {
        let short = b"hi";
        let padded = pad_ckks_plaintext(short);
        assert_eq!(padded.len(), 40);
        assert_eq!(unpad_ckks_plaintext(&padded).unwrap(), short);

        let exact = vec![0x41u8; 20];
        let padded_exact = pad_ckks_plaintext(&exact);
        assert_eq!(padded_exact.len(), 40);
        assert_eq!(unpad_ckks_plaintext(&padded_exact).unwrap(), exact);

        assert!(unpad_ckks_plaintext(&[0x00; 20]).is_err());
        assert!(unpad_ckks_plaintext(&[0x01, 0x02, 0x00]).is_err());
    }

    #[test]
    fn enc_item_v2_encrypt_and_decrypt_roundtrip() {
        let class_c = SivKey::generate_256();
        let item_key = SivKey::generate_256();
        let iv = [0x19u8; 16];

        let mut dict = plist::Dictionary::new();
        dict.insert("labl".into(), plist::Value::String("PCS iMessage - 1".into()));
        dict.insert("v_Data".into(), plist::Value::Data(vec![0xDE, 0xAD, 0xBE, 0xEF]));
        let mut bplist = Vec::new();
        plist::to_writer_binary(&mut bplist, &plist::Value::Dictionary(dict.clone())).unwrap();

        let template = EncItem {
            uuid: "ITEM-1234".into(),
            gen: 3,
            pcspublickey: Some(vec![0x11; 32]),
            data: Vec::new(),
            pcsservice: Some(10),
            pcspublicidentity: Some(vec![0x22; 64]),
            parent_key_id: "CLASS-C-UUID".into(),
            wrappedkey: String::new(),
            encver: 2,
            aad_fields: BTreeMap::from([("customField".to_string(), b"val".to_vec())]),
        };

        let encrypted = template.encrypt_v2(&class_c, &item_key, &iv, &bplist).unwrap();
        let decrypted = encrypted.decrypt(&class_c).unwrap();
        assert_eq!(decrypted, bplist);

        // Wrong class key must fail.
        let wrong_class = SivKey::generate_256();
        assert!(encrypted.decrypt(&wrong_class).is_err());
    }

    #[test]
    fn decrypt_entry_handles_plaintext_and_nested_encitem() {
        let class_key = SivKey::generate_256();

        // Plain dictionary pass-through.
        let mut plain = plist::Dictionary::new();
        plain.insert("v_Data".into(), plist::Value::Data(b"secret".to_vec()));
        let out = decrypt_entry(&plain, &class_key).unwrap();
        assert_eq!(extract_v_data(&out), Some(&b"secret"[..]));

        // Nested encitem decryption.
        let mut inner = plist::Dictionary::new();
        inner.insert("v_Data".into(), plist::Value::Data(b"nested-secret".to_vec()));
        inner.insert("labl".into(), plist::Value::String("PCS Photos - 1".into()));
        let mut inner_bytes = Vec::new();
        plist::to_writer_binary(&mut inner_bytes, &plist::Value::Dictionary(inner)).unwrap();

        let encitem = class_key.encrypt(&inner_bytes).unwrap();
        let mut outer = plist::Dictionary::new();
        outer.insert("encitem".into(), plist::Value::Data(encitem));
        outer.insert(
            "agrp".into(),
            plist::Value::String("com.apple.ProtectedCloudStorage".into()),
        );

        let merged = decrypt_entry(&outer, &class_key).unwrap();
        assert_eq!(extract_v_data(&merged), Some(&b"nested-secret"[..]));
        assert_eq!(item_label(&merged), Some("PCS Photos - 1"));
        assert_eq!(
            item_access_group(&merged),
            Some("com.apple.ProtectedCloudStorage")
        );
        assert!(merged.get("encitem").is_none());
    }
}
