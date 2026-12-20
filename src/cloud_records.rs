//! Generic PCS-protected CloudKit zone decryption. Same chain as Photos
//! (pcs_zone unwrap + pcs field decrypt) but container-agnostic: pulls every
//! record in a zone via record/sync and decrypts all encrypted fields.
//! Used for the Messages in iCloud container (com.apple.messages.cloud).
//!
//! # Purpose
//!
//! Given an unlocked PCS service private key, walk a whole zone and return
//! every record with its PCS-encrypted fields decrypted. This is the read
//! half of Messages in iCloud recovery.
//!
//! # Apple original
//!
//! Reimplements the read/decrypt side of what MessagesCloudSync.framework
//! (`IMDMessagesSyncCoordinator` -> `RecordZoneReader` ->
//! `RemoteRecord`/`MessageRecord`) does with CloudKit.framework, plus the
//! PCS unwrap that ProtectedCloudStorage performs on `protectionInfo`
//! blobs. Zone and record names on the wire are the ones
//! MessagesCloudSync declares (manatee zones, per-zone change tokens).
//!
//! # Protocol facts
//!
//! - Key chain: service private scalar -> `pcs_zone::unwrap_zone` on the
//!   zone `protectionInfo` (yields zone master key + zone EC private key)
//!   -> per-record `protectionInfo` unwrap, falling back to the zone's
//!   `recordProtectionInfo` template key, then the zone master key.
//!   Messages records carry no per-record protection info, so the zone
//!   template key is the normal path.
//! - Field AAD (live-capture-verified for the messages container): the
//!   6-byte PCS header is prepended by `pcs::decrypt`; the caller-supplied
//!   AAD is `"<zone>-<recordName>-<fieldName>"`.
//! - Records are paged with `record/sync` and its continuation token;
//!   `KC_MAX_RECORDS` caps the walk for large zones.
//! - See `docs/11-cloudkit-messages-and-pcs.md` for the full zone and PCS spec.

use crate::error::{IMessageError, Result};

/// An unencrypted CloudKit record field value preserved alongside decrypted
/// PCS fields.
#[derive(Clone, Debug, PartialEq)]
pub enum UnencryptedFieldValue {
    String(String),
    Bytes(Vec<u8>),
    Int64(i64),
    Double(f64),
    Other,
}

/// One zone record with its PCS-encrypted fields decrypted and its unencrypted
/// metadata fields preserved.
#[derive(Clone, Debug)]
pub struct DecryptedRecord {
    pub record_name: String,
    pub record_type: String,
    /// field name -> plaintext bytes (PCS framing already stripped)
    pub fields: Vec<(String, Vec<u8>)>,
    /// Unencrypted metadata fields (`is_encrypted != Some(true)`).
    pub unencrypted_fields: Vec<(String, UnencryptedFieldValue)>,
}

/// Result of an incremental `decrypt_zone_records_since` sync walk.
#[derive(Clone, Debug)]
pub struct ZoneSyncResult {
    pub records: Vec<DecryptedRecord>,
    /// Record names deleted (tombstones) during this sync delta.
    pub deleted_record_names: Vec<String>,
    /// Final server continuation token to persist for the next incremental sync.
    pub next_token: Option<Vec<u8>>,
}

/// Decrypt one CloudKit `Record` offline given its `zone_name`, `zone_master`,
/// `zone_ec_priv`, and optional zone-level `zone_record_key`. Preserves both
/// decrypted PCS fields and unencrypted fields.
pub fn decrypt_record_fields(
    record: &crate::cloudkit_proto::Record,
    zone_name: &str,
    zone_master: &[u8],
    zone_ec_priv: &[u8],
    zone_record_key: Option<&[u8]>,
) -> DecryptedRecord {
    let name = record
        .record_identifier
        .as_ref()
        .and_then(|ri| ri.value.as_ref())
        .and_then(|v| v.name.clone())
        .unwrap_or_default();
    let record_type = record
        .r#type
        .as_ref()
        .and_then(|t| t.name.clone())
        .unwrap_or_default();
    let record_key = record
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| crate::pcs_zone::unwrap_record(&der, zone_ec_priv).ok());
    let key: &[u8] = match (&record_key, zone_record_key) {
        (Some(k), _) => k,
        (None, Some(k)) => k,
        (None, None) => zone_master,
    };

    let mut fields = Vec::new();
    let mut unencrypted_fields = Vec::new();
    for field in &record.record_field {
        let field_name = field
            .identifier
            .as_ref()
            .and_then(|i| i.name.clone())
            .unwrap_or_default();
        let Some(value) = &field.value else { continue };
        if value.is_encrypted != Some(true) {
            let uv = if let Some(s) = &value.string_value {
                UnencryptedFieldValue::String(s.clone())
            } else if let Some(b) = &value.bytes_value {
                UnencryptedFieldValue::Bytes(b.clone())
            } else if let Some(i) = value.signed_value {
                UnencryptedFieldValue::Int64(i)
            } else if let Some(d) = value.double_value {
                UnencryptedFieldValue::Double(d)
            } else {
                UnencryptedFieldValue::Other
            };
            unencrypted_fields.push((field_name, uv));
            continue;
        }
        let Some(ct) = &value.bytes_value else { continue };
        let faad = format!("{}-{}-{}", zone_name, name, field_name);
        match crate::pcs::decrypt(key, ct, faad.as_bytes()) {
            Ok(pt) => fields.push((field_name, pt)),
            Err(e) => log::debug!("{} field {}: {}", name, field_name, e),
        }
    }
    DecryptedRecord {
        record_name: name,
        record_type,
        fields,
        unencrypted_fields,
    }
}

/// Build an encrypted CloudKit `Record` ready for `CloudKitClient::save_record`:
/// generates a 16-byte record master key, wraps it under `zone_ec_pub_x` via
/// `pcs_zone::wrap_record`, and encrypts every `(field_name, plaintext)` pair
/// with `pcs::encrypt` using `<zone>-<recordName>-<fieldName>` AAD.
pub fn encrypt_zone_record(
    zone_name: &str,
    owner_id: &str,
    record_name: &str,
    record_type: &str,
    zone_ec_pub_x: &[u8],
    encrypted_fields: &[(&str, &[u8])],
    unencrypted_strings: &[(&str, &str)],
) -> Result<crate::cloudkit_proto::Record> {
    use crate::cloudkit_proto as p;
    use rand::RngCore;
    let mut record_key = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut record_key);
    let protection_der = crate::pcs_zone::wrap_record(&record_key, zone_ec_pub_x)?;

    let mut record_field = Vec::with_capacity(encrypted_fields.len() + unencrypted_strings.len());
    for (fname, pt) in encrypted_fields {
        let faad = format!("{}-{}-{}", zone_name, record_name, fname);
        let ct = crate::pcs::encrypt(&record_key, pt, faad.as_bytes())?;
        record_field.push(p::record::Field {
            identifier: Some(p::record::field::Identifier {
                name: Some((*fname).to_string()),
            }),
            value: Some(p::record::field::Value {
                r#type: Some(p::record::field::value::Type::BytesType as i32),
                bytes_value: Some(ct),
                is_encrypted: Some(true),
                ..Default::default()
            }),
        });
    }
    for (fname, val) in unencrypted_strings {
        record_field.push(p::record::Field {
            identifier: Some(p::record::field::Identifier {
                name: Some((*fname).to_string()),
            }),
            value: Some(p::record::field::Value {
                r#type: Some(p::record::field::value::Type::StringType as i32),
                string_value: Some((*val).to_string()),
                is_encrypted: Some(false),
                ..Default::default()
            }),
        });
    }
    Ok(p::Record {
        record_identifier: Some(p::RecordIdentifier {
            value: Some(p::Identifier {
                name: Some(record_name.to_string()),
                r#type: Some(p::identifier::Type::Record as i32),
            }),
            zone_identifier: Some(p::RecordZoneIdentifier {
                value: Some(p::Identifier {
                    name: Some(zone_name.to_string()),
                    r#type: Some(p::identifier::Type::RecordZone as i32),
                }),
                owner_identifier: Some(p::Identifier {
                    name: Some(owner_id.to_string()),
                    r#type: Some(p::identifier::Type::User as i32),
                }),
                environment: None,
            }),
        }),
        r#type: Some(p::record::Type {
            name: Some(record_type.to_string()),
        }),
        record_field,
        protection_info: Some(p::ProtectionInfo {
            protection_info: Some(protection_der),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Pull every record in `zone_name` (record/sync with continuation) and
/// decrypt all PCS-encrypted fields with the zone/record unwrap chain.
pub fn decrypt_zone_records(
    ck: &crate::cloudkit::CloudKitClient,
    service_priv: &[u8],
    zone_name: &str,
    owner_id: &str,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
) -> Result<Vec<DecryptedRecord>> {
    Ok(decrypt_zone_records_since(ck, service_priv, zone_name, owner_id, None, anisette)?.records)
}

/// Incremental zone sync: resumes from `since_token` (or starts from scratch
/// when `None`), returning decrypted records, deleted record tombstones, and
/// the final server change token for persistence.
pub fn decrypt_zone_records_since(
    ck: &crate::cloudkit::CloudKitClient,
    service_priv: &[u8],
    zone_name: &str,
    owner_id: &str,
    since_token: Option<&[u8]>,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
) -> Result<ZoneSyncResult> {
    let zone = ck.fetch_zone(anisette, zone_name, owner_id)?;
    let zone_pi = zone
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| IMessageError::CloudKit(format!("zone {} has no protection info", zone_name)))?;
    let (zone_master, zone_ec_priv) = crate::pcs_zone::unwrap_zone(&zone_pi, service_priv)?;
    if std::env::var("KC_DEBUG_KEYS").is_ok() {
        log::debug!("zone {} master=<redacted> key_id={}", zone_name,
            hex::encode(crate::pcs::key_id(&zone_master)));
    }
    // messages records carry no per-record protection_info; the zone carries a
    // record_protection_info template instead (per-zone record key)
    let zone_record_key: Option<Vec<u8>> = zone
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| crate::pcs_zone::unwrap_record(&der, &zone_ec_priv).ok());
    if std::env::var("KC_DEBUG_KEYS").is_ok() {
        match &zone_record_key {
            Some(k) => log::debug!("zone {} record_key id={}", zone_name, hex::encode(crate::pcs::key_id(k))),
            None => log::debug!("zone {} record_key: NONE", zone_name),
        }
    }

    // page record/sync until no continuation token (KC_MAX_RECORDS caps the
    // walk for huge zones)
    let max_records: usize = std::env::var("KC_MAX_RECORDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);
    // Cap the page walk as well as the record count: a corrupt or huge
    // zone must not loop forever.
    const MAX_PAGES: usize = 10_000;
    let mut records = Vec::new();
    let mut deleted_record_names = Vec::new();
    let mut token: Option<Vec<u8>> = since_token.map(|t| t.to_vec());
    for _ in 0..MAX_PAGES {
        let page = ck.retrieve_changes(anisette, zone_name, owner_id, token.as_deref())?;
        for change in &page.changes {
            if let Some(rec) = &change.record {
                records.push(rec.clone());
            } else if !change.record_id.is_empty() && change.change_type != 0 {
                deleted_record_names.push(change.record_id.clone());
            }
        }
        if records.len() >= max_records {
            records.truncate(max_records);
            break;
        }
        let more_coming = match page.status {
            1 => true,
            2 => false,
            _ => !page.changes.is_empty(),
        };
        let unchanged = page.continuation_token.as_deref() == token.as_deref();
        if let Some(t) = page.continuation_token.filter(|t| !t.is_empty()) {
            token = Some(t);
        } else {
            break;
        }
        if !more_coming || unchanged {
            break;
        }
    }
    log::info!(
        "zone {}: {} records, {} tombstones via record/sync",
        zone_name,
        records.len(),
        deleted_record_names.len()
    );

    let out: Vec<DecryptedRecord> = records
        .iter()
        .map(|record| {
            decrypt_record_fields(
                record,
                zone_name,
                &zone_master,
                &zone_ec_priv,
                zone_record_key.as_deref(),
            )
        })
        .collect();
    Ok(ZoneSyncResult {
        records: out,
        deleted_record_names,
        next_token: token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_and_decrypt_zone_record_roundtrip() {
        let zone_priv = [0x44u8; 32];
        let zone_pub_x = crate::p256::public_x_from_scalar(&zone_priv);
        let zone_master = [0x99u8; 16];
        let rec = encrypt_zone_record(
            "Messages3",
            "_owner1",
            "MSG-REC-1",
            "MessageEncryptedV3",
            &zone_pub_x,
            &[("msgProto", b"hello-cloudkit")],
            &[("syncTag", "v3")],
        )
        .unwrap();
        let dec = decrypt_record_fields(&rec, "Messages3", &zone_master, &zone_priv, None);
        assert_eq!(dec.record_name, "MSG-REC-1");
        assert_eq!(dec.record_type, "MessageEncryptedV3");
        assert_eq!(dec.fields, vec![("msgProto".into(), b"hello-cloudkit".to_vec())]);
        assert_eq!(
            dec.unencrypted_fields,
            vec![("syncTag".into(), UnencryptedFieldValue::String("v3".into()))]
        );
    }
}
