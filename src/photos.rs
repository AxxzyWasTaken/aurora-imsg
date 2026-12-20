//! iCloud Photos (`com.apple.photos.cloud`, `PrimarySync` zone) PCS metadata
//! decryption and Recently Deleted enumeration.
//!
//! Uses the same three-level Protected Cloud Storage unwrap chain as Messages in
//! iCloud (`service_priv` -> `pcs_zone::unwrap_zone` -> per-record
//! `pcs_zone::unwrap_record` -> `pcs::decrypt`), plus `CloudPhotoLibrary`
//! deletion/expungement classification (`isDeleted`, `isExpunged`, `trashedState`,
//! `trashedDate`, and CloudKit record tombstones).

use crate::cloud_records::{DecryptedRecord, UnencryptedFieldValue};
use crate::cloudkit::{CloudKitClient, RecordChangeEntry};
use crate::cloudkit_proto as ckdp;
use crate::error::{IMessageError, Result};

/// Default CloudKit private zone for iCloud Photo Library (`com.apple.photos.cloud`).
pub const PHOTOS_PRIMARY_ZONE: &str = "PrimarySync";

/// Maximum CloudKit change pages walked per sync call (safety bound).
const MAX_PAGES: usize = 10_000;

/// Summary of a deleted, trashed, expunged, or tombstone iCloud Photos record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedPhotoRecord {
    pub record_name: String,
    pub record_type: String,
    pub is_deleted: bool,
    pub is_expunged: bool,
    pub is_tombstone: bool,
}

/// Inspect a single CloudKit change entry from `PrimarySync` and return a
/// [`DeletedPhotoRecord`] if it represents a Recently Deleted, expunged, or
/// tombstone item.
pub fn classify_photo_change(change: &RecordChangeEntry) -> Option<DeletedPhotoRecord> {
    let Some(rec) = &change.record else {
        if !change.record_id.is_empty() && change.change_type != 0 {
            return Some(DeletedPhotoRecord {
                record_name: change.record_id.clone(),
                record_type: change.record_type.clone(),
                is_deleted: true,
                is_expunged: false,
                is_tombstone: true,
            });
        }
        return None;
    };

    let record_name = rec
        .record_identifier
        .as_ref()
        .and_then(|ri| ri.value.as_ref())
        .and_then(|v| v.name.clone())
        .unwrap_or_else(|| change.record_id.clone());
    let record_type = rec
        .r#type
        .as_ref()
        .and_then(|t| t.name.clone())
        .unwrap_or_else(|| change.record_type.clone());

    let mut is_deleted = false;
    let mut is_expunged = false;

    for field in &rec.record_field {
        let Some(fname) = field.identifier.as_ref().and_then(|i| i.name.as_deref()) else {
            continue;
        };
        let Some(val) = &field.value else { continue };
        match fname {
            "isDeleted" => {
                if val.signed_value.unwrap_or(0) != 0 {
                    is_deleted = true;
                }
            }
            "isExpunged" => {
                if val.signed_value.unwrap_or(0) != 0 {
                    is_expunged = true;
                }
            }
            "trashedState" => {
                if val.signed_value.unwrap_or(0) != 0 {
                    is_deleted = true;
                }
            }
            "trashedDate" => {
                if val.date_value.is_some() || val.signed_value.is_some() {
                    is_deleted = true;
                }
            }
            _ => {}
        }
    }

    if is_deleted || is_expunged {
        Some(DeletedPhotoRecord {
            record_name,
            record_type,
            is_deleted,
            is_expunged,
            is_tombstone: false,
        })
    } else {
        None
    }
}

/// Decrypt a single iCloud Photos CloudKit record offline given its zone keys.
///
/// Handles both `is_encrypted == Some(true)` and `Type::EncryptedBytesType` fields,
/// attempting the standard `<zone>-<recordName>-<fieldName>` AAD first and falling
/// back to `<fieldName>` if needed.
pub fn decrypt_photo_record(
    record: &ckdp::Record,
    zone_name: &str,
    zone_master: &[u8],
    zone_ec_priv: &[u8],
    zone_record_key: Option<&[u8]>,
) -> DecryptedRecord {
    let record_name = record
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

    let per_record_key = record
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.as_deref())
        .and_then(|der| crate::pcs_zone::unwrap_record(der, zone_ec_priv).ok());
    let key: &[u8] = match (&per_record_key, zone_record_key) {
        (Some(k), _) => k,
        (None, Some(k)) => k,
        (None, None) => zone_master,
    };

    let enc_type = ckdp::record::field::value::Type::EncryptedBytesType as i32;
    let mut fields = Vec::new();
    let mut unencrypted_fields = Vec::new();

    for field in &record.record_field {
        let field_name = field
            .identifier
            .as_ref()
            .and_then(|i| i.name.clone())
            .unwrap_or_default();
        let Some(value) = &field.value else { continue };
        let encrypted = value.is_encrypted == Some(true) || value.r#type == Some(enc_type);

        if !encrypted {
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
        let scoped_aad = format!("{zone_name}-{record_name}-{field_name}");
        match crate::pcs::decrypt(key, ct, scoped_aad.as_bytes())
            .or_else(|_| crate::pcs::decrypt(key, ct, field_name.as_bytes()))
        {
            Ok(pt) => fields.push((field_name, pt)),
            Err(e) => log::debug!("photos {record_name} field {field_name}: {e}"),
        }
    }

    DecryptedRecord {
        record_name,
        record_type,
        fields,
        unencrypted_fields,
    }
}

/// Walk `zone_name` (typically `PrimarySync`) in `com.apple.photos.cloud` and
/// enumerate all Recently Deleted, expunged, and tombstone photo records.
///
/// Returns `(deleted_records, final_continuation_token)`.
pub fn list_deleted_photos(
    ck: &CloudKitClient,
    zone_name: &str,
    owner_id: &str,
    since_token: Option<&[u8]>,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
) -> Result<(Vec<DeletedPhotoRecord>, Option<Vec<u8>>)> {
    let max_records: usize = std::env::var("KC_MAX_RECORDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);

    let mut deleted = Vec::new();
    let mut seen = 0usize;
    let mut token: Option<Vec<u8>> = since_token.map(|t| t.to_vec());

    for _ in 0..MAX_PAGES {
        let page = ck.retrieve_changes(anisette, zone_name, owner_id, token.as_deref())?;
        for change in &page.changes {
            seen += 1;
            if let Some(d) = classify_photo_change(change) {
                deleted.push(d);
            }
            if seen >= max_records {
                break;
            }
        }
        if seen >= max_records {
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

    Ok((deleted, token))
}

/// Walk `zone_name` (typically `PrimarySync`) in `com.apple.photos.cloud`,
/// unwrap the zone's PCS protection info under `service_priv`, and decrypt all
/// PCS-encrypted metadata fields across all records.
pub fn decrypt_photos_pcs_all(
    ck: &CloudKitClient,
    service_priv: &[u8],
    zone_name: &str,
    owner_id: &str,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
) -> Result<Vec<DecryptedRecord>> {
    let zone = ck.fetch_zone(anisette, zone_name, owner_id)?;
    let zone_pi = zone
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.as_deref())
        .ok_or_else(|| {
            IMessageError::CloudKit(format!("photos zone {zone_name} has no protectionInfo"))
        })?;
    let (zone_master, zone_ec_priv) = crate::pcs_zone::unwrap_zone(zone_pi, service_priv)?;
    let zone_record_key = zone
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.as_deref())
        .and_then(|der| crate::pcs_zone::unwrap_record(der, &zone_ec_priv).ok());

    let max_records: usize = std::env::var("KC_MAX_RECORDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);

    let mut records = Vec::new();
    let mut token: Option<Vec<u8>> = None;

    for _ in 0..MAX_PAGES {
        let page = ck.retrieve_changes(anisette, zone_name, owner_id, token.as_deref())?;
        for change in &page.changes {
            if let Some(rec) = &change.record {
                records.push(decrypt_photo_record(
                    rec,
                    zone_name,
                    &zone_master,
                    &zone_ec_priv,
                    zone_record_key.as_deref(),
                ));
                if records.len() >= max_records {
                    return Ok(records);
                }
            }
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

    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int_field(name: &str, v: i64) -> ckdp::record::Field {
        ckdp::record::Field {
            identifier: Some(ckdp::record::field::Identifier {
                name: Some(name.into()),
            }),
            value: Some(ckdp::record::field::Value {
                r#type: Some(ckdp::record::field::value::Type::Int64Type as i32),
                signed_value: Some(v),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn classify_deleted_expunged_and_tombstone_photos() {
        // Tombstone change (no record body)
        let tomb = RecordChangeEntry {
            record_id: "PHOTO-TOMB-1".into(),
            record_type: "CPLAsset".into(),
            etag: String::new(),
            change_type: 2,
            record: None,
        };
        assert_eq!(
            classify_photo_change(&tomb),
            Some(DeletedPhotoRecord {
                record_name: "PHOTO-TOMB-1".into(),
                record_type: "CPLAsset".into(),
                is_deleted: true,
                is_expunged: false,
                is_tombstone: true,
            })
        );

        // Active (non-deleted) photo record -> None
        let active_rec = ckdp::Record {
            record_identifier: Some(ckdp::RecordIdentifier {
                value: Some(ckdp::Identifier {
                    name: Some("PHOTO-LIVE-1".into()),
                    r#type: Some(ckdp::identifier::Type::Record as i32),
                }),
                zone_identifier: None,
            }),
            r#type: Some(ckdp::record::Type {
                name: Some("CPLAsset".into()),
            }),
            record_field: vec![int_field("isDeleted", 0), int_field("isExpunged", 0)],
            ..Default::default()
        };
        assert_eq!(
            classify_photo_change(&RecordChangeEntry {
                record_id: "PHOTO-LIVE-1".into(),
                record_type: "CPLAsset".into(),
                etag: "e1".into(),
                change_type: 1,
                record: Some(active_rec),
            }),
            None
        );

        // Recently Deleted + expunged record
        let trashed_rec = ckdp::Record {
            record_identifier: Some(ckdp::RecordIdentifier {
                value: Some(ckdp::Identifier {
                    name: Some("PHOTO-DEL-2".into()),
                    r#type: Some(ckdp::identifier::Type::Record as i32),
                }),
                zone_identifier: None,
            }),
            r#type: Some(ckdp::record::Type {
                name: Some("CPLAsset".into()),
            }),
            record_field: vec![int_field("trashedState", 1), int_field("isExpunged", 1)],
            ..Default::default()
        };
        assert_eq!(
            classify_photo_change(&RecordChangeEntry {
                record_id: "PHOTO-DEL-2".into(),
                record_type: "CPLAsset".into(),
                etag: "e2".into(),
                change_type: 1,
                record: Some(trashed_rec),
            }),
            Some(DeletedPhotoRecord {
                record_name: "PHOTO-DEL-2".into(),
                record_type: "CPLAsset".into(),
                is_deleted: true,
                is_expunged: true,
                is_tombstone: false,
            })
        );
    }

    #[test]
    fn decrypt_photo_record_unwraps_pcs_metadata() {
        let zone_priv = [0x61u8; 32];
        let zone_pub_x = crate::p256::public_x_from_scalar(&zone_priv);
        let zone_master = [0x62u8; 16];
        let rec_key = [0x63u8; 16];
        let pi_der = crate::pcs_zone::wrap_record(&rec_key, &zone_pub_x).unwrap();
        let ct = crate::pcs::encrypt(
            &rec_key,
            b"IMG_4021.HEIC",
            b"PrimarySync-ASSET-42-filenameEnc",
        )
        .unwrap();

        let rec = ckdp::Record {
            record_identifier: Some(ckdp::RecordIdentifier {
                value: Some(ckdp::Identifier {
                    name: Some("ASSET-42".into()),
                    r#type: Some(ckdp::identifier::Type::Record as i32),
                }),
                zone_identifier: None,
            }),
            r#type: Some(ckdp::record::Type {
                name: Some("CPLMaster".into()),
            }),
            protection_info: Some(ckdp::ProtectionInfo {
                protection_info: Some(pi_der),
                ..Default::default()
            }),
            record_field: vec![
                ckdp::record::Field {
                    identifier: Some(ckdp::record::field::Identifier {
                        name: Some("filenameEnc".into()),
                    }),
                    value: Some(ckdp::record::field::Value {
                        r#type: Some(
                            ckdp::record::field::value::Type::EncryptedBytesType as i32,
                        ),
                        bytes_value: Some(ct),
                        is_encrypted: Some(true),
                        ..Default::default()
                    }),
                },
                int_field("isDeleted", 0),
            ],
            ..Default::default()
        };

        let dec = decrypt_photo_record(&rec, PHOTOS_PRIMARY_ZONE, &zone_master, &zone_priv, None);
        assert_eq!(dec.record_name, "ASSET-42");
        assert_eq!(dec.record_type, "CPLMaster");
        assert_eq!(
            dec.fields,
            vec![("filenameEnc".into(), b"IMG_4021.HEIC".to_vec())]
        );
        assert_eq!(
            dec.unencrypted_fields,
            vec![("isDeleted".into(), UnencryptedFieldValue::Int64(0))]
        );
    }
}
