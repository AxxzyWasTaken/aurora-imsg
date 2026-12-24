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
use crate::store::{LocalStore, StoredAttachment, StoredMessage};
use std::collections::{HashMap, HashSet};

/// CloudKit zones storing Messages-in-iCloud chat metadata (`ChatRecord`).
pub const CHAT_MANATEE_ZONES: &[&str] = &["chatManateeZone", "chat1ManateeZone"];
/// CloudKit zone storing Messages-in-iCloud message records (`MessageRecord`).
pub const MESSAGE_MANATEE_ZONE: &str = "messageManateeZone";
/// CloudKit zone storing Messages-in-iCloud attachment metadata + MMCS assets (`attachment`).
pub const ATTACHMENT_MANATEE_ZONE: &str = "attachmentManateeZone";
/// CloudKit zone storing message updates (edits, unsends, tapbacks).
pub const MESSAGE_UPDATE_ZONE: &str = "messageUpdateZone";
/// Current CloudKit history enrichment version (balloons + attachmentManateeZone + tapbacks).
pub const CLOUD_ENRICHMENT_VERSION: u32 = 3;
/// Seconds between Unix epoch (1970-01-01) and Apple CoreData/Cocoa epoch (2001-01-01).
const APPLE_EPOCH_OFFSET_SECS: u64 = 978_307_200;
/// Maximum balloon payload size persisted per message in `store.json` (128 KiB).
const MAX_STORED_BALLOON_BYTES: usize = 128 * 1024;

/// An unencrypted CloudKit record field value preserved alongside decrypted
/// PCS fields.
#[derive(Clone, Debug, PartialEq)]
pub enum UnencryptedFieldValue {
    String(String),
    StringList(Vec<String>),
    Bytes(Vec<u8>),
    Int64(i64),
    Double(f64),
    Asset,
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
        if value.asset_value.is_some() || value.package_value.is_some() {
            unencrypted_fields.push((field_name, UnencryptedFieldValue::Asset));
            continue;
        }
        if value.is_encrypted != Some(true) {
            let uv = if let Some(s) = &value.string_value {
                UnencryptedFieldValue::String(s.clone())
            } else if !value.list_values.is_empty() {
                let items: Vec<String> = value
                    .list_values
                    .iter()
                    .filter_map(|lv| lv.string_value.clone())
                    .filter(|s| !s.trim().is_empty())
                    .collect();
                if !items.is_empty() {
                    UnencryptedFieldValue::StringList(items)
                } else {
                    UnencryptedFieldValue::Other
                }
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
        let page = ck.retrieve_changes_opts(
            anisette,
            zone_name,
            owner_id,
            token.as_deref(),
            500,
            None,
        )?;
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
            3 => false,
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

// ---------------------------------------------------------------------------
// Shared Messages-in-iCloud sync (`chatManateeZone` + `messageManateeZone`)
// ---------------------------------------------------------------------------

/// Result summary returned by [`sync_messages_from_icloud`].
#[derive(Clone, Debug, Default)]
pub struct MessagesCloudSyncSummary {
    pub synced_chats: usize,
    pub synced_messages: usize,
    pub new_messages: usize,
    pub touched_chat_ids: Vec<String>,
    pub messages: Vec<StoredMessage>,
}

/// Normalize a raw email or phone handle from CloudKit into a canonical IDS URI
/// (`mailto:` or `tel:`), preserving group chat IDs untouched.
pub fn normalize_cloud_handle(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.starts_with("mailto:") || s.starts_with("tel:") {
        return s.to_string();
    }
    if s.contains('@') {
        return format!("mailto:{}", s.to_ascii_lowercase());
    }
    if s.starts_with('+')
        || (s.len() >= 7
            && s.chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '-' | ' ' | '(' | ')')))
    {
        let digits: String = s
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect();
        if !digits.is_empty() {
            if digits.starts_with('+') {
                return format!("tel:{digits}");
            }
            return format!("tel:+{digits}");
        }
    }
    s.to_string()
}

/// Canonicalize a Messages-in-iCloud chat identifier (`iMessage;-;+1555...`,
/// `iMessage;+;chat12345`, raw handle, or group UUID) so `chatManateeZone` and
/// `messageManateeZone` converge on the same `LocalStore` conversation key.
pub fn canonical_cloud_chat_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((_, peer)) = trimmed.split_once(";-;") {
        return normalize_cloud_handle(peer);
    }
    if let Some((_, group_ident)) = trimmed.split_once(";+;") {
        return group_ident.trim().to_string();
    }
    normalize_cloud_handle(trimmed)
}

/// Convert an Apple CoreData/Cocoa timestamp (seconds or nanoseconds since
/// 2001-01-01) or Unix timestamp (s/ms/ns) into Unix epoch nanoseconds.
pub fn normalize_apple_timestamp_ns(ts: u64) -> u64 {
    if ts == 0 {
        return 0;
    }
    if ts < 1_200_000_000 {
        // Seconds since Apple epoch (2001-01-01 .. ~2039)
        ts.saturating_add(APPLE_EPOCH_OFFSET_SECS)
            .saturating_mul(1_000_000_000)
    } else if ts < 10_000_000_000 {
        // Unix seconds (2008 .. 2286)
        ts.saturating_mul(1_000_000_000)
    } else if ts < 10_000_000_000_000 {
        // Unix milliseconds
        ts.saturating_mul(1_000_000)
    } else if ts < 1_500_000_000_000_000_000 {
        // Nanoseconds since Apple epoch (2001-01-01 .. ~2048)
        ts.saturating_add(APPLE_EPOCH_OFFSET_SECS.saturating_mul(1_000_000_000))
    } else {
        ts
    }
}

fn unproto_string(v: &[u8]) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    if v[0] == 0x32 {
        let mut l: usize = 0;
        let mut sh = 0u32;
        let mut pos = 1;
        loop {
            let b = *v.get(pos)?;
            pos += 1;
            if sh >= usize::BITS {
                return None;
            }
            l |= ((b & 0x7f) as usize) << sh;
            sh += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        if l == 0 {
            return None;
        }
        if pos.checked_add(l)? <= v.len() {
            if let Ok(s) = String::from_utf8(v[pos..pos + l].to_vec()) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        return None;
    }
    if v.iter().any(|&b| b == 0) {
        return None;
    }
    let s = std::str::from_utf8(v).ok()?.trim();
    if s.is_empty() || s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return None;
    }
    Some(s.to_string())
}

fn unproto_varint(data: &[u8]) -> Option<u64> {
    if data.len() < 2 || !matches!(data[0], 0x18 | 0x20) {
        return None;
    }
    let mut v: u64 = 0;
    let mut sh = 0u32;
    for &b in &data[1..] {
        if sh >= 64 {
            return None;
        }
        v |= ((b & 0x7f) as u64) << sh;
        sh += 7;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn unproto_time(data: &[u8]) -> Option<u64> {
    unproto_varint(data)
}

fn combined_record_fields(rec: &DecryptedRecord) -> Vec<(String, Vec<u8>)> {
    let mut all = rec.fields.clone();
    for (k, v) in &rec.unencrypted_fields {
        match v {
            UnencryptedFieldValue::String(s) => all.push((k.clone(), s.as_bytes().to_vec())),
            UnencryptedFieldValue::StringList(list) => {
                all.push((k.clone(), list.join(",").into_bytes()));
            }
            UnencryptedFieldValue::Bytes(b) => all.push((k.clone(), b.clone())),
            _ => {}
        }
    }
    all
}

/// Project one decrypted `chatManateeZone` / `chat1ManateeZone` record into
/// [`LocalStore`], updating display names, participants, group IDs, and
/// `chat_id_aliases` so subsequent `messageManateeZone` records map into the
/// exact same conversation.
pub fn project_chat_record_into_store(
    rec: &DecryptedRecord,
    store: &mut LocalStore,
    chat_id_aliases: &mut HashMap<String, String>,
) -> Option<String> {
    let all_fields = combined_record_fields(rec);
    let parsed = crate::msgtext::decode_chat_record(&rec.record_name, &all_fields).ok()?;

    let is_group_guid = parsed
        .guid
        .as_deref()
        .is_some_and(|g| g.contains(";+;"));
    let raw_primary = if is_group_guid {
        parsed
            .group_id
            .as_deref()
            .or(parsed.chat_identifier.as_deref())
            .or(parsed.guid.as_deref())
            .unwrap_or(&rec.record_name)
    } else {
        parsed
            .chat_identifier
            .as_deref()
            .or(parsed.guid.as_deref())
            .or(parsed.group_id.as_deref())
            .unwrap_or(&rec.record_name)
    };
    let canonical_id = canonical_cloud_chat_id(raw_primary);
    if canonical_id.is_empty() {
        return None;
    }

    let mut participants: Vec<String> = parsed
        .participants
        .iter()
        .map(|p| normalize_cloud_handle(p))
        .filter(|p| !p.is_empty())
        .collect();
    if !is_group_guid && participants.is_empty() && (canonical_id.starts_with("mailto:") || canonical_id.starts_with("tel:")) {
        participants.push(canonical_id.clone());
    }

    // Record all alias keys (`record_name`, `guid`, `chat_identifier`, `group_id`)
    // pointing to `canonical_id` so message records referencing any form unify cleanly.
    for alias in [
        Some(rec.record_name.as_str()),
        parsed.guid.as_deref(),
        parsed.chat_identifier.as_deref(),
        parsed.group_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = alias.trim();
        if !trimmed.is_empty() {
            chat_id_aliases.insert(trimmed.to_string(), canonical_id.clone());
            let canon_alias = canonical_cloud_chat_id(trimmed);
            if !canon_alias.is_empty() {
                chat_id_aliases.insert(canon_alias, canonical_id.clone());
            }
        }
    }

    store.upsert_conversation_metadata(
        &canonical_id,
        parsed.display_name,
        &participants,
        parsed.group_id.as_deref(),
    );
    Some(canonical_id)
}

/// Project one decrypted `attachmentManateeZone` record into [`LocalStore`]'s
/// attachment metadata index so message records referencing its `aguid` resolve
/// filename, MIME type, size, and `cloudkit:attachmentManateeZone:<record_name>`.
pub fn project_attachment_record_into_store(
    rec: &DecryptedRecord,
    store: &mut LocalStore,
) -> Option<StoredAttachment> {
    let all_fields = combined_record_fields(rec);
    let parsed = crate::msgtext::decode_attachment_record(&rec.record_name, &all_fields).ok()?;
    let guid = parsed
        .guid
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| rec.record_name.clone());
    let has_asset = rec
        .unencrypted_fields
        .iter()
        .any(|(_, v)| matches!(v, UnencryptedFieldValue::Asset));
    let att = StoredAttachment {
        guid,
        filename: parsed.filename.or(parsed.transfer_name),
        mime_type: parsed.mime_type,
        uti: parsed.uti,
        mmcs_url: Some(format!("cloudkit:{ATTACHMENT_MANATEE_ZONE}:{}", rec.record_name)),
        mmcs_owner: None,
        size: parsed.total_bytes,
        local_path: None,
        mmcs_signature_hex: None,
        decryption_key_hex: None,
        has_cloud_asset: Some(has_asset),
    };
    store.upsert_cloud_attachment(att.clone());
    Some(att)
}

fn cloud_tapback_label_and_removed(assoc_type: u32) -> Option<(&'static str, bool)> {
    match assoc_type {
        2000 => Some(("love", false)),
        2001 => Some(("like", false)),
        2002 => Some(("dislike", false)),
        2003 => Some(("laugh", false)),
        2004 => Some(("emphasis", false)),
        2005 => Some(("question", false)),
        2006 => Some(("emoji", false)),
        3000 => Some(("love", true)),
        3001 => Some(("like", true)),
        3002 => Some(("dislike", true)),
        3003 => Some(("laugh", true)),
        3004 => Some(("emphasis", true)),
        3005 => Some(("question", true)),
        3006 => Some(("emoji", true)),
        _ => None,
    }
}

/// Project one decrypted `messageManateeZone` record into [`LocalStore`],
/// preserving message text, sender, normalized Unix timestamp, reply GUID,
/// `is_from_me`, tapbacks, balloons (`URLBalloonProvider`), and attachment metadata.
pub fn project_message_record_into_store(
    rec: &DecryptedRecord,
    store: &mut LocalStore,
    chat_id_aliases: &HashMap<String, String>,
    self_handle: Option<&str>,
) -> Option<(StoredMessage, bool)> {
    let all_fields = combined_record_fields(rec);
    let mut text: Option<String> = None;
    let mut chat_raw: Option<String> = None;
    let mut sender_raw: Option<String> = None;
    let mut dc_id_raw: Option<String> = None;
    let mut guid: Option<String> = None;
    let mut time_ns: Option<u64> = None;
    let mut date_delivered_ns: Option<u64> = None;
    let mut date_read_ns: Option<u64> = None;
    let mut reply_to_guid: Option<String> = None;
    let mut flags: Option<u64> = None;
    let mut attachments: Vec<StoredAttachment> = Vec::new();

    for (fname, pt) in &all_fields {
        match fname.as_str() {
            "msgProto" => {
                if let Ok(Some(t)) = crate::msgtext::msgproto_text(pt) {
                    text = Some(t);
                }
            }
            "chatID" | "chatGuid" | "chatGUID" => {
                if chat_raw.is_none() {
                    chat_raw = unproto_string(pt);
                }
            }
            "sender" => {
                sender_raw = unproto_string(pt);
            }
            "dcId" => {
                dc_id_raw = unproto_string(pt);
            }
            "flags" => {
                if let Some(f) = unproto_varint(pt) {
                    flags = Some(f);
                }
            }
            "guid" => {
                guid = unproto_string(pt);
            }
            "replyToGuid" | "threadOriginatorGuid" | "reply_to_guid" => {
                if reply_to_guid.is_none() {
                    reply_to_guid = unproto_string(pt);
                }
            }
            "time" => {
                if let Some(t) = unproto_time(pt) {
                    time_ns = Some(t);
                }
            }
            "attachments" | "attachmentGuids" | "cm" => {
                if let Ok(att) = crate::msgtext::decode_attachment_record(&rec.record_name, &[(fname.clone(), pt.clone())]) {
                    if let Some(aguid) = att.guid {
                        attachments.push(StoredAttachment {
                            guid: aguid,
                            filename: att.filename.or(att.transfer_name),
                            mime_type: att.mime_type,
                            uti: att.uti,
                            ..Default::default()
                        });
                    }
                } else if let Ok(val) = plist::from_bytes::<plist::Value>(pt) {
                    if let Some(arr) = val.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_string() {
                                if !s.trim().is_empty() {
                                    attachments.push(StoredAttachment {
                                        guid: s.trim().to_string(),
                                        ..Default::default()
                                    });
                                }
                            } else if let Some(d) = item.as_dictionary() {
                                if let Some(g) = d
                                    .get("guid")
                                    .or_else(|| d.get("g"))
                                    .and_then(plist::Value::as_string)
                                {
                                    attachments.push(StoredAttachment {
                                        guid: g.to_string(),
                                        filename: d
                                            .get("filename")
                                            .or_else(|| d.get("f"))
                                            .or_else(|| d.get("transferName"))
                                            .and_then(plist::Value::as_string)
                                            .map(str::to_owned),
                                        mime_type: d
                                            .get("mimeType")
                                            .or_else(|| d.get("m"))
                                            .and_then(plist::Value::as_string)
                                            .map(str::to_owned),
                                        uti: d
                                            .get("uti")
                                            .or_else(|| d.get("u"))
                                            .and_then(plist::Value::as_string)
                                            .map(str::to_owned),
                                        size: d
                                            .get("size")
                                            .and_then(plist::Value::as_unsigned_integer),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut balloon_bundle_id: Option<String> = None;
    let mut balloon_payload: Option<Vec<u8>> = None;
    let mut assoc_type: Option<u32> = None;
    let mut assoc_guid: Option<String> = None;
    let mut assoc_emoji: Option<String> = None;
    if let Ok(parsed) = crate::msgtext::decode_message_v3_record(&rec.record_name, &all_fields) {
        if text.is_none() {
            text = parsed.text;
        }
        if guid.is_none() {
            guid = parsed.guid;
        }
        if sender_raw.is_none() {
            sender_raw = parsed.sender;
        }
        if chat_raw.is_none() {
            chat_raw = parsed.chat_guid;
        }
        if time_ns.is_none() {
            time_ns = parsed.timestamp;
        }
        if reply_to_guid.is_none() {
            reply_to_guid = parsed.reply_to_guid;
        }
        if flags.is_none() {
            flags = parsed.flags;
        }
        if date_delivered_ns.is_none() {
            date_delivered_ns = parsed.date_delivered;
        }
        if date_read_ns.is_none() {
            date_read_ns = parsed.date_read;
        }
        balloon_bundle_id = parsed.balloon_bundle_id;
        balloon_payload = parsed.balloon_payload;
        assoc_type = parsed.associated_message_type;
        assoc_guid = parsed.associated_message_guid;
        assoc_emoji = parsed.associated_message_emoji;
        for aguid in parsed.attachment_guids {
            if !attachments
                .iter()
                .any(|a| a.guid.eq_ignore_ascii_case(&aguid))
            {
                if let Some(indexed) = store.lookup_cloud_attachment(&aguid).cloned() {
                    let mut linked = indexed;
                    linked.guid = aguid;
                    attachments.push(linked);
                } else {
                    attachments.push(StoredAttachment {
                        guid: aguid,
                        ..Default::default()
                    });
                }
            }
        }
    }

    // Enrich any attachments parsed from `cm` / `attachments` fields too,
    // upgrading `has_cloud_asset` and `mmcs_url` when iCloud quota-recovery uploaded assets.
    for att in &mut attachments {
        if att.mmcs_url.is_none() || att.has_cloud_asset != Some(true) {
            if let Some(indexed) = store.lookup_cloud_attachment(&att.guid) {
                let upgrading =
                    att.has_cloud_asset != Some(true) && indexed.has_cloud_asset == Some(true);
                if att.filename.is_none() || (upgrading && indexed.filename.is_some()) {
                    att.filename = indexed.filename.clone();
                }
                if att.mime_type.is_none() || (upgrading && indexed.mime_type.is_some()) {
                    att.mime_type = indexed.mime_type.clone();
                }
                if att.uti.is_none() || (upgrading && indexed.uti.is_some()) {
                    att.uti = indexed.uti.clone();
                }
                if att.size.is_none()
                    || (indexed.size.is_some_and(|s| s > 0)
                        && (att.size == Some(0) || upgrading))
                {
                    att.size = indexed.size;
                }
                if (att.has_cloud_asset.is_none() && indexed.has_cloud_asset.is_some())
                    || upgrading
                {
                    att.has_cloud_asset = indexed.has_cloud_asset;
                }
                if att.mmcs_url.is_none() || (upgrading && indexed.mmcs_url.is_some()) {
                    att.mmcs_url = indexed.mmcs_url.clone();
                }
            }
        }
    }

    if text.is_none()
        && chat_raw.is_none()
        && attachments.is_empty()
        && balloon_bundle_id.is_none()
        && assoc_type.is_none()
    {
        return None;
    }

    let self_norm = self_handle.map(normalize_cloud_handle);
    let dc_id_norm = dc_id_raw
        .as_deref()
        .map(normalize_cloud_handle)
        .filter(|s| !s.is_empty());
    let parsed_sender = sender_raw
        .as_deref()
        .map(normalize_cloud_handle)
        .filter(|s| !s.is_empty());

    // Apple MessageEncryptedV3 sets bit 0x04 (`is_from_me`) in `flags` and encodes
    // `sender` as empty `[0x32, 0x00]` on outgoing messages while putting our own
    // handle in `dcId`.
    let is_from_me_flag = flags.is_some_and(|f| (f & 0x04) != 0);
    let is_from_me = is_from_me_flag
        || (parsed_sender.is_none() && dc_id_norm.is_some())
        || self_norm
            .as_deref()
            .zip(parsed_sender.as_deref())
            .is_some_and(|(me, s)| s.eq_ignore_ascii_case(me));

    let sender = if is_from_me {
        self_norm
            .clone()
            .or(dc_id_norm.clone())
            .or(parsed_sender)
            .unwrap_or_default()
    } else {
        parsed_sender.unwrap_or_default()
    };

    let resolved_chat = chat_raw
        .as_deref()
        .and_then(|raw| {
            let trimmed = raw.trim();
            chat_id_aliases
                .get(trimmed)
                .cloned()
                .or_else(|| {
                    let canon = canonical_cloud_chat_id(trimmed);
                    chat_id_aliases.get(&canon).cloned().or(Some(canon))
                })
        })
        .filter(|s| !s.is_empty())
        .or_else(|| (!is_from_me && !sender.is_empty()).then(|| sender.clone()))
        .unwrap_or_else(|| "unknown".into());

    let msg_guid = guid
        .unwrap_or_else(|| rec.record_name.clone())
        .to_uppercase();
    let normalized_ts = time_ns.map(normalize_apple_timestamp_ns);

    // If this CloudKit record is a Tapback (`associated_message_type` 2000..=2006 / 3000..=3006),
    // fold it onto its target message instead of showing a duplicate "Loved \"...\"" bubble.
    if let (Some(at), Some(ag)) = (assoc_type, assoc_guid.as_deref()) {
        if let Some((base_label, removed)) = cloud_tapback_label_and_removed(at) {
            let target_guid = crate::msgtext::strip_associated_guid_prefix(ag);
            if !target_guid.is_empty() {
                let reactor = if sender.is_empty() {
                    resolved_chat.as_str()
                } else {
                    sender.as_str()
                };
                let emoji_fallback = assoc_emoji
                    .as_deref()
                    .map(str::to_owned)
                    .or_else(|| {
                        text.as_deref()
                            .and_then(crate::msgtext::extract_tapback_emoji_from_text)
                    });
                let label_owned: String;
                let label = if matches!(at, 2006 | 3006) {
                    if let Some(emoji) = emoji_fallback.as_deref().filter(|s| !s.is_empty()) {
                        label_owned = format!("Emoji(\"{emoji}\")");
                        label_owned.as_str()
                    } else {
                        base_label
                    }
                } else {
                    base_label
                };
                store.apply_cloud_tapback(
                    &msg_guid,
                    target_guid,
                    reactor,
                    label,
                    removed,
                    normalized_ts,
                );
                return None;
            }
        }
    }

    // Strip U+FFFC attachment object-replacement glyphs when attachments are present.
    if !attachments.is_empty() {
        if let Some(ref t) = text {
            let cleaned = t.replace('\u{fffc}', "");
            let trimmed = cleaned.trim();
            text = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
    }

    let delivered_by = if is_from_me && date_delivered_ns.is_some() {
        vec![resolved_chat.clone()]
    } else {
        Vec::new()
    };
    let read_by = if is_from_me && date_read_ns.is_some() {
        vec![resolved_chat.clone()]
    } else {
        Vec::new()
    };

    let balloon_payload_b64 = balloon_payload
        .filter(|b| !b.is_empty() && b.len() <= MAX_STORED_BALLOON_BYTES)
        .map(|b| base64::engine::Engine::encode(&base64::engine::general_purpose::STANDARD, b));

    let stored = StoredMessage {
        guid: msg_guid,
        chat_id: resolved_chat,
        sender,
        text,
        timestamp_ns: normalized_ts,
        is_from_me,
        reply_to_guid,
        attachments,
        delivered_by,
        read_by,
        balloon_bundle_id,
        balloon_payload_b64,
        ..Default::default()
    };

    let is_new = store.merge_cloud_message(stored.clone());
    Some((stored, is_new))
}

/// Sync `attachmentManateeZone` records into `store`'s CloudKit attachment index.
/// When `newest_first_pages` is `Some(n)`, fetches the newest `n` pages (500/page)
/// without overwriting the incremental continuation token; otherwise performs a full
/// incremental sync and persists the continuation token.
pub fn sync_attachments_from_icloud<F>(
    ck: &crate::cloudkit::CloudKitClient,
    pcs_key_bytes: &[u8],
    store: &mut LocalStore,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
    newest_first_pages: Option<usize>,
    mut on_progress: F,
) -> Result<usize>
where
    F: FnMut(usize, &str),
{
    let (_pubx, svc_priv) = crate::pcs_zone::parse_pcs_private_key(pcs_key_bytes)?;
    let owner = ck.owner_id();
    let att_zone = ck.fetch_zone(anisette, ATTACHMENT_MANATEE_ZONE, &owner)?;
    let zone_pi = att_zone
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| {
            IMessageError::CloudKit("attachmentManateeZone has no protection info".into())
        })?;
    let (zone_master, zone_ec_priv) = crate::pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let zone_record_key: Option<Vec<u8>> = att_zone
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| crate::pcs_zone::unwrap_record(&der, &zone_ec_priv).ok());

    let (max_pages, newest_first, persist_token) = match newest_first_pages {
        Some(n) => (n, Some(true), false),
        None => (2_000, None, true),
    };
    let mut token = if persist_token {
        store.sync_token(ATTACHMENT_MANATEE_ZONE)
    } else {
        None
    };
    let mut indexed = 0usize;

    for _ in 0..max_pages {
        let page = ck.retrieve_changes_opts(
            anisette,
            ATTACHMENT_MANATEE_ZONE,
            &owner,
            token.as_deref(),
            500,
            newest_first,
        )?;
        let more_coming = match page.status {
            1 => true,
            3 => false,
            _ => !page.changes.is_empty(),
        };
        for change in &page.changes {
            let Some(rec) = &change.record else { continue };
            let decrypted = decrypt_record_fields(
                rec,
                ATTACHMENT_MANATEE_ZONE,
                &zone_master,
                &zone_ec_priv,
                zone_record_key.as_deref(),
            );
            if project_attachment_record_into_store(&decrypted, store).is_some() {
                indexed += 1;
            }
        }
        let unchanged = page.continuation_token.as_deref() == token.as_deref();
        if let Some(t) = page.continuation_token.filter(|t| !t.is_empty()) {
            if persist_token {
                store.set_sync_token(ATTACHMENT_MANATEE_ZONE, &t);
            }
            token = Some(t);
        } else {
            break;
        }
        on_progress(indexed, &format!("Indexed {indexed} iCloud photo/attachment(s)..."));
        if !more_coming || unchanged {
            break;
        }
    }
    store.link_all_cloud_attachments();
    Ok(indexed)
}

/// Apply one decrypted `messageUpdateZone` record (historical edit or unsend)
/// into [`LocalStore`]. Returns `true` if a stored message was updated.
pub fn project_message_update_record_into_store(
    rec: &DecryptedRecord,
    store: &mut LocalStore,
) -> bool {
    let all_fields = combined_record_fields(rec);
    let Ok(parsed) = crate::msgtext::decode_message_update_record(&rec.record_name, &all_fields)
    else {
        return false;
    };
    let Some(target_guid) = parsed.message_guid.as_deref() else {
        return false;
    };
    if parsed.is_retract {
        return store.apply_cloud_unsend(target_guid);
    }
    if let Some(new_text) = parsed.edited_text.as_deref() {
        let ts = parsed.timestamp_ns.map(normalize_apple_timestamp_ns);
        return store.apply_cloud_edit(target_guid, new_text, parsed.part_index, ts);
    }
    false
}

/// Best-effort sync of `messageUpdateZone` to apply historical message edits and
/// unsends onto [`LocalStore`]. Never fails overall sync if the zone is empty or
/// unavailable.
pub fn sync_message_updates_from_icloud(
    ck: &crate::cloudkit::CloudKitClient,
    pcs_key_bytes: &[u8],
    store: &mut LocalStore,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
    max_pages: Option<usize>,
) -> Result<usize> {
    let (_pubx, svc_priv) = crate::pcs_zone::parse_pcs_private_key(pcs_key_bytes)?;
    let owner = ck.owner_id();
    let upd_zone = ck.fetch_zone(anisette, MESSAGE_UPDATE_ZONE, &owner)?;
    let zone_pi = upd_zone
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| {
            IMessageError::CloudKit("messageUpdateZone has no protection info".into())
        })?;
    let (zone_master, zone_ec_priv) = crate::pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let zone_record_key: Option<Vec<u8>> = upd_zone
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| crate::pcs_zone::unwrap_record(&der, &zone_ec_priv).ok());

    let (pages_limit, newest_first, persist_token) = match max_pages {
        Some(n) => (n, Some(true), false),
        None => (500, None, true),
    };
    let mut token = if persist_token {
        store.sync_token(MESSAGE_UPDATE_ZONE)
    } else {
        None
    };
    let mut applied = 0usize;
    for _ in 0..pages_limit {
        let page = ck.retrieve_changes_opts(
            anisette,
            MESSAGE_UPDATE_ZONE,
            &owner,
            token.as_deref(),
            500,
            newest_first,
        )?;
        let more_coming = match page.status {
            1 => true,
            3 => false,
            _ => !page.changes.is_empty(),
        };
        for change in &page.changes {
            let Some(rec) = &change.record else { continue };
            let decrypted = decrypt_record_fields(
                rec,
                MESSAGE_UPDATE_ZONE,
                &zone_master,
                &zone_ec_priv,
                zone_record_key.as_deref(),
            );
            if project_message_update_record_into_store(&decrypted, store) {
                applied += 1;
            }
        }
        let unchanged = page.continuation_token.as_deref() == token.as_deref();
        if let Some(t) = page.continuation_token.filter(|t| !t.is_empty()) {
            if persist_token {
                store.set_sync_token(MESSAGE_UPDATE_ZONE, &t);
            }
            token = Some(t);
        } else {
            break;
        }
        if !more_coming || unchanged {
            break;
        }
    }
    Ok(applied)
}

/// Fast macOS-Messages-style newest-first sync (~4-6 seconds): pulls the newest
/// `attachmentManateeZone` records and newest `messageManateeZone` pages FIRST so
/// recent chats, blue outgoing bubbles, inline photos, links, and tapbacks appear
/// immediately without waiting for older history backfill.
pub fn sync_recent_messages_fast<F>(
    ck: &crate::cloudkit::CloudKitClient,
    pcs_key_bytes: &[u8],
    store: &mut LocalStore,
    self_handle: Option<&str>,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
    max_msg_pages: usize,
    max_att_pages: usize,
    mut on_progress: F,
) -> Result<MessagesCloudSyncSummary>
where
    F: FnMut(usize, bool, &str),
{
    let (_pubx, svc_priv) = crate::pcs_zone::parse_pcs_private_key(pcs_key_bytes)?;
    let owner = ck.owner_id();
    let mut summary = MessagesCloudSyncSummary::default();
    let mut touched_set: HashSet<String> = HashSet::new();
    let chat_id_aliases: HashMap<String, String> = HashMap::new();

    // 1. Index newest attachments FIRST so messages resolve photos immediately.
    on_progress(0, true, "Indexing recent iCloud photos & attachments...");
    let _ = sync_attachments_from_icloud(
        ck,
        pcs_key_bytes,
        store,
        anisette,
        Some(max_att_pages),
        |n, status| on_progress(n, true, status),
    );

    // 2. Pull newest `messageManateeZone` pages (`newest_first = Some(true)`).
    let msg_zone = ck.fetch_zone(anisette, MESSAGE_MANATEE_ZONE, &owner)?;
    let zone_pi = msg_zone
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| {
            IMessageError::CloudKit("messageManateeZone has no protection info".into())
        })?;
    let (zone_master, zone_ec_priv) = crate::pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let zone_record_key: Option<Vec<u8>> = msg_zone
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| crate::pcs_zone::unwrap_record(&der, &zone_ec_priv).ok());

    let mut token: Option<Vec<u8>> = None;
    for _ in 0..max_msg_pages {
        let page = ck.retrieve_changes_opts(
            anisette,
            MESSAGE_MANATEE_ZONE,
            &owner,
            token.as_deref(),
            500,
            Some(true),
        )?;
        let more_coming = match page.status {
            1 => true,
            3 => false,
            _ => !page.changes.is_empty(),
        };
        for change in &page.changes {
            let Some(rec) = &change.record else { continue };
            let decrypted = decrypt_record_fields(
                rec,
                MESSAGE_MANATEE_ZONE,
                &zone_master,
                &zone_ec_priv,
                zone_record_key.as_deref(),
            );
            if let Some((stored, is_new)) = project_message_record_into_store(
                &decrypted,
                store,
                &chat_id_aliases,
                self_handle,
            ) {
                touched_set.insert(stored.chat_id.clone());
                summary.synced_messages += 1;
                if is_new {
                    summary.new_messages += 1;
                }
                summary.messages.push(stored);
            }
        }
        let unchanged = page.continuation_token.as_deref() == token.as_deref();
        if let Some(t) = page.continuation_token.filter(|t| !t.is_empty()) {
            token = Some(t);
        } else {
            break;
        }
        on_progress(
            summary.synced_messages,
            true,
            &format!("Loaded {} recent message(s)...", summary.synced_messages),
        );
        if !more_coming || unchanged {
            break;
        }
    }

    store.link_all_cloud_attachments();
    store.resolve_pending_cloud_tapbacks();
    if let Err(err) = sync_message_updates_from_icloud(
        ck,
        pcs_key_bytes,
        store,
        anisette,
        Some(max_msg_pages.min(4).max(1)),
    ) {
        log::debug!("messageUpdateZone fast sync skipped: {err}");
    }
    store.set_cloud_enrichment_version(CLOUD_ENRICHMENT_VERSION);

    let mut touched_chat_ids: Vec<String> = touched_set.into_iter().collect();
    touched_chat_ids.sort();
    summary.touched_chat_ids = touched_chat_ids;
    Ok(summary)
}

/// Shared Messages-in-iCloud incremental sync used by both `imsg read` /
/// `imsg recover-pcs` and Aurora Messages' live backend.
///
/// 1. Pulls `attachmentManateeZone` metadata incrementally into `store`.
/// 2. Pulls `chatManateeZone` + `chat1ManateeZone` for display names,
///    participants, and group IDs into `store`.
/// 3. Pulls `messageManateeZone` page by page, persisting the server change
///    token after each page and invoking `on_progress(total, running, status)`.
pub fn sync_messages_from_icloud<F>(
    ck: &crate::cloudkit::CloudKitClient,
    pcs_key_bytes: &[u8],
    store: &mut LocalStore,
    self_handle: Option<&str>,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
    mut on_progress: F,
) -> Result<MessagesCloudSyncSummary>
where
    F: FnMut(usize, bool, &str),
{
    let (_pubx, svc_priv) = crate::pcs_zone::parse_pcs_private_key(pcs_key_bytes)?;
    let owner = ck.owner_id();

    let mut summary = MessagesCloudSyncSummary::default();
    let mut touched_set: HashSet<String> = HashSet::new();
    let mut chat_id_aliases: HashMap<String, String> = HashMap::new();

    // 0. Sync `attachmentManateeZone` incrementally so photos/videos link cleanly.
    on_progress(0, true, "Syncing iCloud attachment index...");
    let _ = sync_attachments_from_icloud(ck, pcs_key_bytes, store, anisette, None, |n, status| {
        on_progress(n, true, status);
    });

    // 1. Sync chat metadata from ALL chat zones (`chatManateeZone` + `chat1ManateeZone`).
    on_progress(0, true, "Syncing iCloud conversation list...");
    for &chat_zone in CHAT_MANATEE_ZONES {
        let since = store.sync_token(chat_zone);
        match decrypt_zone_records_since(ck, &svc_priv, chat_zone, &owner, since.as_deref(), anisette)
        {
            Ok(res) => {
                for rec in &res.records {
                    if let Some(cid) =
                        project_chat_record_into_store(rec, store, &mut chat_id_aliases)
                    {
                        touched_set.insert(cid);
                        summary.synced_chats += 1;
                    }
                }
                if let Some(tok) = res.next_token.filter(|t| !t.is_empty()) {
                    store.set_sync_token(chat_zone, &tok);
                }
            }
            Err(err) => {
                log::debug!("chat zone {chat_zone} sync skipped: {err}");
            }
        }
    }

    // 2. Unwrap `messageManateeZone` once, then stream pages with incremental tokens.
    let msg_zone = ck.fetch_zone(anisette, MESSAGE_MANATEE_ZONE, &owner)?;
    let zone_pi = msg_zone
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| {
            IMessageError::CloudKit("messageManateeZone has no protection info".into())
        })?;
    let (zone_master, zone_ec_priv) = crate::pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let zone_record_key: Option<Vec<u8>> = msg_zone
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| crate::pcs_zone::unwrap_record(&der, &zone_ec_priv).ok());

    let max_records: usize = std::env::var("KC_MAX_RECORDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);
    const MAX_PAGES: usize = 10_000;

    let mut token = store.sync_token(MESSAGE_MANATEE_ZONE);
    for _ in 0..MAX_PAGES {
        let page = ck.retrieve_changes_opts(
            anisette,
            MESSAGE_MANATEE_ZONE,
            &owner,
            token.as_deref(),
            500,
            None,
        )?;
        let more_coming = match page.status {
            1 => true,
            3 => false,
            _ => !page.changes.is_empty(),
        };

        for change in &page.changes {
            let Some(rec) = &change.record else { continue };
            let decrypted = decrypt_record_fields(
                rec,
                MESSAGE_MANATEE_ZONE,
                &zone_master,
                &zone_ec_priv,
                zone_record_key.as_deref(),
            );
            if let Some((stored, is_new)) = project_message_record_into_store(
                &decrypted,
                store,
                &chat_id_aliases,
                self_handle,
            ) {
                touched_set.insert(stored.chat_id.clone());
                summary.synced_messages += 1;
                if is_new {
                    summary.new_messages += 1;
                }
                summary.messages.push(stored);
            }
            if summary.synced_messages >= max_records {
                break;
            }
        }

        let unchanged = page.continuation_token.as_deref() == token.as_deref();
        if let Some(t) = page.continuation_token.filter(|t| !t.is_empty()) {
            store.set_sync_token(MESSAGE_MANATEE_ZONE, &t);
            token = Some(t);
        } else {
            on_progress(
                summary.synced_messages,
                false,
                &format!("Synced {} message(s)", summary.synced_messages),
            );
            break;
        }

        let keep_going = more_coming && !unchanged && summary.synced_messages < max_records;
        on_progress(
            summary.synced_messages,
            keep_going,
            &format!("Synced {} message(s)...", summary.synced_messages),
        );
        if !keep_going {
            break;
        }
    }

    store.link_all_cloud_attachments();
    store.resolve_pending_cloud_tapbacks();
    if let Err(err) = sync_message_updates_from_icloud(ck, pcs_key_bytes, store, anisette, None) {
        log::debug!("messageUpdateZone sync skipped: {err}");
    }
    store.set_cloud_enrichment_version(CLOUD_ENRICHMENT_VERSION);

    let mut touched_chat_ids: Vec<String> = touched_set.into_iter().collect();
    touched_chat_ids.sort();
    summary.touched_chat_ids = touched_chat_ids;
    Ok(summary)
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

    #[test]
    fn chat_and_message_manatee_records_project_cleanly_into_local_store() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write as _;

        let dir = std::env::temp_dir().join(format!(
            "imsg-cloud-proj-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();
        let mut aliases = HashMap::new();

        // 1. Group chat record from `chatManateeZone` with `prop001` displayName, groupID, participants
        let mut prop = plist::Dictionary::new();
        prop.insert("displayName".into(), plist::Value::String("Aurora Kernel Team".into()));
        prop.insert("groupID".into(), plist::Value::String("GROUP-UUID-42".into()));
        prop.insert(
            "participants".into(),
            plist::Value::Array(vec![
                plist::Value::String("alice@example.com".into()),
                plist::Value::String("+14085550199".into()),
                plist::Value::String("me@icloud.com".into()),
            ]),
        );
        let mut prop_bytes = Vec::new();
        plist::to_writer_binary(&mut prop_bytes, &plist::Value::Dictionary(prop)).unwrap();

        let chat_rec = DecryptedRecord {
            record_name: "chat-rec-1".into(),
            record_type: "chatEncryptedv2".into(),
            fields: vec![
                ("guid".into(), b"iMessage;+;chat998877".to_vec()),
                ("prop001".into(), prop_bytes),
            ],
            unencrypted_fields: vec![],
        };
        let chat_id = project_chat_record_into_store(&chat_rec, &mut store, &mut aliases).unwrap();
        assert_eq!(chat_id, "GROUP-UUID-42");

        let conv = store.get_conversation("GROUP-UUID-42").unwrap();
        assert_eq!(conv.display_name.as_deref(), Some("Aurora Kernel Team"));
        assert_eq!(conv.participants.len(), 3);
        assert!(conv.participants.contains(&"mailto:alice@example.com".to_string()));
        assert!(conv.participants.contains(&"tel:+14085550199".to_string()));

        // 2. Message record from `messageManateeZone` referencing `iMessage;+;chat998877`,
        //    with gzipped `msgProto` (guid, timestamp, text, sender), `msgProto2` (reply_to_guid),
        //    and attachment `cm` bplist.
        let mut msg_proto = Vec::new();
        // field 1: guid = "MSG-CLOUD-001"
        msg_proto.extend_from_slice(&[0x0a, 13]);
        msg_proto.extend_from_slice(b"MSG-CLOUD-001");
        // field 2: timestamp = 700_000_000_000_000_000 (Apple Cocoa ns)
        let mut ts_val = 700_000_000_000_000_000u64;
        msg_proto.push(0x10);
        while ts_val >= 0x80 {
            msg_proto.push((ts_val as u8 & 0x7f) | 0x80);
            ts_val >>= 7;
        }
        msg_proto.push(ts_val as u8);
        // field 3: text = "Recovered from Messages in iCloud!"
        let body = b"Recovered from Messages in iCloud!";
        msg_proto.extend_from_slice(&[0x1a, body.len() as u8]);
        msg_proto.extend_from_slice(body);
        // field 5: sender = "alice@example.com"
        let sender = b"alice@example.com";
        msg_proto.extend_from_slice(&[0x2a, sender.len() as u8]);
        msg_proto.extend_from_slice(sender);
        // field 7: chat_guid = "iMessage;+;chat998877"
        let cguid = b"iMessage;+;chat998877";
        msg_proto.extend_from_slice(&[0x3a, cguid.len() as u8]);
        msg_proto.extend_from_slice(cguid);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&msg_proto).unwrap();
        let msg_proto_gz = gz.finish().unwrap();

        // msgProto2 field 1: reply_to_guid = "MSG-PARENT-000"
        let mut msg_proto2 = vec![0x0a, 14];
        msg_proto2.extend_from_slice(b"MSG-PARENT-000");

        // Attachment `cm` bplist
        let mut cm = plist::Dictionary::new();
        cm.insert("g".into(), plist::Value::String("ATT-CLOUD-9".into()));
        cm.insert("f".into(), plist::Value::String("diagram.png".into()));
        cm.insert("m".into(), plist::Value::String("image/png".into()));
        let mut cm_bytes = Vec::new();
        plist::to_writer_binary(&mut cm_bytes, &plist::Value::Dictionary(cm)).unwrap();

        let msg_rec = DecryptedRecord {
            record_name: "msg-rec-1".into(),
            record_type: "MessageEncryptedV3".into(),
            fields: vec![
                ("msgProto".into(), msg_proto_gz),
                ("msgProto2".into(), msg_proto2),
                ("cm".into(), cm_bytes),
            ],
            unencrypted_fields: vec![],
        };

        let (stored, is_new) = project_message_record_into_store(
            &msg_rec,
            &mut store,
            &aliases,
            Some("mailto:me@icloud.com"),
        )
        .unwrap();
        assert!(is_new);
        assert_eq!(stored.guid, "MSG-CLOUD-001");
        assert_eq!(stored.chat_id, "GROUP-UUID-42");
        assert_eq!(stored.sender, "mailto:alice@example.com");
        assert_eq!(stored.text.as_deref(), Some("Recovered from Messages in iCloud!"));
        assert_eq!(stored.reply_to_guid.as_deref(), Some("MSG-PARENT-000"));
        assert!(!stored.is_from_me);
        assert_eq!(
            stored.timestamp_ns,
            Some(700_000_000_000_000_000 + APPLE_EPOCH_OFFSET_SECS * 1_000_000_000)
        );
        assert_eq!(stored.attachments.len(), 1);
        assert_eq!(stored.attachments[0].guid, "ATT-CLOUD-9");
        assert_eq!(stored.attachments[0].filename.as_deref(), Some("diagram.png"));
        assert_eq!(stored.attachments[0].mime_type.as_deref(), Some("image/png"));

        // Verify LocalStore persisted the message under the group conversation
        let msgs = store.messages_for_chat("GROUP-UUID-42");
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].guid, "MSG-CLOUD-001");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_protobuf_sender_and_flags_classify_outgoing_without_literal_two() {
        let dir = std::env::temp_dir().join(format!(
            "imsg-cloud-flags-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();
        let aliases = HashMap::new();

        // Outgoing MessageEncryptedV3 matching live Apple CloudKit wire bytes:
        // sender = [0x32, 0x00] (empty stringValue), flags = [0x18, 0x85, 0xe0, 0x42] (0x10b005, bit 0x04 set),
        // dcId = "me@example.com", chatID = "iMessage;-;+15551234567".
        let mut msg_proto_raw = Vec::new();
        msg_proto_raw.extend_from_slice(&[0x1a, 0x05]); // field 3: "hello"
        msg_proto_raw.extend_from_slice(b"hello");
        msg_proto_raw.extend_from_slice(&[0x48, 0x80, 0x01]); // field 9 (date_delivered = 128)
        msg_proto_raw.extend_from_slice(&[0x68, 0x80, 0x01]); // field 13 (date_read = 128)
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &msg_proto_raw).unwrap();
        let msg_proto_gz = gz.finish().unwrap();

        let mk_ck_str = |s: &str| -> Vec<u8> {
            let mut out = vec![0x32, s.len() as u8];
            out.extend_from_slice(s.as_bytes());
            out
        };

        let out_rec = DecryptedRecord {
            record_name: "REC-OUT-1".into(),
            record_type: "MessageEncryptedV3".into(),
            fields: vec![
                ("msgProto".into(), msg_proto_gz.clone()),
                ("chatID".into(), mk_ck_str("iMessage;-;+15551234567")),
                ("sender".into(), vec![0x32, 0x00]),
                ("dcId".into(), mk_ck_str("me@example.com")),
                ("flags".into(), vec![0x18, 0x85, 0xe0, 0x42]),
                ("guid".into(), mk_ck_str("OUT-GUID-1")),
                (
                    "time".into(),
                    vec![0x18, 0x80, 0xe9, 0xfe, 0xb4, 0xdd, 0xb5, 0xf1, 0xa6, 0x0b],
                ),
            ],
            unencrypted_fields: vec![],
        };
        let (out_msg, _) = project_message_record_into_store(
            &out_rec,
            &mut store,
            &aliases,
            Some("mailto:me@example.com"),
        )
        .unwrap();
        assert!(out_msg.is_from_me);
        assert_eq!(out_msg.sender, "mailto:me@example.com");
        assert_eq!(out_msg.chat_id, "tel:+15551234567");
        assert!(!out_msg.delivered_by.is_empty());
        assert!(!out_msg.read_by.is_empty());
        assert!(!store.has_corrupt_placeholder_senders());

        // Incoming message with flags = 0x103001 (bit 0x04 clear) and real peer sender.
        let in_rec = DecryptedRecord {
            record_name: "REC-IN-1".into(),
            record_type: "MessageEncryptedV3".into(),
            fields: vec![
                ("msgProto".into(), msg_proto_gz),
                ("chatID".into(), mk_ck_str("iMessage;-;+15551234567")),
                ("sender".into(), mk_ck_str("+15551234567")),
                ("dcId".into(), mk_ck_str("me@example.com")),
                ("flags".into(), vec![0x18, 0x81, 0xe0, 0x40]),
                ("guid".into(), mk_ck_str("IN-GUID-1")),
            ],
            unencrypted_fields: vec![],
        };
        let (in_msg, _) = project_message_record_into_store(
            &in_rec,
            &mut store,
            &aliases,
            Some("mailto:me@example.com"),
        )
        .unwrap();
        assert!(!in_msg.is_from_me);
        assert_eq!(in_msg.sender, "tel:+15551234567");

        let conv = store.get_conversation("tel:+15551234567").unwrap();
        assert_eq!(conv.participants, vec!["tel:+15551234567".to_string()]);
        assert_eq!(conv.unread_count, 0);

        // Chat record with empty `name: [0x32, 0x00]` must NOT set display_name to "2".
        let chat_rec = DecryptedRecord {
            record_name: "CHAT-REC-1".into(),
            record_type: "chatEncryptedv2".into(),
            fields: vec![
                ("cid".into(), mk_ck_str("+15551234567")),
                ("name".into(), vec![0x32, 0x00]),
                ("guid".into(), mk_ck_str("iMessage;-;+15551234567")),
            ],
            unencrypted_fields: vec![],
        };
        let mut chat_aliases = HashMap::new();
        let cid = project_chat_record_into_store(&chat_rec, &mut store, &mut chat_aliases).unwrap();
        assert_eq!(cid, "tel:+15551234567");
        let conv2 = store.get_conversation("tel:+15551234567").unwrap();
        assert_eq!(conv2.display_name, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cloudkit_attachments_balloons_tapbacks_and_replies_decode_and_link() {
        let dir = std::env::temp_dir().join(format!(
            "imsg-cloud-rich-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();
        let aliases = HashMap::new();

        // 1. Index a real-format gzipped `attachmentManateeZone` `cm` bplist record.
        let mut cm_dict = plist::Dictionary::new();
        cm_dict.insert("aguid".into(), plist::Value::String("at_0_11111111-2222-3333-4444-555555555555".into()));
        cm_dict.insert("mimet".into(), plist::Value::String("image/heic".into()));
        cm_dict.insert("fn".into(), plist::Value::String("IMG_1234.HEIC".into()));
        cm_dict.insert("t".into(), plist::Value::String("public.heic".into()));
        cm_dict.insert("tb".into(), plist::Value::Integer(420_000.into()));
        let mut cm_bp = Vec::new();
        plist::to_writer_binary(&mut cm_bp, &plist::Value::Dictionary(cm_dict)).unwrap();
        let mut gz_cm = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz_cm, &cm_bp).unwrap();
        let cm_gz = gz_cm.finish().unwrap();

        let att_rec = DecryptedRecord {
            record_name: "ATT-CK-REC-001".into(),
            record_type: "attachment".into(),
            fields: vec![("cm".into(), cm_gz)],
            unencrypted_fields: vec![],
        };
        let att = project_attachment_record_into_store(&att_rec, &mut store).unwrap();
        assert_eq!(att.filename.as_deref(), Some("IMG_1234.HEIC"));
        assert_eq!(att.mime_type.as_deref(), Some("image/heic"));
        assert_eq!(att.size, Some(420_000));
        assert_eq!(
            att.mmcs_url.as_deref(),
            Some("cloudkit:attachmentManateeZone:ATT-CK-REC-001")
        );

        let mk_ck_str = |s: &str| -> Vec<u8> {
            let mut out = vec![0x32, s.len() as u8];
            out.extend_from_slice(s.as_bytes());
            out
        };
        let gz_bytes = |raw: &[u8]| -> Vec<u8> {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut gz, raw).unwrap();
            gz.finish().unwrap()
        };

        // 2. Message carrying U+FFFC text, streamtyped __kIMFileTransferGUIDAttributeName,
        //    URLBalloonProvider (field 5) + bplist (field 6), and msgProto2 field 2 reply GUID.
        let mut st_blob = Vec::new();
        st_blob.extend_from_slice(b"__kIMFileTransferGUIDAttributeName\x86\x84\x01+");
        let aguid_str = b"at_0_11111111-2222-3333-4444-555555555555";
        st_blob.push(aguid_str.len() as u8);
        st_blob.extend_from_slice(aguid_str);

        let mut mp = Vec::new();
        // field 3: "\u{fffc} check this"
        let body = "\u{fffc} check this".as_bytes();
        mp.push(0x1a);
        mp.push(body.len() as u8);
        mp.extend_from_slice(body);
        // field 4: streamtyped blob
        mp.push(0x22);
        mp.push(st_blob.len() as u8);
        mp.extend_from_slice(&st_blob);
        // field 5: URLBalloonProvider
        let bid = b"com.apple.messages.URLBalloonProvider";
        mp.push(0x2a);
        mp.push(bid.len() as u8);
        mp.extend_from_slice(bid);
        // field 6: bplist payload
        let bpl = b"bplist00dummy";
        mp.push(0x32);
        mp.push(bpl.len() as u8);
        mp.extend_from_slice(bpl);

        // msgProto2 field 2: "p:0/PARENT-MSG-GUID"
        let mut mp2 = Vec::new();
        let rep = b"p:0/PARENT-MSG-GUID";
        mp2.push(0x12);
        mp2.push(rep.len() as u8);
        mp2.extend_from_slice(rep);

        let msg_rec = DecryptedRecord {
            record_name: "MSG-RICH-1".into(),
            record_type: "MessageEncryptedV3".into(),
            fields: vec![
                ("msgProto".into(), gz_bytes(&mp)),
                ("msgProto2".into(), gz_bytes(&mp2)),
                ("chatID".into(), mk_ck_str("iMessage;-;+15551234567")),
                ("sender".into(), mk_ck_str("+15551234567")),
                ("flags".into(), vec![0x18, 0x81, 0xe0, 0x40]),
                ("guid".into(), mk_ck_str("TARGET-GUID-99")),
            ],
            unencrypted_fields: vec![],
        };
        let (stored, _) =
            project_message_record_into_store(&msg_rec, &mut store, &aliases, None).unwrap();
        assert_eq!(stored.text.as_deref(), Some("check this"));
        assert_eq!(stored.reply_to_guid.as_deref(), Some("PARENT-MSG-GUID"));
        assert_eq!(
            stored.balloon_bundle_id.as_deref(),
            Some("com.apple.messages.URLBalloonProvider")
        );
        assert!(stored.balloon_payload_b64.is_some());
        assert_eq!(stored.attachments.len(), 1);
        assert_eq!(stored.attachments[0].filename.as_deref(), Some("IMG_1234.HEIC"));
        assert_eq!(
            stored.attachments[0].mmcs_url.as_deref(),
            Some("cloudkit:attachmentManateeZone:ATT-CK-REC-001")
        );

        // 3. Tapback record (field 15 = 2000 Love, field 16 = "p:0/TARGET-GUID-99") folds onto target.
        let mut tb_mp = Vec::new();
        tb_mp.extend_from_slice(&[0x78, 0xd0, 0x0f]); // field 15 varint 2000
        let target_ref = b"p:0/TARGET-GUID-99";
        tb_mp.extend_from_slice(&[0x82, 0x01, target_ref.len() as u8]); // field 16 bytes
        tb_mp.extend_from_slice(target_ref);
        let tb_rec = DecryptedRecord {
            record_name: "MSG-TB-1".into(),
            record_type: "MessageEncryptedV3".into(),
            fields: vec![
                ("msgProto".into(), gz_bytes(&tb_mp)),
                ("chatID".into(), mk_ck_str("iMessage;-;+15551234567")),
                ("sender".into(), vec![0x32, 0x00]),
                ("flags".into(), vec![0x18, 0x85, 0xe0, 0x42]),
                ("guid".into(), mk_ck_str("TAPBACK-GUID-1")),
            ],
            unencrypted_fields: vec![],
        };
        assert!(
            project_message_record_into_store(
                &tb_rec,
                &mut store,
                &aliases,
                Some("mailto:me@example.com")
            )
            .is_none()
        );
        let target_after = store.get_message("TARGET-GUID-99").unwrap();
        assert_eq!(target_after.reactions.len(), 1);
        assert_eq!(target_after.reactions[0].reaction_label, "love");
        assert_eq!(
            target_after.reactions[0].sender.as_deref(),
            Some("mailto:me@example.com")
        );

        // 4. Custom emoji tapback (`2006`) formats as Emoji("<char>")
        let mut emoji_tb_mp = Vec::new();
        let emoji_txt = "Reacted 🔥 to “hello”";
        emoji_tb_mp.push(0x1a);
        emoji_tb_mp.push(emoji_txt.len() as u8);
        emoji_tb_mp.extend_from_slice(emoji_txt.as_bytes());
        emoji_tb_mp.extend_from_slice(&[0x78, 0xd6, 0x0f]); // field 15 = 2006
        emoji_tb_mp.extend_from_slice(&[0x82, 0x01, target_ref.len() as u8]);
        emoji_tb_mp.extend_from_slice(target_ref);
        let emoji_tb_rec = DecryptedRecord {
            record_name: "MSG-TB-EMOJI".into(),
            record_type: "MessageEncryptedV3".into(),
            fields: vec![
                ("msgProto".into(), gz_bytes(&emoji_tb_mp)),
                ("chatID".into(), mk_ck_str("iMessage;-;+15551234567")),
                ("sender".into(), mk_ck_str("+15551234567")),
                ("guid".into(), mk_ck_str("TAPBACK-EMOJI-1")),
            ],
            unencrypted_fields: vec![],
        };
        assert!(project_message_record_into_store(
            &emoji_tb_rec,
            &mut store,
            &aliases,
            Some("mailto:me@example.com")
        )
        .is_none());
        let target_emoji = store.get_message("TARGET-GUID-99").unwrap();
        assert!(target_emoji
            .reactions
            .iter()
            .any(|r| r.reaction_label == "Emoji(\"🔥\")"));

        // 5. Attachment record `has_cloud_asset` distinguishes asset vs metadata-only
        let att_with_asset = DecryptedRecord {
            record_name: "ATT-ASSET-1".into(),
            record_type: "attachment".into(),
            fields: vec![("cm".into(), {
                let mut cm = plist::Dictionary::new();
                cm.insert("g".into(), plist::Value::String("AGUID-ASSET-1".into()));
                cm.insert("f".into(), plist::Value::String("img.jpg".into()));
                let mut b = Vec::new();
                plist::to_writer_binary(&mut b, &plist::Value::Dictionary(cm)).unwrap();
                b
            })],
            unencrypted_fields: vec![("lqa".into(), UnencryptedFieldValue::Asset)],
        };
        let proj_yes = project_attachment_record_into_store(&att_with_asset, &mut store).unwrap();
        assert_eq!(proj_yes.has_cloud_asset, Some(true));

        let att_no_asset = DecryptedRecord {
            record_name: "ATT-NOASSET-1".into(),
            record_type: "attachment".into(),
            fields: vec![("cm".into(), {
                let mut cm = plist::Dictionary::new();
                cm.insert("g".into(), plist::Value::String("AGUID-NOASSET-1".into()));
                let mut b = Vec::new();
                plist::to_writer_binary(&mut b, &plist::Value::Dictionary(cm)).unwrap();
                b
            })],
            unencrypted_fields: vec![],
        };
        let proj_no = project_attachment_record_into_store(&att_no_asset, &mut store).unwrap();
        assert_eq!(proj_no.has_cloud_asset, Some(false));

        // 6. messageUpdateZone edit + retract projection
        let st_edit = crate::nsarchive::encode_streamtyped_attributed_string("Edited via CloudKit", &[]);
        let mut upd_edit = vec![0x0a, 14];
        upd_edit.extend_from_slice(b"TARGET-GUID-99");
        upd_edit.extend_from_slice(&[0x10, 0x01, 0x22, st_edit.len() as u8]);
        upd_edit.extend_from_slice(&st_edit);
        let upd_rec = DecryptedRecord {
            record_name: "UPD-1".into(),
            record_type: "MessageUpdateV1".into(),
            fields: vec![("proto001".into(), upd_edit)],
            unencrypted_fields: vec![],
        };
        assert!(project_message_update_record_into_store(&upd_rec, &mut store));
        assert_eq!(
            store.get_message("TARGET-GUID-99").unwrap().text.as_deref(),
            Some("Edited via CloudKit")
        );

        let mut upd_ret = vec![0x0a, 14];
        upd_ret.extend_from_slice(b"TARGET-GUID-99");
        upd_ret.extend_from_slice(&[0x10, 0x02]);
        let ret_rec = DecryptedRecord {
            record_name: "UPD-2".into(),
            record_type: "MessageUpdateV1".into(),
            fields: vec![("proto001".into(), upd_ret)],
            unencrypted_fields: vec![],
        };
        assert!(project_message_update_record_into_store(&ret_rec, &mut store));
        assert!(store.get_message("TARGET-GUID-99").unwrap().unsent);
        assert!(store.get_message("TARGET-GUID-99").unwrap().text.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
