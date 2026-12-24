//! CKKS (`ProtectedCloudStorage` / `Manatee`) record unwrapping.
//!
//! Unwraps the three-level CKKS key hierarchy stored in CloudKit's
//! `com.apple.security.keychain` container:
//! `TLK` (self-wrapped) -> `classA` / `classC` (`synckey` records) ->
//! per-item `EncItem` (`item` records) -> PCS service private keys
//! (`PCS iMessage - *`, `PCS Photos - *`, etc.).

use crate::cloudkit_proto::Record;
use crate::error::{IMessageError, Result};
use crate::keychain::{
    unwrap_ckks_key, verify_self_wrapped_tlk, CkksKeyClass, SivKey,
};
use crate::keychain_items::{
    decrypt_entry, extract_v_data, item_access_group, item_label, item_service, EncItem,
};
use base64::Engine as _;
use std::collections::BTreeMap;
use zeroize::ZeroizeOnDrop;

/// CKKS zone holding Protected Cloud Storage identities (iMessage, Photos, etc.).
pub const ZONE_PROTECTED_CLOUD_STORAGE: &str = "ProtectedCloudStorage";
/// CKKS zone holding Manatee / general iCloud Keychain items.
pub const ZONE_MANATEE: &str = "Manatee";
/// Keychain access group for PCS service keys.
pub const PCS_ACCESS_GROUP: &str = "com.apple.ProtectedCloudStorage";

/// Metadata extracted from a CloudKit `synckey` record.
#[derive(Clone, Debug)]
pub struct CkksSyncKeyRecord {
    pub uuid: String,
    pub key_class: CkksKeyClass,
    pub parent_key_uuid: Option<String>,
    pub wrapped_key: Vec<u8>,
}

/// Unwrapped CKKS key hierarchy for a single Keychain zone.
#[derive(Clone)]
pub struct CkksKeyHierarchy {
    pub zone_name: String,
    pub tlk_uuid: String,
    pub tlk: SivKey,
    pub class_a_uuid: Option<String>,
    pub class_a: Option<SivKey>,
    pub class_c_uuid: Option<String>,
    pub class_c: Option<SivKey>,
    /// All unwrapped `synckey` class keys keyed by their record UUID (handles key rotation).
    pub class_keys: BTreeMap<String, SivKey>,
}

impl Drop for CkksKeyHierarchy {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.tlk.zeroize();
        if let Some(ref mut k) = self.class_a {
            k.zeroize();
        }
        if let Some(ref mut k) = self.class_c {
            k.zeroize();
        }
        for k in self.class_keys.values_mut() {
            k.zeroize();
        }
        self.class_keys.clear();
    }
}

impl ZeroizeOnDrop for CkksKeyHierarchy {}

impl std::fmt::Debug for CkksKeyHierarchy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CkksKeyHierarchy")
            .field("zone_name", &self.zone_name)
            .field("tlk_uuid", &self.tlk_uuid)
            .field("class_a_uuid", &self.class_a_uuid)
            .field("class_c_uuid", &self.class_c_uuid)
            .field("class_key_count", &self.class_keys.len())
            .finish()
    }
}

impl CkksKeyHierarchy {
    /// Look up the unwrapped class key matching a CloudKit `parentkeyref` UUID.
    pub fn key_for_parent_uuid(&self, parent_uuid: &str) -> Option<&SivKey> {
        if let Some(k) = self.class_keys.get(parent_uuid) {
            return Some(k);
        }
        if self.class_c_uuid.as_deref() == Some(parent_uuid) {
            return self.class_c.as_ref();
        }
        if self.class_a_uuid.as_deref() == Some(parent_uuid) {
            return self.class_a.as_ref();
        }
        if self.tlk_uuid == parent_uuid {
            return Some(&self.tlk);
        }
        None
    }
}

/// A decrypted CKKS `item` record with parsed Keychain metadata.
#[derive(Clone, Debug)]
pub struct DecryptedKeychainItem {
    pub uuid: String,
    pub zone_name: String,
    pub parent_key_id: String,
    pub pcs_service: Option<i64>,
    pub pcs_public_key: Option<Vec<u8>>,
    pub entry: plist::Dictionary,
    pub v_data: Option<Vec<u8>>,
    pub label: Option<String>,
    pub service: Option<String>,
    pub access_group: Option<String>,
}

/// A recovered Protected Cloud Storage (PCS) P-256 service identity key.
#[derive(Clone, ZeroizeOnDrop)]
pub struct PcsServiceKey {
    #[zeroize(skip)]
    pub service_name: String,
    #[zeroize(skip)]
    pub service_id: Option<i64>,
    #[zeroize(skip)]
    pub public_x: Vec<u8>,
    pub private_scalar: Vec<u8>,
    pub raw_v_data: Vec<u8>,
}

impl std::fmt::Debug for PcsServiceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PcsServiceKey")
            .field("service_name", &self.service_name)
            .field("service_id", &self.service_id)
            .field("public_x_len", &self.public_x.len())
            .field("private_scalar", &"<redacted>")
            .finish()
    }
}

fn ckks_err(msg: impl Into<String>) -> IMessageError {
    IMessageError::CloudKit(format!("CKKS: {}", msg.into()))
}

fn record_field<'a>(
    record: &'a Record,
    name: &str,
) -> Option<&'a crate::cloudkit_proto::record::Field> {
    record
        .record_field
        .iter()
        .find(|f| f.identifier.as_ref().and_then(|id| id.name.as_deref()) == Some(name))
}

fn field_string(record: &Record, name: &str) -> Option<String> {
    record_field(record, name)?.value.as_ref()?.string_value.clone()
}

fn field_bytes(record: &Record, name: &str) -> Option<Vec<u8>> {
    record_field(record, name)?.value.as_ref()?.bytes_value.clone()
}

fn field_i64(record: &Record, name: &str) -> Option<i64> {
    record_field(record, name)?.value.as_ref()?.signed_value
}

fn record_uuid(record: &Record) -> Result<String> {
    record
        .record_identifier
        .as_ref()
        .and_then(|id| id.value.as_ref())
        .and_then(|v| v.name.clone())
        .ok_or_else(|| ckks_err("record missing UUID"))
}

fn record_type_name(record: &Record) -> &str {
    record
        .r#type
        .as_ref()
        .and_then(|t| t.name.as_deref())
        .unwrap_or("")
}

fn reference_uuid(record: &Record, field_name: &str) -> Option<String> {
    record_field(record, field_name)?
        .value
        .as_ref()?
        .reference_value
        .as_ref()?
        .record_identifier
        .as_ref()?
        .value
        .as_ref()?
        .name
        .clone()
}

/// Parse a CloudKit `synckey` record into a [`CkksSyncKeyRecord`].
pub fn parse_sync_key_record(record: &Record) -> Result<CkksSyncKeyRecord> {
    let uuid = record_uuid(record)?;
    let class_str = field_string(record, "class")
        .ok_or_else(|| ckks_err(format!("synckey {uuid} missing class field")))?;
    let key_class = CkksKeyClass::parse(&class_str)
        .ok_or_else(|| ckks_err(format!("synckey {uuid} has unknown class '{class_str}'")))?;
    let wrapped_b64 = field_string(record, "wrappedkey")
        .ok_or_else(|| ckks_err(format!("synckey {uuid} missing wrappedkey field")))?;
    let wrapped_key = base64::engine::general_purpose::STANDARD
        .decode(wrapped_b64.trim())
        .map_err(|e| ckks_err(format!("synckey {uuid} wrappedkey base64: {e}")))?;
    let parent_key_uuid = reference_uuid(record, "parentkeyref");
    Ok(CkksSyncKeyRecord {
        uuid,
        key_class,
        parent_key_uuid,
        wrapped_key,
    })
}

/// Verify a candidate TLK against a zone's `synckey` records and unwrap its
/// `classA` and `classC` protection-class keys.
pub fn unwrap_key_hierarchy(
    zone_name: &str,
    sync_key_records: &[Record],
    candidate_tlk: &SivKey,
) -> Result<CkksKeyHierarchy> {
    unwrap_key_hierarchy_with_tlk_uuid(zone_name, sync_key_records, candidate_tlk, None)
}

/// Verify a candidate TLK against a zone's `synckey` records (or match an
/// explicit `known_tlk_uuid` from `CuttlefishSerializedKey.uuid` when no
/// self-wrapped `tlk` `synckey` record is present) and unwrap all child
/// `classA` / `classC` protection-class keys.
pub fn unwrap_key_hierarchy_with_tlk_uuid(
    zone_name: &str,
    sync_key_records: &[Record],
    candidate_tlk: &SivKey,
    known_tlk_uuid: Option<&str>,
) -> Result<CkksKeyHierarchy> {
    let mut parsed = Vec::new();
    for rec in sync_key_records {
        if let Ok(sk) = parse_sync_key_record(rec) {
            parsed.push(sk);
        }
    }

    let tlk_candidates: Vec<&CkksSyncKeyRecord> = parsed
        .iter()
        .filter(|sk| sk.key_class == CkksKeyClass::Tlk)
        .collect();
    let tlk_uuid = if !tlk_candidates.is_empty() {
        let mut matched_tlk: Option<&CkksSyncKeyRecord> = None;
        let mut last_err: Option<IMessageError> = None;
        for candidate in &tlk_candidates {
            match verify_self_wrapped_tlk(&candidate.wrapped_key, candidate_tlk) {
                Ok(()) => {
                    matched_tlk = Some(*candidate);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        match matched_tlk {
            Some(rec) => rec.uuid.clone(),
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    ckks_err(format!("zone {zone_name} TLK verification failed"))
                }));
            }
        }
    } else if let Some(uid) = known_tlk_uuid.filter(|s| !s.is_empty()) {
        uid.to_string()
    } else {
        return Err(ckks_err(format!("zone {zone_name} missing TLK synckey")));
    };

    let mut class_a_uuid = None;
    let mut class_a = None;
    let mut class_c_uuid = None;
    let mut class_c = None;
    let mut class_keys = BTreeMap::new();

    for sk in &parsed {
        match sk.key_class {
            CkksKeyClass::Tlk => {}
            CkksKeyClass::ClassA => {
                if sk.parent_key_uuid.as_deref() == Some(tlk_uuid.as_str()) {
                    if let Ok(key) = unwrap_ckks_key(candidate_tlk, &sk.wrapped_key) {
                        class_keys.insert(sk.uuid.clone(), key.clone());
                        class_a = Some(key);
                        class_a_uuid = Some(sk.uuid.clone());
                    }
                }
            }
            CkksKeyClass::ClassC => {
                if sk.parent_key_uuid.as_deref() == Some(tlk_uuid.as_str()) {
                    if let Ok(key) = unwrap_ckks_key(candidate_tlk, &sk.wrapped_key) {
                        class_keys.insert(sk.uuid.clone(), key.clone());
                        class_c = Some(key);
                        class_c_uuid = Some(sk.uuid.clone());
                    }
                }
            }
        }
    }

    if tlk_candidates.is_empty() && class_keys.is_empty() {
        return Err(ckks_err(format!(
            "zone {zone_name} had no classA/classC synckeys matching TLK {tlk_uuid}"
        )));
    }

    Ok(CkksKeyHierarchy {
        zone_name: zone_name.to_string(),
        tlk_uuid,
        tlk: candidate_tlk.clone(),
        class_a_uuid,
        class_a,
        class_c_uuid,
        class_c,
        class_keys,
    })
}

/// Format a UNIX timestamp (seconds) as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`)
/// matching Apple CKKS `dateValue` SIV AAD encoding.
pub(crate) fn format_unix_rfc3339_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Convert a CloudKit CKKS `item` [`Record`] into an [`EncItem`] ready for
/// AES-256-SIV decryption.
pub fn record_to_enc_item(record: &Record) -> Result<EncItem> {
    let uuid = record_uuid(record)?;
    let parent_key_id = reference_uuid(record, "parentkeyref")
        .ok_or_else(|| ckks_err(format!("item {uuid} missing parentkeyref")))?;
    let data = field_bytes(record, "data")
        .ok_or_else(|| ckks_err(format!("item {uuid} missing data field")))?;
    let wrappedkey = field_string(record, "wrappedkey")
        .ok_or_else(|| ckks_err(format!("item {uuid} missing wrappedkey field")))?;

    const STANDARD_FIELDS: &[&str] = &[
        "gen",
        "pcspublickey",
        "UUID",
        "data",
        "pcsservice",
        "pcspublicidentity",
        "parentkeyref",
        "uploadver",
        "wrappedkey",
        "encver",
    ];

    let mut aad_fields = BTreeMap::new();
    for field in &record.record_field {
        let Some(name) = field.identifier.as_ref().and_then(|id| id.name.as_deref()) else {
            continue;
        };
        if STANDARD_FIELDS.contains(&name) || name.starts_with("server_") {
            continue;
        }
        let Some(val) = &field.value else { continue };
        if let Some(s) = &val.string_value {
            aad_fields.insert(name.to_string(), s.as_bytes().to_vec());
        } else if let Some(b) = &val.bytes_value {
            aad_fields.insert(name.to_string(), b.clone());
        } else if let Some(i) = val.signed_value {
            aad_fields.insert(name.to_string(), i.to_le_bytes().to_vec());
        } else if let Some(d) = val.double_value {
            aad_fields.insert(name.to_string(), (d as u64).to_le_bytes().to_vec());
        } else if let Some(date) = &val.date_value {
            if let Some(t) = date.time {
                let rfc3339 = format_unix_rfc3339_secs(t.trunc() as i64);
                aad_fields.insert(name.to_string(), rfc3339.into_bytes());
            }
        }
    }

    Ok(EncItem {
        uuid,
        gen: field_i64(record, "gen").unwrap_or(0),
        pcspublickey: field_bytes(record, "pcspublickey"),
        data,
        pcsservice: field_i64(record, "pcsservice"),
        pcspublicidentity: field_bytes(record, "pcspublicidentity"),
        parent_key_id,
        wrappedkey,
        encver: field_i64(record, "encver").unwrap_or(2),
        aad_fields,
    })
}

/// Decrypt a single CKKS `item` record using its parent key from `hierarchy`.
pub fn decrypt_ckks_item(
    record: &Record,
    hierarchy: &CkksKeyHierarchy,
) -> Result<DecryptedKeychainItem> {
    let enc_item = record_to_enc_item(record)?;
    let class_key = hierarchy
        .key_for_parent_uuid(&enc_item.parent_key_id)
        .ok_or_else(|| {
            ckks_err(format!(
                "item {} references unknown parent key {}",
                enc_item.uuid, enc_item.parent_key_id
            ))
        })?;
    let plaintext = enc_item.decrypt(class_key)?;
    let plist_val = plist::from_bytes::<plist::Value>(&plaintext)
        .map_err(|e| IMessageError::Plist(format!("CKKS item {} bplist: {e}", enc_item.uuid)))?;
    let raw_dict = plist_val
        .into_dictionary()
        .ok_or_else(|| IMessageError::Plist("CKKS item bplist is not a dictionary".into()))?;
    let entry = decrypt_entry(&raw_dict, class_key)?;

    let v_data = extract_v_data(&entry).map(|b| b.to_vec());
    let label = item_label(&entry).map(str::to_owned);
    let service = item_service(&entry).map(str::to_owned);
    let access_group = item_access_group(&entry).map(str::to_owned);

    Ok(DecryptedKeychainItem {
        uuid: enc_item.uuid,
        zone_name: hierarchy.zone_name.clone(),
        parent_key_id: enc_item.parent_key_id,
        pcs_service: enc_item.pcsservice,
        pcs_public_key: enc_item.pcspublickey,
        entry,
        v_data,
        label,
        service,
        access_group,
    })
}

/// Unwrap a CKKS zone's key hierarchy and decrypt every `item` record present.
pub fn decrypt_zone_records(
    zone_name: &str,
    records: &[Record],
    candidate_tlk: &SivKey,
) -> Result<(CkksKeyHierarchy, Vec<DecryptedKeychainItem>)> {
    decrypt_zone_records_with_tlk_uuid(zone_name, records, candidate_tlk, None)
}

/// Unwrap a CKKS zone's key hierarchy (with an optional known TLK UUID from
/// `CuttlefishSerializedKey.uuid`) and decrypt every `item` record present.
pub fn decrypt_zone_records_with_tlk_uuid(
    zone_name: &str,
    records: &[Record],
    candidate_tlk: &SivKey,
    known_tlk_uuid: Option<&str>,
) -> Result<(CkksKeyHierarchy, Vec<DecryptedKeychainItem>)> {
    let mut sync_keys = Vec::new();
    let mut item_records = Vec::new();
    for rec in records {
        match record_type_name(rec) {
            "synckey" => sync_keys.push(rec.clone()),
            "item" => item_records.push(rec),
            _ => {
                if record_field(rec, "class").is_some() && record_field(rec, "wrappedkey").is_some()
                {
                    sync_keys.push(rec.clone());
                } else if record_field(rec, "data").is_some()
                    && record_field(rec, "parentkeyref").is_some()
                {
                    item_records.push(rec);
                }
            }
        }
    }

    let hierarchy =
        unwrap_key_hierarchy_with_tlk_uuid(zone_name, &sync_keys, candidate_tlk, known_tlk_uuid)?;
    let mut decrypted = Vec::new();
    for item in item_records {
        match decrypt_ckks_item(item, &hierarchy) {
            Ok(dec) => decrypted.push(dec),
            Err(e) => log::debug!("CKKS zone {zone_name}: skipped item: {e}"),
        }
    }
    Ok((hierarchy, decrypted))
}

/// Unwrap ALL `classA`/`classC` protection-class keys in `records` matching ANY
/// TLK in `tlks_by_uuid` (or self-verifying against `tlk_candidates`) and
/// decrypt every `item` record present in the zone.
///
/// Handles rotated TLKs in the same zone without stopping at the first TLK.
pub fn decrypt_zone_records_with_tlk_pool(
    zone_name: &str,
    records: &[Record],
    tlk_pool: &[(Option<String>, SivKey)],
) -> Vec<DecryptedKeychainItem> {
    let mut sync_keys = Vec::new();
    let mut item_records = Vec::new();
    for rec in records {
        match record_type_name(rec) {
            "synckey" => sync_keys.push(rec),
            "item" => item_records.push(rec),
            _ => {
                if record_field(rec, "class").is_some() && record_field(rec, "wrappedkey").is_some()
                {
                    sync_keys.push(rec);
                } else if record_field(rec, "data").is_some()
                    && record_field(rec, "parentkeyref").is_some()
                {
                    item_records.push(rec);
                }
            }
        }
    }

    let mut parsed_sks = Vec::new();
    for rec in sync_keys {
        if let Ok(sk) = parse_sync_key_record(rec) {
            parsed_sks.push(sk);
        }
    }

    // Build uuid -> TLK map from both explicit CuttlefishSerializedKey UUIDs and
    // self-wrapped `class == "tlk"` synckeys verified against every candidate TLK.
    let mut verified_tlks: BTreeMap<String, SivKey> = BTreeMap::new();
    for (uid_opt, tlk) in tlk_pool {
        if let Some(uid) = uid_opt.as_deref().filter(|s| !s.is_empty()) {
            verified_tlks.entry(uid.to_string()).or_insert_with(|| tlk.clone());
        }
    }
    for sk in parsed_sks.iter().filter(|sk| sk.key_class == CkksKeyClass::Tlk) {
        if verified_tlks.contains_key(&sk.uuid) {
            continue;
        }
        for (_, candidate) in tlk_pool {
            if verify_self_wrapped_tlk(&sk.wrapped_key, candidate).is_ok() {
                verified_tlks.insert(sk.uuid.clone(), candidate.clone());
                break;
            }
        }
    }

    // Unwrap every classA/classC synckey whose parent TLK we hold (and try pool fallback
    // if parentkeyref is missing or rotated).
    let mut class_keys: BTreeMap<String, SivKey> = BTreeMap::new();
    for sk in &parsed_sks {
        if sk.key_class == CkksKeyClass::Tlk {
            continue;
        }
        if let Some(parent) = sk.parent_key_uuid.as_deref() {
            if let Some(tlk) = verified_tlks.get(parent) {
                if let Ok(key) = unwrap_ckks_key(tlk, &sk.wrapped_key) {
                    class_keys.insert(sk.uuid.clone(), key);
                    continue;
                }
            }
        }
        for (_, candidate) in tlk_pool {
            if let Ok(key) = unwrap_ckks_key(candidate, &sk.wrapped_key) {
                class_keys.insert(sk.uuid.clone(), key);
                break;
            }
        }
    }
    // Include TLKs themselves as fallback parent keys.
    for (uid, tlk) in &verified_tlks {
        class_keys.entry(uid.clone()).or_insert_with(|| tlk.clone());
    }

    if class_keys.is_empty() {
        return Vec::new();
    }

    let hierarchy = CkksKeyHierarchy {
        zone_name: zone_name.to_string(),
        tlk_uuid: verified_tlks.keys().next().cloned().unwrap_or_default(),
        tlk: verified_tlks
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| tlk_pool[0].1.clone()),
        class_a_uuid: None,
        class_a: None,
        class_c_uuid: None,
        class_c: None,
        class_keys,
    };

    let mut decrypted = Vec::new();
    for item in item_records {
        match decrypt_ckks_item(item, &hierarchy) {
            Ok(dec) => decrypted.push(dec),
            Err(e) => log::debug!("CKKS zone {zone_name}: skipped item: {e}"),
        }
    }
    decrypted
}

/// Extract Protected Cloud Storage service private keys (`PCS iMessage - *`,
/// `PCS Photos - *`, etc.) from decrypted CKKS items.
pub fn extract_pcs_service_keys(items: &[DecryptedKeychainItem]) -> Vec<PcsServiceKey> {
    let mut out = Vec::new();
    for item in items {
        let is_pcs = item.pcs_service.is_some()
            || item.zone_name == ZONE_PROTECTED_CLOUD_STORAGE
            || item
                .access_group
                .as_deref()
                .is_some_and(|g| g.starts_with(PCS_ACCESS_GROUP))
            || item.label.as_deref().is_some_and(|l| {
                l.starts_with("PCS ")
                    || l.to_ascii_lowercase().contains("imessage")
                    || l.to_ascii_lowercase().contains("messages3")
            })
            || item.service.as_deref().is_some_and(|s| {
                s.starts_with("PCS ")
                    || s.to_ascii_lowercase().contains("imessage")
                    || s.to_ascii_lowercase().contains("messages3")
            });
        if !is_pcs {
            continue;
        }
        let Some(v_data) = item.v_data.as_deref() else {
            continue;
        };
        let parsed_keys = crate::pcs_zone::parse_all_pcs_private_keys(v_data);
        if parsed_keys.is_empty() {
            continue;
        }
        let service_name = item
            .label
            .clone()
            .or_else(|| item.service.clone())
            .unwrap_or_else(|| format!("PCS-service-{}", item.pcs_service.unwrap_or(-1)));
        for (public_x, private_scalar) in parsed_keys {
            let mut canonical = Vec::with_capacity(96);
            let pub_uncompressed = crate::p256::public_from_scalar(&private_scalar);
            let raw_v_data = if pub_uncompressed.len() == 65 && pub_uncompressed[0] == 0x04 {
                canonical.extend_from_slice(&pub_uncompressed[1..33]);
                canonical.extend_from_slice(&pub_uncompressed[33..65]);
                canonical.extend_from_slice(&private_scalar);
                canonical
            } else {
                v_data.to_vec()
            };
            out.push(PcsServiceKey {
                service_name: service_name.clone(),
                service_id: item.pcs_service,
                public_x,
                private_scalar,
                raw_v_data,
            });
        }
    }
    out
}

/// Find the first PCS service key whose `service_name` starts with `prefix`
/// (for example `"PCS iMessage"` or `"PCS Photos"`).
pub fn find_pcs_service_key<'a>(
    keys: &'a [PcsServiceKey],
    prefix: &str,
) -> Option<&'a PcsServiceKey> {
    keys.iter().find(|k| k.service_name.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudkit_proto::{
        record::field::{Identifier as FieldId, Value as FieldValue},
        Identifier, RecordIdentifier, RecordZoneIdentifier, Reference,
    };
    use crate::keychain::wrap_ckks_key;

    fn mk_rec_id(zone: &str, uuid: &str) -> RecordIdentifier {
        RecordIdentifier {
            value: Some(Identifier {
                name: Some(uuid.into()),
                r#type: Some(crate::cloudkit_proto::identifier::Type::Record as i32),
            }),
            zone_identifier: Some(RecordZoneIdentifier {
                value: Some(Identifier {
                    name: Some(zone.into()),
                    r#type: Some(crate::cloudkit_proto::identifier::Type::RecordZone as i32),
                }),
                owner_identifier: None,
                environment: None,
            }),
        }
    }

    fn str_field(name: &str, v: &str) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(FieldId {
                name: Some(name.into()),
            }),
            value: Some(FieldValue {
                string_value: Some(v.into()),
                ..Default::default()
            }),
        }
    }

    fn bytes_field(name: &str, v: &[u8]) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(FieldId {
                name: Some(name.into()),
            }),
            value: Some(FieldValue {
                bytes_value: Some(v.to_vec()),
                ..Default::default()
            }),
        }
    }

    fn int_field(name: &str, v: i64) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(FieldId {
                name: Some(name.into()),
            }),
            value: Some(FieldValue {
                signed_value: Some(v),
                ..Default::default()
            }),
        }
    }

    fn ref_field(name: &str, zone: &str, target: &str) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(FieldId {
                name: Some(name.into()),
            }),
            value: Some(FieldValue {
                reference_value: Some(Reference {
                    r#type: None,
                    record_identifier: Some(mk_rec_id(zone, target)),
                }),
                ..Default::default()
            }),
        }
    }

    fn synckey_record(
        zone: &str,
        uuid: &str,
        class: &str,
        wrapped: &[u8],
        parent: Option<&str>,
    ) -> Record {
        let mut fields = vec![
            str_field("class", class),
            str_field(
                "wrappedkey",
                &base64::engine::general_purpose::STANDARD.encode(wrapped),
            ),
        ];
        if let Some(p) = parent {
            fields.push(ref_field("parentkeyref", zone, p));
        }
        Record {
            record_identifier: Some(mk_rec_id(zone, uuid)),
            r#type: Some(crate::cloudkit_proto::record::Type {
                name: Some("synckey".into()),
            }),
            record_field: fields,
            ..Default::default()
        }
    }

    #[test]
    fn unwraps_ckks_zone_and_decrypts_class_a_and_class_c_items() {
        let zone = ZONE_PROTECTED_CLOUD_STORAGE;
        let tlk = SivKey::generate_256();
        let class_a = SivKey::generate_256();
        let class_c = SivKey::generate_256();
        let item_key = SivKey::generate_256();

        let tlk_rec = synckey_record(
            zone,
            "tlk-1",
            "tlk",
            &wrap_ckks_key(&tlk, &tlk).unwrap(),
            None,
        );
        let class_a_rec = synckey_record(
            zone,
            "classA-1",
            "classA",
            &wrap_ckks_key(&tlk, &class_a).unwrap(),
            Some("tlk-1"),
        );
        let class_c_rec = synckey_record(
            zone,
            "classC-1",
            "classC",
            &wrap_ckks_key(&tlk, &class_c).unwrap(),
            Some("tlk-1"),
        );

        let mut entry = plist::Dictionary::new();
        entry.insert("labl".into(), plist::Value::String("PCS iMessage - 42".into()));
        entry.insert("agrp".into(), plist::Value::String(PCS_ACCESS_GROUP.into()));
        let mut der = vec![0x30, 0x42, 0x04, 0x40];
        der.extend_from_slice(&[0x11; 32]);
        der.extend_from_slice(&[0x22; 32]);
        entry.insert("v_Data".into(), plist::Value::Data(der.clone()));
        let mut bplist = Vec::new();
        plist::to_writer_binary(&mut bplist, &plist::Value::Dictionary(entry)).unwrap();

        let enc = EncItem {
            uuid: "pcs-item-1".into(),
            gen: 1,
            pcspublickey: Some(vec![0x11; 32]),
            data: Vec::new(),
            pcsservice: Some(10),
            pcspublicidentity: Some(vec![0xAB; 32]),
            parent_key_id: "classC-1".into(),
            wrappedkey: String::new(),
            encver: 2,
            aad_fields: BTreeMap::new(),
        }
        .encrypt_v2(&class_c, &item_key, &[0x05; 16], &bplist)
        .unwrap();

        let item_rec = Record {
            record_identifier: Some(mk_rec_id(zone, "pcs-item-1")),
            r#type: Some(crate::cloudkit_proto::record::Type {
                name: Some("item".into()),
            }),
            record_field: vec![
                bytes_field("data", &enc.data),
                int_field("encver", 2),
                int_field("gen", 1),
                ref_field("parentkeyref", zone, "classC-1"),
                bytes_field("pcspublicidentity", &[0xAB; 32]),
                bytes_field("pcspublickey", &[0x11; 32]),
                int_field("pcsservice", 10),
                str_field("wrappedkey", &enc.wrappedkey),
            ],
            ..Default::default()
        };

        let (hierarchy, items) =
            decrypt_zone_records(zone, &[tlk_rec, class_a_rec, class_c_rec, item_rec], &tlk)
                .unwrap();
        assert_eq!(hierarchy.tlk_uuid, "tlk-1");
        assert_eq!(hierarchy.class_a_uuid.as_deref(), Some("classA-1"));
        assert_eq!(hierarchy.class_c_uuid.as_deref(), Some("classC-1"));
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label.as_deref(), Some("PCS iMessage - 42"));
        assert_eq!(items[0].v_data.as_deref(), Some(der.as_slice()));
    }

    #[test]
    fn ckks_aad_encodes_date_rfc3339_and_double_as_u64_le() {
        assert_eq!(format_unix_rfc3339_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339_secs(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_unix_rfc3339_secs(1_709_251_199), "2024-02-29T23:59:59Z");

        let rec = Record {
            record_identifier: Some(mk_rec_id(ZONE_PROTECTED_CLOUD_STORAGE, "item-date-1")),
            r#type: Some(crate::cloudkit_proto::record::Type {
                name: Some("item".into()),
            }),
            record_field: vec![
                bytes_field("data", &[0u8; 32]),
                int_field("encver", 2),
                int_field("gen", 1),
                ref_field("parentkeyref", ZONE_PROTECTED_CLOUD_STORAGE, "classC-1"),
                str_field("wrappedkey", "AAAA"),
                crate::cloudkit_proto::record::Field {
                    identifier: Some(FieldId {
                        name: Some("customDate".into()),
                    }),
                    value: Some(FieldValue {
                        date_value: Some(crate::cloudkit_proto::Date {
                            time: Some(1_700_000_000.75),
                        }),
                        ..Default::default()
                    }),
                },
                crate::cloudkit_proto::record::Field {
                    identifier: Some(FieldId {
                        name: Some("customDouble".into()),
                    }),
                    value: Some(FieldValue {
                        double_value: Some(42.9),
                        ..Default::default()
                    }),
                },
            ],
            ..Default::default()
        };
        let enc = record_to_enc_item(&rec).unwrap();
        assert_eq!(
            enc.aad_fields.get("customDate").map(Vec::as_slice),
            Some(&b"2023-11-14T22:13:20Z"[..])
        );
        assert_eq!(
            enc.aad_fields.get("customDouble").map(Vec::as_slice),
            Some(&42u64.to_le_bytes()[..])
        );
    }
}
