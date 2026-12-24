//! MessageEncryptedV3 `msgProto` field payload parsing. The decrypted field
//! is gzip-compressed; the inner protobuf carries the message text in field 3
//! and `streamtyped` `NSAttributedString` rich text in field 4.
//!
//! # Purpose
//!
//! Extracts readable message content from Messages-in-iCloud records:
//! a `MessageEncryptedV3` CloudKit record, once decrypted by the PCS/CKKS
//! chain (`src/cloud_records.rs`, `src/pcs*.rs`, `src/keychain*.rs`), carries a
//! `msgProto` field unpacked here.
//!
//! # Apple original
//!
//! Mirrors the record layout written by `MessagesCloudSync` (see
//! `docs/11-cloudkit-messages-and-pcs.md`). `msgProto` is a gzipped protobuf:
//! field 3 holds the plain-text body, and field 4 holds a `streamtyped`
//! `NSAttributedString` decoded via `crate::nsarchive::parse_streamtyped_attributed_string`.

use crate::error::{IMessageError, Result};
use flate2::read::GzDecoder;
use std::io::Read as _;

/// Gunzip the msgProto field value (inflated size capped).
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    if !data.starts_with(&[0x1f, 0x8b]) {
        return Err(IMessageError::CloudKit("msgProto not gzip".into()));
    }
    const MAX_INFLATED: u64 = 16 * 1024 * 1024;
    let mut out = Vec::new();
    GzDecoder::new(data)
        .take(MAX_INFLATED + 1)
        .read_to_end(&mut out)
        .map_err(|e| IMessageError::CloudKit(format!("gunzip: {}", e)))?;
    if out.len() as u64 > MAX_INFLATED {
        return Err(IMessageError::CloudKit("msgProto too large".into()));
    }
    Ok(out)
}

/// Extract the message text from a decrypted msgProto field: gunzip, then
/// field 3 (plain-text body), falling back to decoding the `streamtyped`
/// `NSAttributedString` in field 4 when field 3 is absent.
pub fn msgproto_text(msgproto_field: &[u8]) -> Result<Option<String>> {
    let inner = decode_msgproto(msgproto_field)?;
    let fields = parse_wire(&inner)?;
    for field in &fields {
        if field.number == 3 {
            if let WireValue::Bytes(b) = field.value {
                if let Ok(s) = String::from_utf8(b.to_vec()) {
                    if !s.is_empty() {
                        return Ok(Some(s));
                    }
                }
            }
        }
    }
    for field in &fields {
        if field.number == 4 {
            if let WireValue::Bytes(b) = field.value {
                if let Ok(attr) = crate::nsarchive::parse_streamtyped_attributed_string(b) {
                    if !attr.text.is_empty() {
                        return Ok(Some(attr.text));
                    }
                }
            }
        }
    }
    Ok(None)
}

/// Parse the `streamtyped` `NSAttributedString` blob in `msgProto` field 4.
pub fn msgproto_attributed_parsed(
    msgproto_field: &[u8],
) -> Result<Option<crate::nsarchive::StreamtypedAttributedString>> {
    let Some(raw) = msgproto_attributed(msgproto_field)? else {
        return Ok(None);
    };
    Ok(Some(crate::nsarchive::parse_streamtyped_attributed_string(&raw)?))
}

/// Extract plain UTF-8 message text from an Apple `streamtyped`
/// `NSAttributedString` blob (`chat.db` / `sms.db` `attributedBody` or
/// `message_summary_info` edit payloads).
pub fn parse_streamtyped_text(blob: &[u8]) -> Option<String> {
    crate::nsarchive::parse_streamtyped_attributed_string(blob)
        .ok()
        .map(|a| a.text)
        .filter(|s| !s.is_empty())
}

/// The attributed-string blob (field 4) — streamtyped NSAttributedString.
/// Returned raw for the nsarchive parser.
pub fn msgproto_attributed(msgproto_field: &[u8]) -> Result<Option<Vec<u8>>> {
    let inner = gunzip(msgproto_field)?;
    for field in parse_wire(&inner)? {
        if field.number == 4 {
            if let WireValue::Bytes(b) = field.value {
                return Ok(Some(b.to_vec()));
            }
        }
    }
    Ok(None)
}

/// One value in the strict protobuf wire parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireValue<'a> {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    Bytes(&'a [u8]),
}

/// One field in a Messages3 protobuf container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireField<'a> {
    pub number: u64,
    pub value: WireValue<'a>,
}

fn wire_error(message: &str) -> IMessageError {
    IMessageError::CloudKit(format!("bad Messages3 protobuf: {message}"))
}

fn read_varint(data: &[u8], offset: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = *data
            .get(*offset)
            .ok_or_else(|| wire_error("truncated varint"))?;
        *offset += 1;
        if index == 9 && byte > 1 {
            return Err(wire_error("varint overflow"));
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(wire_error("varint overflow"))
}

/// Parse every protobuf field, rejecting truncation, groups, and overflow.
pub fn parse_wire(data: &[u8]) -> Result<Vec<WireField<'_>>> {
    let mut fields = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let tag = read_varint(data, &mut offset)?;
        let number = tag >> 3;
        if number == 0 {
            return Err(wire_error("field number zero"));
        }
        let value = match tag & 7 {
            0 => WireValue::Varint(read_varint(data, &mut offset)?),
            1 => {
                let end = offset + 8;
                if end > data.len() {
                    return Err(wire_error("truncated fixed64"));
                }
                let value = u64::from_le_bytes(data[offset..end].try_into().unwrap());
                offset = end;
                WireValue::Fixed64(value)
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut offset)?)
                    .map_err(|_| wire_error("length overflow"))?;
                let end = offset
                    .checked_add(len)
                    .ok_or_else(|| wire_error("length overflow"))?;
                if end > data.len() {
                    return Err(wire_error("truncated bytes"));
                }
                let value = WireValue::Bytes(&data[offset..end]);
                offset = end;
                value
            }
            5 => {
                let end = offset + 4;
                if end > data.len() {
                    return Err(wire_error("truncated fixed32"));
                }
                let value = u32::from_le_bytes(data[offset..end].try_into().unwrap());
                offset = end;
                WireValue::Fixed32(value)
            }
            wire => return Err(wire_error(&format!("unsupported wire type {wire}"))),
        };
        fields.push(WireField { number, value });
    }
    Ok(fields)
}

/// Decode a raw or gzipped Messages3 container without decompressing other fields.
pub fn decode_msgproto(data: &[u8]) -> Result<Vec<u8>> {
    if data.starts_with(&[0x1f, 0x8b]) {
        gunzip(data)
    } else {
        Ok(data.to_vec())
    }
}

// ---------------------------------------------------------------------------
// Typed Messages-in-iCloud CloudKit record decoders
// ---------------------------------------------------------------------------

/// Decoded `MessageEncryptedV3` record from Messages-in-iCloud (`Messages3`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedMessageV3 {
    pub record_name: String,
    pub guid: Option<String>,
    pub text: Option<String>,
    pub attributed: Option<crate::nsarchive::StreamtypedAttributedString>,
    pub service: Option<String>,
    pub sender: Option<String>,
    pub chat_guid: Option<String>,
    pub timestamp: Option<u64>,
    pub date_delivered: Option<u64>,
    pub date_read: Option<u64>,
    pub flags: Option<u64>,
    pub reply_to_guid: Option<String>,
    pub balloon_bundle_id: Option<String>,
    pub balloon_payload: Option<Vec<u8>>,
    pub associated_message_type: Option<u32>,
    pub associated_message_guid: Option<String>,
    pub associated_message_emoji: Option<String>,
    pub attachment_guids: Vec<String>,
    pub extra_protos: Vec<(String, Vec<(u64, Vec<u8>)>)>,
}

/// Decoded `chatEncryptedv2` record from Messages-in-iCloud (`chatManateeZone`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedChatRecord {
    pub record_name: String,
    pub guid: Option<String>,
    pub chat_identifier: Option<String>,
    pub display_name: Option<String>,
    pub service_name: Option<String>,
    pub group_id: Option<String>,
    pub participants: Vec<String>,
    pub properties: Option<plist::Value>,
    pub proto_fields: Vec<(u64, Vec<u8>)>,
}

/// Decoded `attachmentEncryptedv2` / `Attachment` record from Messages-in-iCloud.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedAttachmentRecord {
    pub record_name: String,
    pub guid: Option<String>,
    pub filename: Option<String>,
    pub uti: Option<String>,
    pub mime_type: Option<String>,
    pub transfer_name: Option<String>,
    pub total_bytes: Option<u64>,
    pub user_info: Option<plist::Value>,
    pub metadata_plist: Option<plist::Value>,
}

/// Decoded `messageUpdateV1` record (synced edits, unsends, tapbacks).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedMessageUpdateRecord {
    pub record_name: String,
    pub message_guid: Option<String>,
    pub update_type: Option<u64>,
    pub part_index: u64,
    pub edited_text: Option<String>,
    pub is_retract: bool,
    pub timestamp_ns: Option<u64>,
    pub proto_bytes: Option<Vec<u8>>,
}

/// Decoded `recoverableDelete` record (Recently Deleted Messages).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedRecoverableDeleteRecord {
    pub record_name: String,
    pub deleted_guid: Option<String>,
    pub delete_date: Option<u64>,
}

fn find_field<'a>(fields: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_slice())
}

/// Decode a decrypted `MessageEncryptedV3` record (`msgProto`..`msgProto5`).
pub fn decode_message_v3_record(
    record_name: &str,
    fields: &[(String, Vec<u8>)],
) -> Result<ParsedMessageV3> {
    let mut out = ParsedMessageV3 {
        record_name: record_name.to_string(),
        ..Default::default()
    };
    if let Some(raw) = find_field(fields, "msgProto") {
        let inner = decode_msgproto(raw)?;
        for f in parse_wire(&inner)? {
            match (f.number, f.value) {
                (1, WireValue::Bytes(b)) => {
                    if let Ok(s) = std::str::from_utf8(b) {
                        out.guid = Some(s.to_string());
                    }
                }
                (2, WireValue::Varint(v)) => out.timestamp = Some(v),
                (3, WireValue::Bytes(b)) => {
                    if let Ok(s) = std::str::from_utf8(b) {
                        if !s.is_empty() {
                            out.text = Some(s.to_string());
                        }
                    }
                }
                (4, WireValue::Bytes(b)) => {
                    for aguid in extract_streamtyped_attachment_guids(b) {
                        if !out
                            .attachment_guids
                            .iter()
                            .any(|existing| existing.eq_ignore_ascii_case(&aguid))
                        {
                            out.attachment_guids.push(aguid);
                        }
                    }
                    if let Ok(attr) = crate::nsarchive::parse_streamtyped_attributed_string(b) {
                        if out.text.is_none() && !attr.text.is_empty() {
                            out.text = Some(attr.text.clone());
                        }
                        out.attributed = Some(attr);
                    }
                }
                (5, WireValue::Bytes(b)) => {
                    if let Ok(s) = std::str::from_utf8(b) {
                        let t = s.trim();
                        if !t.is_empty() {
                            if t.contains('.') && !t.contains('@') && !t.starts_with('+') {
                                out.balloon_bundle_id = Some(t.to_string());
                            } else {
                                out.sender = Some(t.to_string());
                            }
                        }
                    }
                }
                (6, WireValue::Varint(v)) => out.flags = Some(v),
                (6, WireValue::Bytes(b)) if !b.is_empty() => {
                    out.balloon_payload = Some(b.to_vec());
                }
                (7, WireValue::Bytes(b)) => {
                    if !b.starts_with(b"bplist00") {
                        if let Ok(s) = std::str::from_utf8(b) {
                            let t = s.trim();
                            if !t.is_empty() {
                                out.chat_guid = Some(t.to_string());
                            }
                        }
                    }
                }
                (9, WireValue::Varint(v)) if v > 0 => out.date_delivered = Some(v),
                (13, WireValue::Varint(v)) if v > 0 => out.date_read = Some(v),
                (15, WireValue::Varint(v)) if v > 0 => {
                    out.associated_message_type = u32::try_from(v).ok();
                }
                (16, WireValue::Bytes(b)) => {
                    if let Ok(s) = std::str::from_utf8(b) {
                        let t = s.trim();
                        if !t.is_empty() {
                            out.associated_message_guid = Some(t.to_string());
                        }
                    }
                }
                (n, WireValue::Bytes(b)) if n >= 20 => {
                    if out.associated_message_emoji.is_none() {
                        if let Some(emoji) = looks_like_tapback_emoji(b) {
                            out.associated_message_emoji = Some(emoji);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    for key in ["msgProto2", "msgProto3", "msgProto4", "msgProto5"] {
        if let Some(raw) = find_field(fields, key) {
            if let Ok(inner) = decode_msgproto(raw) {
                if let Ok(wf) = parse_wire(&inner) {
                    let mut parsed_sub = Vec::new();
                    for f in wf {
                        match f.value {
                            WireValue::Bytes(b) => {
                                if key == "msgProto4" && f.number == 4 {
                                    if let Ok(s) = std::str::from_utf8(b) {
                                        out.service = Some(s.to_string());
                                    }
                                }
                                if key == "msgProto2" && (f.number == 2 || (f.number == 1 && out.reply_to_guid.is_none())) {
                                    if let Ok(s) = std::str::from_utf8(b) {
                                        let t = strip_associated_guid_prefix(s.trim());
                                        if !t.is_empty() {
                                            out.reply_to_guid = Some(t.to_string());
                                        }
                                    }
                                }
                                if key == "msgProto2"
                                    && matches!(out.associated_message_type, Some(2006) | Some(3006))
                                    && out.associated_message_emoji.is_none()
                                {
                                    if let Some(emoji) = looks_like_tapback_emoji(b) {
                                        out.associated_message_emoji = Some(emoji);
                                    }
                                }
                                parsed_sub.push((f.number, b.to_vec()));
                            }
                            WireValue::Varint(v) => {
                                parsed_sub.push((f.number, v.to_le_bytes().to_vec()));
                            }
                            WireValue::Fixed64(v) => {
                                parsed_sub.push((f.number, v.to_le_bytes().to_vec()));
                            }
                            WireValue::Fixed32(v) => {
                                parsed_sub.push((f.number, v.to_le_bytes().to_vec()));
                            }
                        }
                    }
                    out.extra_protos.push((key.to_string(), parsed_sub));
                }
            }
        }
    }
    if matches!(out.associated_message_type, Some(2006) | Some(3006)) {
        if out.associated_message_emoji.is_none() {
            for k in ["ame", "associatedMessageEmoji"] {
                if let Some(raw) = find_field(fields, k) {
                    if let Some(s) = decode_ck_string(raw) {
                        let t = s.trim();
                        if !t.is_empty() {
                            out.associated_message_emoji = Some(t.to_string());
                            break;
                        }
                    }
                }
            }
        }
        if out.associated_message_emoji.is_none() {
            if let Some(ref text) = out.text {
                out.associated_message_emoji = extract_tapback_emoji_from_text(text);
            }
        }
    }
    Ok(out)
}

fn looks_like_tapback_emoji(b: &[u8]) -> Option<String> {
    if b.is_empty() || b.len() > 32 {
        return None;
    }
    let s = std::str::from_utf8(b).ok()?.trim();
    if s.is_empty() || s.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
        return None;
    }
    // Custom emoji tapbacks contain non-ASCII Unicode scalars (not GUIDs/ASCII tokens).
    if s.chars().any(|c| !c.is_ascii()) && s.chars().count() <= 8 {
        return Some(s.to_string());
    }
    None
}

/// Extract the custom emoji from Apple's localized tapback fallback text
/// (`"Reacted <emoji> to ..."` or `"Removed <emoji> from ..."`).
pub fn extract_tapback_emoji_from_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    for (prefix, sep) in [("Reacted ", " to "), ("Removed ", " from ")] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            if let Some(idx) = rest.find(sep) {
                let candidate = rest[..idx].trim();
                if !candidate.is_empty() && candidate.len() <= 32 {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

fn decode_ck_string(v: &[u8]) -> Option<String> {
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

fn push_unique_participant(out: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return;
    }
    if !out.iter().any(|p| p.eq_ignore_ascii_case(trimmed)) {
        out.push(trimmed.to_string());
    }
}

/// Decode a decrypted `chatEncryptedv2` record (`guid`, `proto001`, `prop001`,
/// `displayName`, `groupID`, `participants`).
pub fn decode_chat_record(
    record_name: &str,
    fields: &[(String, Vec<u8>)],
) -> Result<ParsedChatRecord> {
    let mut out = ParsedChatRecord {
        record_name: record_name.to_string(),
        ..Default::default()
    };
    if let Some(g) = find_field(fields, "guid") {
        out.guid = decode_ck_string(g);
    }
    if let Some(cid) = find_field(fields, "cid")
        .or_else(|| find_field(fields, "chatID"))
        .or_else(|| find_field(fields, "chatIdentifier"))
    {
        out.chat_identifier = decode_ck_string(cid);
    }
    if let Some(dn) = find_field(fields, "displayName")
        .or_else(|| find_field(fields, "dn"))
        .or_else(|| find_field(fields, "name"))
    {
        out.display_name = decode_ck_string(dn);
    }
    if let Some(gid) = find_field(fields, "groupID")
        .or_else(|| find_field(fields, "groupId"))
        .or_else(|| find_field(fields, "gid"))
        .or_else(|| find_field(fields, "ogid"))
    {
        out.group_id = decode_ck_string(gid);
    }
    if let Some(svc) = find_field(fields, "svc").or_else(|| find_field(fields, "serviceName")) {
        out.service_name = decode_ck_string(svc);
    }
    if let Some(parts) = find_field(fields, "participants")
        .or_else(|| find_field(fields, "ptcpts"))
        .or_else(|| find_field(fields, "p"))
    {
        if let Ok(val) = plist::from_bytes::<plist::Value>(parts) {
            if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(s) = item.as_string() {
                        push_unique_participant(&mut out.participants, s);
                    }
                }
            }
        } else if let Some(s) = decode_ck_string(parts) {
            for tok in s.split([',', ';']) {
                push_unique_participant(&mut out.participants, tok);
            }
        }
    }
    for prop_key in ["prop001", "prop"] {
        if let Some(prop) = find_field(fields, prop_key) {
            if let Ok(val) = plist::from_bytes::<plist::Value>(prop) {
                if let Some(d) = val.as_dictionary() {
                    if out.display_name.is_none() {
                        if let Some(name) = d
                            .get("displayName")
                            .or_else(|| d.get("dn"))
                            .and_then(plist::Value::as_string)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            out.display_name = Some(name.to_string());
                        }
                    }
                    if out.group_id.is_none() {
                        if let Some(gid) = d
                            .get("groupID")
                            .or_else(|| d.get("groupId"))
                            .and_then(plist::Value::as_string)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            out.group_id = Some(gid.to_string());
                        }
                    }
                    if out.chat_identifier.is_none() {
                        if let Some(cid) = d
                            .get("chatIdentifier")
                            .or_else(|| d.get("chatID"))
                            .and_then(plist::Value::as_string)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            out.chat_identifier = Some(cid.to_string());
                        }
                    }
                    if out.guid.is_none() {
                        if let Some(g) = d
                            .get("guid")
                            .and_then(plist::Value::as_string)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            out.guid = Some(g.to_string());
                        }
                    }
                    for key in ["participants", "handleIDs", "handles", "p"] {
                        if let Some(arr) = d.get(key).and_then(plist::Value::as_array) {
                            for item in arr {
                                if let Some(s) = item.as_string() {
                                    push_unique_participant(&mut out.participants, s);
                                }
                            }
                        }
                    }
                }
                if out.properties.is_none() {
                    out.properties = Some(val);
                }
            }
        }
    }
    if let Some(raw) = find_field(fields, "proto001") {
        let inner = decode_msgproto(raw)?;
        for f in parse_wire(&inner)? {
            if let WireValue::Bytes(b) = f.value {
                if f.number == 1 && out.guid.is_none() {
                    out.guid = std::str::from_utf8(b)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                } else if f.number == 2 && out.chat_identifier.is_none() {
                    out.chat_identifier = std::str::from_utf8(b)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                } else if f.number == 3 && out.service_name.is_none() {
                    out.service_name = std::str::from_utf8(b)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                } else if f.number == 4 && out.display_name.is_none() {
                    out.display_name = std::str::from_utf8(b)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                } else if f.number == 5 && out.group_id.is_none() {
                    out.group_id = std::str::from_utf8(b)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                } else if f.number >= 6 {
                    if let Ok(s) = std::str::from_utf8(b) {
                        let t = s.trim();
                        if t.contains('@')
                            || t.starts_with('+')
                            || t.starts_with("tel:")
                            || t.starts_with("mailto:")
                        {
                            push_unique_participant(&mut out.participants, t);
                        }
                    } else if let Ok(sub) = parse_wire(b) {
                        for sf in sub {
                            if let WireValue::Bytes(sb) = sf.value {
                                if let Ok(s) = std::str::from_utf8(sb) {
                                    let t = s.trim();
                                    if t.contains('@')
                                        || t.starts_with('+')
                                        || t.starts_with("tel:")
                                        || t.starts_with("mailto:")
                                    {
                                        push_unique_participant(&mut out.participants, t);
                                    }
                                }
                            }
                        }
                    }
                }
                out.proto_fields.push((f.number, b.to_vec()));
            }
        }
    }
    Ok(out)
}

/// Decode a decrypted `attachmentEncryptedv2` / `attachment` record (`cm` gzipped or raw
/// bplist + optional `ui` user info).
pub fn decode_attachment_record(
    record_name: &str,
    fields: &[(String, Vec<u8>)],
) -> Result<ParsedAttachmentRecord> {
    let mut out = ParsedAttachmentRecord {
        record_name: record_name.to_string(),
        ..Default::default()
    };
    if let Some(cm) = find_field(fields, "cm") {
        let inflated = decode_msgproto(cm).unwrap_or_else(|_| cm.to_vec());
        let bp_slice = if inflated.starts_with(b"bplist00") {
            inflated.as_slice()
        } else if let Some(pos) = inflated.windows(8).position(|w| w == b"bplist00") {
            &inflated[pos..]
        } else {
            inflated.as_slice()
        };
        if let Ok(val) = plist::from_bytes::<plist::Value>(bp_slice) {
            if let Some(d) = val.as_dictionary() {
                out.guid = d
                    .get("aguid")
                    .or_else(|| d.get("g"))
                    .or_else(|| d.get("guid"))
                    .and_then(plist::Value::as_string)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.filename = d
                    .get("fn")
                    .or_else(|| d.get("f"))
                    .or_else(|| d.get("filename"))
                    .or_else(|| d.get("tn"))
                    .and_then(plist::Value::as_string)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.uti = d
                    .get("t")
                    .or_else(|| d.get("u"))
                    .or_else(|| d.get("uti"))
                    .and_then(plist::Value::as_string)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.mime_type = d
                    .get("mimet")
                    .or_else(|| d.get("m"))
                    .or_else(|| d.get("mimeType"))
                    .and_then(plist::Value::as_string)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.transfer_name = d
                    .get("tn")
                    .or_else(|| d.get("transferName"))
                    .or_else(|| d.get("fn"))
                    .and_then(plist::Value::as_string)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.total_bytes = d
                    .get("tb")
                    .or_else(|| d.get("size"))
                    .and_then(|v| {
                        v.as_unsigned_integer()
                            .or_else(|| v.as_signed_integer().and_then(|i| u64::try_from(i).ok()))
                    });
            }
            out.metadata_plist = Some(val);
        }
    }
    if let Some(ui) = find_field(fields, "ui") {
        let inflated = decode_msgproto(ui).unwrap_or_else(|_| ui.to_vec());
        out.user_info = plist::from_bytes::<plist::Value>(&inflated).ok();
    }
    Ok(out)
}

/// Strip Apple's `p:0/` or `bp:` part prefix from an `associated_message_guid` or `thread_originator_guid`.
pub fn strip_associated_guid_prefix(raw: &str) -> &str {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("bp:") {
        return rest.trim();
    }
    if let Some(rest) = s.strip_prefix("p:") {
        if let Some((_, guid)) = rest.split_once('/') {
            return guid.trim();
        }
    }
    s
}

/// Scan a raw Apple `streamtyped` `NSAttributedString` blob for
/// `__kIMFileTransferGUIDAttributeName` attachment GUIDs (`at_0_<UUID>` or `<UUID>`).
pub fn extract_streamtyped_attachment_guids(blob: &[u8]) -> Vec<String> {
    const MARKER: &[u8] = b"__kIMFileTransferGUIDAttributeName";
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = blob[start..].windows(MARKER.len()).position(|w| w == MARKER) {
        let after = start + rel + MARKER.len();
        let window_end = (after + 160).min(blob.len());
        let window = &blob[after..window_end];
        // In streamtyped, the attribute value NSString follows either:
        // - `+<len><utf8>` (inline NSString), or
        // - `<0x96><len><utf8>` (backreferenced NSString class, e.g. `86 92 84 96 96 29 at_0_<UUID>`).
        let mut found = false;
        for i in 0..window.len() {
            if (window[i] == b'+' || window[i] == 0x96) && i + 2 < window.len() {
                let len = window[i + 1] as usize;
                if (16..=80).contains(&len) && i + 2 + len <= window.len() {
                    if let Ok(s) = std::str::from_utf8(&window[i + 2..i + 2 + len]) {
                        let cand = s.trim();
                        if is_plausible_transfer_guid(cand)
                            && !out.iter().any(|e: &String| e.eq_ignore_ascii_case(cand))
                        {
                            out.push(cand.to_string());
                            found = true;
                            break;
                        }
                    }
                }
            }
        }
        // Fallback: scan directly for `at_<part>_<UUID>` inside the window.
        if !found {
            if let Some(at_pos) = window.windows(3).position(|w| w == b"at_") {
                let end = window[at_pos..]
                    .iter()
                    .position(|b| !(b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'))
                    .map_or(window.len(), |n| at_pos + n);
                if let Ok(s) = std::str::from_utf8(&window[at_pos..end]) {
                    let cand = s.trim();
                    if is_plausible_transfer_guid(cand)
                        && !out.iter().any(|e: &String| e.eq_ignore_ascii_case(cand))
                    {
                        out.push(cand.to_string());
                    }
                }
            }
        }
        start = after;
    }
    out
}

fn is_plausible_transfer_guid(s: &str) -> bool {
    let core = if let Some(rest) = s.strip_prefix("at_") {
        rest.split_once('_').map_or(rest, |(_, u)| u)
    } else {
        s
    };
    core.len() >= 16
        && core.contains('-')
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Decode a decrypted `messageUpdateV1` record (historical edits and unsends).
pub fn decode_message_update_record(
    record_name: &str,
    fields: &[(String, Vec<u8>)],
) -> Result<ParsedMessageUpdateRecord> {
    let mut out = ParsedMessageUpdateRecord {
        record_name: record_name.to_string(),
        ..Default::default()
    };
    if let Some(g) = find_field(fields, "guid").or_else(|| find_field(fields, "mguid")) {
        if let Some(s) = decode_ck_string(g) {
            out.message_guid = Some(s);
        }
    }
    let raw = find_field(fields, "proto001")
        .or_else(|| find_field(fields, "msgUpdate"))
        .or_else(|| find_field(fields, "m"));
    if let Some(bytes) = raw {
        let inner = decode_msgproto(bytes)?;
        for f in parse_wire(&inner)? {
            match (f.number, f.value) {
                (1, WireValue::Bytes(b)) => {
                    if let Ok(s) = std::str::from_utf8(b) {
                        let t = s.trim();
                        if !t.is_empty() {
                            out.message_guid = Some(t.to_owned());
                        }
                    }
                }
                (2, WireValue::Varint(v)) => out.update_type = Some(v),
                (3, WireValue::Varint(v)) => {
                    if v < 1024 {
                        out.part_index = v;
                    } else if out.timestamp_ns.is_none() {
                        out.timestamp_ns = Some(v);
                    }
                }
                (4, WireValue::Varint(v)) if out.timestamp_ns.is_none() && v > 0 => {
                    out.timestamp_ns = Some(v);
                }
                (3 | 4 | 5 | 6, WireValue::Bytes(b)) if out.edited_text.is_none() && !b.is_empty() => {
                    if let Some(t) = decode_edited_body_bytes(b, out.message_guid.as_deref()) {
                        out.edited_text = Some(t);
                    }
                }
                _ => {}
            }
        }
        out.proto_bytes = Some(inner);
    }
    if out.edited_text.is_none() {
        for k in ["editedBody", "eb", "text"] {
            if let Some(raw_eb) = find_field(fields, k) {
                if let Some(t) = decode_edited_body_bytes(raw_eb, out.message_guid.as_deref()) {
                    out.edited_text = Some(t);
                    break;
                }
            }
        }
    }
    out.is_retract = out.update_type == Some(2);
    Ok(out)
}

fn decode_edited_body_bytes(bytes: &[u8], msg_guid: Option<&str>) -> Option<String> {
    if let Ok(attr) = crate::nsarchive::parse_streamtyped_attributed_string(bytes) {
        let t = attr.text.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Ok(nested) = parse_wire(bytes) {
        for f in nested {
            if let WireValue::Bytes(sub) = f.value {
                if let Ok(attr) = crate::nsarchive::parse_streamtyped_attributed_string(sub) {
                    let t = attr.text.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
        }
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        let t = s.trim();
        if !t.is_empty()
            && !t.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
            && msg_guid.is_none_or(|g| !g.eq_ignore_ascii_case(t))
        {
            return Some(t.to_string());
        }
    }
    None
}

/// Decode a decrypted `recoverableDelete` record.
pub fn decode_recoverable_delete_record(
    record_name: &str,
    fields: &[(String, Vec<u8>)],
) -> Result<ParsedRecoverableDeleteRecord> {
    let mut out = ParsedRecoverableDeleteRecord {
        record_name: record_name.to_string(),
        ..Default::default()
    };
    if let Some(g) = find_field(fields, "guid").or_else(|| find_field(fields, "m")) {
        if let Ok(s) = std::str::from_utf8(g) {
            out.deleted_guid = Some(s.to_string());
        } else if let Ok(inner) = decode_msgproto(g) {
            for f in parse_wire(&inner).unwrap_or_default() {
                match (f.number, f.value) {
                    (1, WireValue::Bytes(b)) => out.deleted_guid = std::str::from_utf8(b).ok().map(str::to_owned),
                    (2, WireValue::Varint(v)) => out.delete_date = Some(v),
                    _ => {}
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;

    #[test]
    fn msgproto_text_roundtrip() {
        // proto: field1 varint=1, field3 bytes "Test"
        let inner = [0x08, 0x01, 0x1a, 0x04, b'T', b'e', b's', b't'];
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&inner).unwrap();
        let gz = enc.finish().unwrap();
        let text = msgproto_text(&gz).unwrap();
        assert_eq!(text.as_deref(), Some("Test"));
    }

    #[test]
    fn parses_msgproto3_shape() {
        let inner = [0x10, 0x00, 0x18, 0x00];
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&inner).unwrap();
        let compressed = enc.finish().unwrap();
        let inner = decode_msgproto(&compressed).unwrap();
        let fields = parse_wire(&inner).unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].number, 2);
        assert_eq!(fields[1].number, 3);
        assert!(matches!(fields[0].value, WireValue::Varint(0)));
        assert!(matches!(fields[1].value, WireValue::Varint(0)));
    }

    #[test]
    fn parses_msgproto4_shape() {
        let mut inner = vec![0x22, 0x08];
        inner.extend_from_slice(b"iMessage");
        inner.extend_from_slice(&[0x28, 0x00, 0x30, 0x00, 0x3a, 0x17]);
        inner.resize(inner.len() + 23, 0);
        inner.extend_from_slice(&[0x40, 0x00]);
        let fields = parse_wire(&inner).unwrap();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0].number, 4);
        assert!(matches!(fields[0].value, WireValue::Bytes(b"iMessage")));
        assert_eq!(fields[3].number, 7);
        assert!(matches!(fields[3].value, WireValue::Bytes(bytes) if bytes.len() == 23));
        assert_eq!(fields[4].number, 8);
    }

    #[test]
    fn parses_raw_msgproto2_shape() {
        let mut inner = vec![0x12, 45];
        inner.resize(inner.len() + 45, 0);
        let inner = decode_msgproto(&inner).unwrap();
        let fields = parse_wire(&inner).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].number, 2);
        assert!(matches!(fields[0].value, WireValue::Bytes(bytes) if bytes.len() == 45));
    }

    #[test]
    fn rejects_bad_wire_data() {
        assert!(parse_wire(&[0x00]).is_err());
        assert!(parse_wire(&[0x0b, 0x01]).is_err());
        assert!(parse_wire(&[0x12, 0x02, 0x01]).is_err());
        assert!(parse_wire(&[0x09, 0x01]).is_err());
        assert!(parse_wire(&[0x0d, 0x01]).is_err());
        assert!(parse_wire(&[0x08, 0x80]).is_err());
        assert!(
            parse_wire(&[0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02])
                .is_err()
        );
    }

    #[test]
    fn msgproto_falls_back_to_streamtyped_and_decodes_typed_records() {
        let st = crate::nsarchive::encode_streamtyped_attributed_string("Rich body", &[]);
        // proto: field 1 guid "G1", field 4 streamtyped bytes (no field 3)
        let mut inner = vec![0x0a, 0x02, b'G', b'1', 0x22];
        let mut len = st.len();
        while len >= 0x80 {
            inner.push((len as u8 & 0x7f) | 0x80);
            len >>= 7;
        }
        inner.push(len as u8);
        inner.extend_from_slice(&st);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&inner).unwrap();
        let gz = enc.finish().unwrap();

        assert_eq!(msgproto_text(&gz).unwrap().as_deref(), Some("Rich body"));
        let msg = decode_message_v3_record("rec1", &[("msgProto".into(), gz)]).unwrap();
        assert_eq!(msg.guid.as_deref(), Some("G1"));
        assert_eq!(msg.text.as_deref(), Some("Rich body"));
        assert!(msg.attributed.is_some());

        // Attachment record with `cm` bplist
        let mut cm = plist::Dictionary::new();
        cm.insert("g".into(), plist::Value::String("ATT-1".into()));
        cm.insert("f".into(), plist::Value::String("photo.jpg".into()));
        cm.insert("m".into(), plist::Value::String("image/jpeg".into()));
        let mut cm_bytes = Vec::new();
        plist::to_writer_binary(&mut cm_bytes, &plist::Value::Dictionary(cm)).unwrap();
        let att = decode_attachment_record("att1", &[("cm".into(), cm_bytes)]).unwrap();
        assert_eq!(att.guid.as_deref(), Some("ATT-1"));
        assert_eq!(att.filename.as_deref(), Some("photo.jpg"));
        assert_eq!(att.mime_type.as_deref(), Some("image/jpeg"));

        // Chat record
        let chat_proto = [0x0a, 0x04, b'C', b'H', b'A', b'T', 0x22, 0x04, b'T', b'e', b'a', b'm'];
        let chat = decode_chat_record("chat1", &[("proto001".into(), chat_proto.to_vec())]).unwrap();
        assert_eq!(chat.guid.as_deref(), Some("CHAT"));
        assert_eq!(chat.display_name.as_deref(), Some("Team"));

        // Streamtyped backreferenced NSString transfer GUID (`86 92 84 96 96 <len> at_0_<UUID>`)
        let mut st_att = b"__kIMFileTransferGUIDAttributeName".to_vec();
        st_att.extend_from_slice(&[0x86, 0x92, 0x84, 0x96, 0x96, 0x29]);
        st_att.extend_from_slice(b"at_0_11111111-2222-3333-4444-555555555555");
        st_att.extend_from_slice(&[0x86, 0x92]);
        assert_eq!(
            extract_streamtyped_attachment_guids(&st_att),
            vec!["at_0_11111111-2222-3333-4444-555555555555".to_string()]
        );
    }

    #[test]
    fn decodes_custom_emoji_tapback_and_message_update_records() {
        // Emoji tapback (`associated_message_type = 2006`) parsed from "Reacted 🔥 to ..."
        let text = "Reacted 🔥 to “hello”";
        let mut inner = vec![0x0a, 0x04, b'T', b'B', b'-', b'1'];
        inner.push(0x1a);
        inner.push(text.len() as u8);
        inner.extend_from_slice(text.as_bytes());
        // field 15 (0x78) varint 2006 (0xd6, 0x0f)
        inner.extend_from_slice(&[0x78, 0xd6, 0x0f]);
        // field 16 (0x82, 0x01) target guid "p:0/MSG-1"
        let ag = b"p:0/MSG-1";
        inner.extend_from_slice(&[0x82, 0x01, ag.len() as u8]);
        inner.extend_from_slice(ag);
        let parsed = decode_message_v3_record("tb1", &[("msgProto".into(), inner)]).unwrap();
        assert_eq!(parsed.associated_message_type, Some(2006));
        assert_eq!(parsed.associated_message_emoji.as_deref(), Some("🔥"));

        // MessageUpdateV1 edit with streamtyped edited body
        let st_edit = crate::nsarchive::encode_streamtyped_attributed_string("Edited text!", &[]);
        let mut upd = vec![0x0a, 0x05, b'M', b'S', b'G', b'-', b'1', 0x10, 0x01, 0x22];
        let mut len = st_edit.len();
        while len >= 0x80 {
            upd.push((len as u8 & 0x7f) | 0x80);
            len >>= 7;
        }
        upd.push(len as u8);
        upd.extend_from_slice(&st_edit);
        let u_edit = decode_message_update_record("u1", &[("proto001".into(), upd)]).unwrap();
        assert_eq!(u_edit.message_guid.as_deref(), Some("MSG-1"));
        assert_eq!(u_edit.update_type, Some(1));
        assert!(!u_edit.is_retract);
        assert_eq!(u_edit.edited_text.as_deref(), Some("Edited text!"));

        // MessageUpdateV1 retract (`update_type = 2`)
        let ret = vec![0x0a, 0x05, b'M', b'S', b'G', b'-', b'1', 0x10, 0x02];
        let u_ret = decode_message_update_record("u2", &[("proto001".into(), ret)]).unwrap();
        assert_eq!(u_ret.message_guid.as_deref(), Some("MSG-1"));
        assert!(u_ret.is_retract);
    }
}
