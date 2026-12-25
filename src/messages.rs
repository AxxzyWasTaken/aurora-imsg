//! Madrid messaging envelope, Legacy Pair (`E = "pair"`), deterministic `bplist00`
//! writer, inline P-256 arithmetic, and [`Messenger`] orchestration (`src/messages.rs`).
//!
//! # Responsibilities
//!
//! - [`p256`]: Pure-Rust `num-bigint` secp256r1 curve arithmetic, Apple compact
//!   `y <= p - y` decompression, ECDH, RFC 6979 deterministic ECDSA signing, and
//!   raw/DER signature verification.
//! - [`BValue`] & [`write_bplist`]: Deterministic Apple `bplist00` binary plist
//!   encoder supporting integers, floats, CoreData dates, ASCII/UTF-16 strings,
//!   raw data, `NSKeyedArchiver` UIDs, arrays, and dictionaries.
//! - [`gzip_compress`] & [`gzip_decompress`]: Zlib level-9 (`mtime = 0`) gzip
//!   compression and size-bounded decompression (anti-gzip-bomb protection).
//! - [`oaep_sha1_encode`] & [`oaep_sha1_decode`]: RFC 8017 EME-OAEP (SHA-1 /
//!   MGF1-SHA1) used by Legacy Pair encryption and NAC validation requests.
//! - [`IdsMessageIdentity`] & [`IdsPublicIdentity`]: 249-byte ASN.1 DER device
//!   identity (P-256 signing + RSA-1280 encryption) and Legacy Pair seal/open.
//! - [`IMMessage`], [`DeviceTarget`], [`PeerCapabilities`], [`MinEncryption`],
//!   [`ReceivedEvent`], and [`Messenger`]: `c = 96` `id-query`, `c = 100..190`
//!   dispatch, `c = 255` status `5032` retry, MMCS attachment upload/download,
//!   and strict no-downgrade PQ3/Tetra -> NGM-EC -> Legacy Pair encryption.

use crate::apns::{ApnsNotification, Courier, CourierLifecycle, RsaPrivateKey};
use crate::error::{IMessageError, Result};
use crate::message_ops::{
    build_balloon, build_edit, build_group_photo, build_participant_change, build_reaction,
    build_rename, build_typing, build_unsend, build_url_preview, parse_ati_blob,
    parse_attachments_xml, parse_balloon_dict, parse_edit_or_unsend, parse_group_op,
    parse_part_guid, parse_reaction_dict, parse_typing_dict, render_attachment_xml, AttachmentXml,
    BalloonPayload, EditOrUnsend, EditPayload, GroupOp, GroupPhotoPayload, ParticipantChange,
    ReactionPayload, RenamePayload, RichTextRun, TypingPayload, UnsendPayload, UrlPreviewPayload,
};
use crate::mmcs_upload::MmcsConfig;
use crate::ngm::{
    parse_classical_prekey_data, parse_kt_loggable_device_identity, parse_public_device_identity,
    NgmIdentity,
};
use crate::ngm_ec::{open_ec, seal_ec, NgmOuterMessage, RecvCounterWindow};
use crate::tetra::{SessionEntry, TetraPrekeyBundle, TetraSessionStore};
use crate::tetra_session::{TetraConversationIds, TetraOutgoing, TetraSessionState};
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use base64::Engine as _;
use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read as _, Write as _};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::apns::{
    DEFAULT_APNS_TOPICS, TOPIC_FACETIME_MULTI, TOPIC_FACETIME_VIDEO, TOPIC_MADRID,
    TOPIC_PRIVATE_IDS, TOPIC_QUICKRELAY,
};

/// Default Apple iMessage Voice Message filename (`<FILE name="Audio Message.caf">`).
pub const AUDIO_MESSAGE_FILENAME: &str = "Audio Message.caf";

/// Apple Core Audio Format UTI for native iMessage Voice Messages.
pub const AUDIO_MESSAGE_UTI: &str = "com.apple.coreaudio-format";

/// Apple Core Audio Format MIME type for native iMessage Voice Messages.
pub const AUDIO_MESSAGE_MIME: &str = "audio/x-caf";

/// APNs Madrid receipt command for Delivered (`c = 101`).
pub const RECEIPT_DELIVERED: u8 = 101;

/// APNs Madrid receipt command for Read (`c = 102`).
pub const RECEIPT_READ: u8 = 102;

/// APNs Madrid receipt command for Played (`c = 103`, Audio Messages).
pub const RECEIPT_PLAYED: u8 = 103;

/// APNs Madrid receipt command for Saved (`c = 104`, Audio Messages).
pub const RECEIPT_SAVED: u8 = 104;

/// APNs Madrid command for delivery / decryption error NACK (`c = 120`).
pub const COMMAND_DELIVERY_ERROR: u64 = 120;

/// Apple Madrid `fR` status code for Tetra / PQ3 decryption failure (`fR = 200`).
pub const FAILURE_REASON_TETRA_DECRYPTION: u64 = 200;

/// ML-KEM-1024 ciphertext length required for a PQ3 initiation (`kem_encap`).
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

/// Per-peer cooldown between outbound `c = 120` Tetra decryption-error NACKs.
const TETRA_NACK_COOLDOWN: Duration = Duration::from_secs(30);

/// Maximum tracked `(peer_token, message_uuid)` pairs for `c = 120` NACK deduplication.
const TETRA_NACK_SEEN_CAP: usize = 256;

/// Default Apple IDS `id-query` endpoint URL.
pub const DEFAULT_ID_QUERY_URL: &str =
    "https://query.ess.apple.com/WebObjects/QueryService.woa/wa/query";

/// Short-lived MMCS `c = 151` authorization payload returned by
/// [`Messenger::request_attachment_download_auth`] so the blocking HTTP transfer
/// can run on a background worker thread without stalling APNs.
#[derive(Clone, Debug)]
pub struct MmcsDownloadAuth {
    pub auth_token: Option<String>,
    pub inline_cb: Option<Vec<u8>>,
    pub requestor_id: Option<String>,
}

fn compute_v1_file_signature(ciphertext: &[u8]) -> [u8; 21] {
    let mut hasher = Sha1::new();
    hasher.update(crate::mmcs_upload::FILE_SIG_SALTS);
    hasher.update(ciphertext);
    let digest = hasher.finalize();
    let mut out = [0u8; 21];
    out[0] = 0x81;
    out[1..21].copy_from_slice(&digest);
    out
}

fn has_recognized_media_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    // PNG, JPEG, GIF, PDF, ZIP, OGG, BMP, TIFF, AMR, CAF, MP3
    if data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(&[0xFF, 0xD8, 0xFF])
        || data.starts_with(b"GIF8")
        || data.starts_with(b"%PDF")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"OggS")
        || data.starts_with(b"#!AMR")
        || data.starts_with(b"caff")
        || data.starts_with(b"ID3")
        || data.starts_with(b"II*\x00")
        || data.starts_with(b"MM\x00*")
        || (data[0] == 0xFF && (data[1] & 0xE0) == 0xE0)
    {
        return true;
    }
    // RIFF (WEBP / WAVE / AVI)
    if data.len() >= 12
        && data.starts_with(b"RIFF")
        && (&data[8..12] == b"WEBP" || &data[8..12] == b"WAVE" || &data[8..12] == b"AVI ")
    {
        return true;
    }
    // ISOBMFF / QuickTime MOV / MP4 / M4A / HEIC / HEIF
    if data.len() >= 12 {
        let box_type = &data[4..8];
        if matches!(box_type, b"ftyp" | b"moov" | b"mdat" | b"wide" | b"free" | b"skip") {
            return true;
        }
    }
    false
}

/// Complete an MMCS attachment download and decryption using an authorization
/// obtained from [`Messenger::request_attachment_download_auth`].
pub fn finish_attachment_download(
    att: &AttachmentXml,
    mmcs_cfg: &MmcsConfig,
    auth: &MmcsDownloadAuth,
) -> Result<Vec<u8>> {
    let ct = finish_attachment_download_raw(att, mmcs_cfg, auth)?;
    let sig_matches = att.signature.len() == 21
        && att.signature[0] == 0x81
        && compute_v1_file_signature(&ct).as_slice() == att.signature.as_slice();
    let mut pt = crate::mmcs::decrypt_v1_attachment(&att.decryption_key, &ct);
    let is_gzip_mime = att
        .mime_type
        .as_deref()
        .is_some_and(|m| m.to_ascii_lowercase().contains("gzip"));
    if !is_gzip_mime && pt.starts_with(&[0x1f, 0x8b]) {
        if let Ok(unpacked) = gzip_decompress(&pt) {
            if !unpacked.is_empty() {
                pt = unpacked;
            }
        }
    }
    let size_ok = att.file_size == 0 || pt.len() as u64 == att.file_size;
    let magic_ok = has_recognized_media_magic(&pt);
    if !size_ok && !sig_matches && !magic_ok {
        let head_hex = hex::encode(&pt[..pt.len().min(8)]);
        return Err(IMessageError::Crypto(format!(
            "MMCS decrypted size {} != expected datasize {} (sig_ok={}, magic_hex={})",
            pt.len(),
            att.file_size,
            sig_matches,
            head_hex
        )));
    }
    if !size_ok {
        log::info!(
            "MMCS authentic attachment size {} differs from XML file_size {} (sig_ok={}, magic_ok={})",
            pt.len(),
            att.file_size,
            sig_matches,
            magic_ok
        );
    }
    Ok(pt)
}

/// Complete a raw MMCS download (without applying AES-256-CTR decryption) for
/// offloaded E2E-encrypted payloads that carry no extra MMCS symmetric key.
fn finish_attachment_download_raw(
    att: &AttachmentXml,
    mmcs_cfg: &MmcsConfig,
    auth: &MmcsDownloadAuth,
) -> Result<Vec<u8>> {
    let agent = crate::mmcs::mmcs_agent();
    let raw = if let Some(cb) = &auth.inline_cb {
        let auth_resp = prost::Message::decode(cb.as_slice()).map_err(|e| {
            IMessageError::Protocol(format!("MMCS c=151 AuthorizeGetResponse decode: {e}"))
        })?;
        crate::mmcs::download_raw_attachment_from_response(&agent, mmcs_cfg, &auth_resp)?
    } else {
        let token = auth.auth_token.as_deref().ok_or_else(|| {
            IMessageError::Network("timed out waiting for c=151 MMCS download token".into())
        })?;
        let owner = auth.requestor_id.as_deref().unwrap_or(&att.mmcs_owner);
        crate::mmcs::download_raw_attachment(
            &agent,
            mmcs_cfg,
            &att.mmcs_url,
            owner,
            &att.signature,
            token,
        )?
    };
    if att.file_size > 0 && raw.len() as u64 != att.file_size {
        return Err(IMessageError::Crypto(format!(
            "MMCS raw payload size {} != expected size {}",
            raw.len(),
            att.file_size
        )));
    }
    Ok(raw)
}

/// Remote MMCS payload pointer extracted from an oversized APNs `c=100`/`118`/`190`
/// envelope whose inline `"P"` bytes were offloaded to MMCS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffloadedPayloadRef {
    pub mmcs_url: String,
    pub mmcs_owner: String,
    pub signature: Vec<u8>,
    pub decryption_key: Option<[u8; 32]>,
    pub file_size: u64,
    pub auth_token: Option<String>,
}

fn parse_mmcs_key_value(val: &plist::Value) -> Option<[u8; 32]> {
    let raw = if let Some(b) = val.as_data() {
        b.to_vec()
    } else if let Some(s) = val.as_string() {
        let trimmed = s.trim();
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if clean.is_empty() {
            return None;
        }
        if clean.len() % 2 == 0 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(clean).ok()?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .ok()?
        }
    } else {
        return None;
    };
    if raw.len() == 32 {
        <[u8; 32]>::try_from(raw.as_slice()).ok()
    } else if raw.len() == 33 && raw[0] == 0x00 {
        <[u8; 32]>::try_from(&raw[1..33]).ok()
    } else {
        None
    }
}

fn parse_mmcs_sig_value(val: &plist::Value) -> Option<Vec<u8>> {
    if let Some(b) = val.as_data() {
        return (!b.is_empty()).then(|| b.to_vec());
    }
    if let Some(s) = val.as_string() {
        let trimmed = s.trim();
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if !clean.is_empty() && clean.len() % 2 == 0 && clean.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return hex::decode(clean).ok().filter(|b| !b.is_empty());
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    None
}

fn extract_offload_from_dict(d: &plist::Dictionary) -> Option<OffloadedPayloadRef> {
    let mmcs_url = ["mR", "u", "mmcs-url", "rU", "url"]
        .iter()
        .find_map(|k| {
            d.get(*k)
                .and_then(plist::Value::as_string)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })?;
    let signature = ["mS", "mmcs-signature", "mmcs-signature-hex", "s"]
        .iter()
        .find_map(|k| d.get(*k).and_then(parse_mmcs_sig_value))?;
    let mmcs_owner = ["mO", "o", "mU", "mmcs-owner"]
        .iter()
        .find_map(|k| {
            d.get(*k)
                .and_then(plist::Value::as_string)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let decryption_key = ["mK", "k", "decryption-key"]
        .iter()
        .find_map(|k| d.get(*k).and_then(parse_mmcs_key_value));
    let file_size = ["mL", "l", "datasize", "file-size"]
        .iter()
        .find_map(|k| {
            d.get(*k).and_then(|v| {
                v.as_unsigned_integer()
                    .or_else(|| v.as_string().and_then(|s| s.trim().parse::<u64>().ok()))
            })
        })
        .unwrap_or(0);
    let auth_token = ["mA", "mT", "aT"].iter().find_map(|k| {
        d.get(*k)
            .and_then(plist::Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    Some(OffloadedPayloadRef {
        mmcs_url,
        mmcs_owner,
        signature,
        decryption_key,
        file_size,
        auth_token,
    })
}

/// Detect MMCS-offloaded payload pointers on an outer `c=100`/`118`/`190` APNs
/// dictionary when inline `"P"` data bytes are absent.
pub fn extract_offloaded_payload_ref(d: &plist::Dictionary) -> Option<OffloadedPayloadRef> {
    if let Some(found) = extract_offload_from_dict(d) {
        return Some(found);
    }
    for container_key in ["P", "m", "mmcs", "sc", "a"] {
        if let Some(sub) = d.get(container_key).and_then(plist::Value::as_dictionary) {
            if let Some(mut found) = extract_offload_from_dict(sub) {
                if found.mmcs_owner.is_empty() {
                    if let Some(owner) = ["mO", "o", "mU", "mmcs-owner"].iter().find_map(|k| {
                        d.get(*k)
                            .and_then(plist::Value::as_string)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    }) {
                        found.mmcs_owner = owner.to_owned();
                    }
                }
                if found.decryption_key.is_none() {
                    found.decryption_key = ["mK", "k", "decryption-key"]
                        .iter()
                        .find_map(|k| d.get(*k).and_then(parse_mmcs_key_value));
                }
                if found.auth_token.is_none() {
                    found.auth_token = ["mA", "mT", "aT"].iter().find_map(|k| {
                        d.get(*k)
                            .and_then(plist::Value::as_string)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    });
                }
                return Some(found);
            }
        }
    }
    None
}

/// Upper bound on gzip-inflated payloads (16 MiB) to defend against zip bombs.
const MAX_GZIP_INFLATED: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Constant-time equality, UUIDs, gzip, and RFC 8017 OAEP-SHA1
// ---------------------------------------------------------------------------

/// Constant-time byte-slice comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Format a 16-byte UUID as uppercase `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
pub fn uuid_string(bytes: &[u8]) -> String {
    if bytes.len() == 16 {
        format!(
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        )
    } else {
        hex::encode_upper(bytes)
    }
}

/// Parse a hyphenated or bare 32-hex-digit UUID string into 16 raw bytes.
pub fn parse_uuid_bytes(s: &str) -> Result<[u8; 16]> {
    let clean: String = s.chars().filter(|&c| c != '-').collect();
    let raw = hex::decode(&clean)
        .map_err(|e| IMessageError::Protocol(format!("invalid UUID '{s}': {e}")))?;
    raw.try_into()
        .map_err(|_| IMessageError::Protocol(format!("UUID '{s}' is not 16 bytes")))
}

/// Generate a random UUIDv4 as `(raw_16_bytes, uppercase_hyphenated_string)`.
pub fn random_uuid() -> ([u8; 16], String) {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let s = uuid_string(&b);
    (b, s)
}

/// Compress bytes with gzip level 9 and `mtime = 0` (matching Apple `imagent`).
pub fn gzip_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::best());
    enc.write_all(data)
        .map_err(|e| IMessageError::Protocol(format!("gzip compress write: {e}")))?;
    enc.finish()
        .map_err(|e| IMessageError::Protocol(format!("gzip compress finish: {e}")))
}

/// Decompress gzip bytes with a strict 16 MiB inflated size cap.
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    if !data.starts_with(&[0x1f, 0x8b]) {
        return Err(IMessageError::Protocol("payload is not gzip".into()));
    }
    let mut out = Vec::new();
    GzDecoder::new(data)
        .take(MAX_GZIP_INFLATED + 1)
        .read_to_end(&mut out)
        .map_err(|e| IMessageError::Protocol(format!("gzip decompress: {e}")))?;
    if out.len() as u64 > MAX_GZIP_INFLATED {
        return Err(IMessageError::Protocol(
            "gzip payload exceeded 16 MiB inflated safety cap".into(),
        ));
    }
    Ok(out)
}

fn mgf1_sha1(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 0u32;
    while out.len() < out_len {
        let mut h = Sha1::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// RFC 8017 §7.1.1 EME-OAEP encoding using SHA-1 and MGF1-SHA1 (empty label `L = b""`).
pub fn oaep_sha1_encode(message: &[u8], seed: &[u8], em_len: usize) -> Result<Vec<u8>> {
    const HLEN: usize = 20;
    if seed.len() != HLEN {
        return Err(IMessageError::Crypto(format!(
            "OAEP-SHA1 seed must be {HLEN} bytes (got {})",
            seed.len()
        )));
    }
    if em_len < 2 * HLEN + 2 {
        return Err(IMessageError::Crypto("OAEP-SHA1 em_len too small".into()));
    }
    let max_msg = em_len - 2 * HLEN - 2;
    if message.len() > max_msg {
        return Err(IMessageError::Crypto(format!(
            "OAEP-SHA1 message ({} B) exceeds max ({max_msg} B)",
            message.len()
        )));
    }

    let l_hash: [u8; HLEN] = Sha1::digest([]).into();
    let db_len = em_len - HLEN - 1;
    let ps_len = db_len - HLEN - 1 - message.len();

    let mut db = Vec::with_capacity(db_len);
    db.extend_from_slice(&l_hash);
    db.resize(db.len() + ps_len, 0x00);
    db.push(0x01);
    db.extend_from_slice(message);

    let db_mask = mgf1_sha1(seed, db_len);
    let mut masked_db = vec![0u8; db_len];
    for i in 0..db_len {
        masked_db[i] = db[i] ^ db_mask[i];
    }

    let seed_mask = mgf1_sha1(&masked_db, HLEN);
    let mut masked_seed = [0u8; HLEN];
    for i in 0..HLEN {
        masked_seed[i] = seed[i] ^ seed_mask[i];
    }

    let mut em = Vec::with_capacity(em_len);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);
    Ok(em)
}

/// RFC 8017 §7.1.2 EME-OAEP decoding using SHA-1 and MGF1-SHA1 (empty label `L = b""`).
pub fn oaep_sha1_decode(em: &[u8]) -> Result<Vec<u8>> {
    const HLEN: usize = 20;
    if em.len() < 2 * HLEN + 2 {
        return Err(IMessageError::Crypto("OAEP-SHA1 block too short".into()));
    }
    let y = em[0];
    let masked_seed = &em[1..1 + HLEN];
    let masked_db = &em[1 + HLEN..];

    let seed_mask = mgf1_sha1(masked_db, HLEN);
    let mut seed = [0u8; HLEN];
    for i in 0..HLEN {
        seed[i] = masked_seed[i] ^ seed_mask[i];
    }

    let db_mask = mgf1_sha1(&seed, masked_db.len());
    let mut db = vec![0u8; masked_db.len()];
    for i in 0..masked_db.len() {
        db[i] = masked_db[i] ^ db_mask[i];
    }

    let expected_lhash: [u8; HLEN] = Sha1::digest([]).into();
    let lhash_ok = ct_eq(&db[..HLEN], &expected_lhash);

    // Constant-time scan for 0x00* 0x01 separator after lHash.
    let mut sep_idx = 0usize;
    let mut found_one = 0u8;
    let mut bad_pad = 0u8;
    for (idx, &b) in db[HLEN..].iter().enumerate() {
        let is_zero = u8::from(b == 0x00);
        let is_one = u8::from(b == 0x01);
        let first_one = is_one & (1 ^ found_one);
        if first_one == 1 {
            sep_idx = HLEN + idx;
        }
        bad_pad |= (1 ^ found_one) & (1 ^ is_zero) & (1 ^ is_one);
        found_one |= is_one;
    }

    if y != 0 || !lhash_ok || found_one == 0 || bad_pad != 0 {
        return Err(IMessageError::Crypto("OAEP-SHA1 decoding error".into()));
    }
    Ok(db[sep_idx + 1..].to_vec())
}

// ---------------------------------------------------------------------------
// Inline P-256 (secp256r1) arithmetic for MessageProtection / Tetra / Pair
// ---------------------------------------------------------------------------

/// Pure-Rust `num-bigint` secp256r1 (NIST P-256) arithmetic used by
/// `src/ngm.rs`, `src/ngm_ec.rs`, `src/tetra.rs`, `src/tetra_session.rs`,
/// and Legacy Pair signing.
pub mod p256 {
    use super::*;

    /// Field prime `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
    pub fn p() -> BigUint {
        BigUint::parse_bytes(
            b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            16,
        )
        .unwrap()
    }

    /// Group order `n`.
    pub fn n() -> BigUint {
        BigUint::parse_bytes(
            b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            16,
        )
        .unwrap()
    }

    /// Curve parameter `a = -3 mod p`.
    pub fn a() -> BigUint {
        p() - BigUint::from(3u32)
    }

    /// Curve parameter `b`.
    pub fn b() -> BigUint {
        BigUint::parse_bytes(
            b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            16,
        )
        .unwrap()
    }

    /// Standard generator point `G = (Gx, Gy)`.
    pub fn g() -> (BigUint, BigUint) {
        let gx = BigUint::parse_bytes(
            b"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            16,
        )
        .unwrap();
        let gy = BigUint::parse_bytes(
            b"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            16,
        )
        .unwrap();
        (gx, gy)
    }

    /// Encode a `BigUint` into a fixed 32-byte big-endian array (left zero-padded).
    pub fn to_be32(v: &BigUint) -> [u8; 32] {
        let bytes = v.to_bytes_be();
        let mut out = [0u8; 32];
        let take = bytes.len().min(32);
        out[32 - take..].copy_from_slice(&bytes[bytes.len() - take..]);
        out
    }

    fn fe_mod(x: &BigUint, m: &BigUint) -> BigUint {
        x % m
    }

    fn fe_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
        let a = a % m;
        let b = b % m;
        if a >= b {
            a - b
        } else {
            m + a - b
        }
    }

    fn fe_inv(x: &BigUint, m: &BigUint) -> Option<BigUint> {
        let x = x % m;
        if x.is_zero() {
            return None;
        }
        Some(x.modpow(&(m - BigUint::from(2u32)), m))
    }

    /// Validate that `(x, y)` lies in `[0, p)^2` and satisfies `y^2 = x^3 - 3x + b (mod p)`.
    pub fn is_on_curve(pt: &(BigUint, BigUint)) -> bool {
        let p = p();
        if pt.0 >= p || pt.1 >= p {
            return false;
        }
        let lhs = (&pt.1 * &pt.1) % &p;
        let x2 = (&pt.0 * &pt.0) % &p;
        let x3 = (&x2 * &pt.0) % &p;
        let rhs = (x3 + a() * &pt.0 + b()) % &p;
        lhs == rhs
    }

    /// Recover a P-256 point `(x, y)` from its compact X coordinate using
    /// Apple's canonical `y <= p - y` rule.
    pub fn decompress_x(x: &BigUint) -> Option<(BigUint, BigUint)> {
        let p = p();
        if *x >= p {
            return None;
        }
        let x2 = (x * x) % &p;
        let x3 = (&x2 * x) % &p;
        let y2 = (x3 + a() * x + b()) % &p;
        let exp = (&p + BigUint::one()) >> 2usize;
        let y = y2.modpow(&exp, &p);
        if (&y * &y) % &p != y2 {
            return None;
        }
        let y_neg = fe_sub(&p, &y, &p);
        let chosen = if y <= y_neg { y } else { y_neg };
        Some((x.clone(), chosen))
    }

    /// Compress an affine P-256 point to Apple's 32-byte compact X coordinate.
    pub fn compress_point(pt: &(BigUint, BigUint)) -> [u8; 32] {
        to_be32(&pt.0)
    }

    /// Parse a 65-byte uncompressed SEC-1 point (`0x04 || X || Y`) and validate it is on curve.
    pub fn parse_uncompressed_point(sec1: &[u8]) -> Result<(BigUint, BigUint)> {
        if sec1.len() != 65 || sec1[0] != 0x04 {
            return Err(IMessageError::Crypto(
                "P-256 public key must be 65-byte uncompressed SEC-1".into(),
            ));
        }
        let pt = (
            BigUint::from_bytes_be(&sec1[1..33]),
            BigUint::from_bytes_be(&sec1[33..65]),
        );
        if !is_on_curve(&pt) {
            return Err(IMessageError::Crypto("P-256 point not on curve".into()));
        }
        Ok(pt)
    }

    /// Encode an affine point as a 65-byte uncompressed SEC-1 point (`0x04 || X || Y`).
    pub fn encode_uncompressed_point(pt: &(BigUint, BigUint)) -> Vec<u8> {
        let mut out = Vec::with_capacity(65);
        out.push(0x04);
        out.extend_from_slice(&to_be32(&pt.0));
        out.extend_from_slice(&to_be32(&pt.1));
        out
    }

    fn point_double(pt: &Option<(BigUint, BigUint)>, p: &BigUint, a: &BigUint) -> Option<(BigUint, BigUint)> {
        let (x, y) = pt.as_ref()?;
        if y.is_zero() {
            return None;
        }
        let num = (BigUint::from(3u32) * fe_mod(&(x * x), p) + a) % p;
        let den = fe_inv(&((BigUint::from(2u32) * y) % p), p)?;
        let lambda = (num * den) % p;
        let x3 = fe_sub(&((&lambda * &lambda) % p), &((BigUint::from(2u32) * x) % p), p);
        let y3 = fe_sub(&((&lambda * fe_sub(x, &x3, p)) % p), y, p);
        Some((x3, y3))
    }

    fn point_add(
        p1: &Option<(BigUint, BigUint)>,
        p2: &Option<(BigUint, BigUint)>,
        p: &BigUint,
        a: &BigUint,
    ) -> Option<(BigUint, BigUint)> {
        let (x1, y1) = match p1 {
            Some(v) => v,
            None => return p2.clone(),
        };
        let (x2, y2) = match p2 {
            Some(v) => v,
            None => return p1.clone(),
        };
        if x1 == x2 {
            if (y1 + y2) % p == BigUint::zero() {
                return None;
            }
            return point_double(p1, p, a);
        }
        let num = fe_sub(y2, y1, p);
        let den = fe_inv(&fe_sub(x2, x1, p), p)?;
        let lambda = (num * den) % p;
        let x3 = fe_sub(&fe_sub(&((&lambda * &lambda) % p), x1, p), x2, p);
        let y3 = fe_sub(&((&lambda * fe_sub(x1, &x3, p)) % p), y1, p);
        Some((x3, y3))
    }

    /// Scalar multiplication `k * pt` on secp256r1.
    pub fn scalar_mul(k: &BigUint, pt: &(BigUint, BigUint)) -> Option<(BigUint, BigUint)> {
        if k.is_zero() || !is_on_curve(pt) {
            return None;
        }
        let p = p();
        let a = a();
        let mut res: Option<(BigUint, BigUint)> = None;
        let addend = Some(pt.clone());
        for byte in k.to_bytes_be() {
            for bit in (0..8).rev() {
                res = point_double(&res, &p, &a);
                if (byte >> bit) & 1 == 1 {
                    res = point_add(&res, &addend, &p, &a);
                }
            }
        }
        res
    }

    /// Base-point scalar multiplication `k * G`.
    pub fn scalar_mul_base(k: &BigUint) -> Option<(BigUint, BigUint)> {
        scalar_mul(k, &g())
    }

    /// Normalize a scalar `d in [1, n-1]` so that `d * G` has `y <= p - y`.
    pub fn normalize_scalar(d: &BigUint) -> Option<(BigUint, (BigUint, BigUint))> {
        let n = n();
        if d.is_zero() || *d >= n {
            return None;
        }
        let p = p();
        let (x, y) = scalar_mul_base(d)?;
        let y_neg = fe_sub(&p, &y, &p);
        if y <= y_neg {
            Some((d.clone(), (x, y)))
        } else {
            Some((n - d, (x, y_neg)))
        }
    }

    /// Sample a uniformly random P-256 scalar in `[1, n-1]`.
    pub fn random_scalar() -> [u8; 32] {
        let n = n();
        let mut buf = [0u8; 32];
        loop {
            rand::rngs::OsRng.fill_bytes(&mut buf);
            let d = BigUint::from_bytes_be(&buf);
            if !d.is_zero() && d < n {
                return buf;
            }
        }
    }

    /// Compact P-256 ECDH: `shared_x = (priv_scalar * decompress_x(peer_compact_x)).x`.
    pub fn ecdh(priv_scalar: &[u8; 32], peer_compact_x: &[u8; 32]) -> Result<[u8; 32]> {
        let pt = decompress_x(&BigUint::from_bytes_be(peer_compact_x))
            .ok_or_else(|| IMessageError::Crypto("P-256 compact peer key not on curve".into()))?;
        let d = BigUint::from_bytes_be(priv_scalar);
        let (sx, _) = scalar_mul(&d, &pt)
            .ok_or_else(|| IMessageError::Crypto("P-256 ECDH produced point at infinity".into()))?;
        Ok(to_be32(&sx))
    }

    /// RFC 6979 deterministic ECDSA nonce generation using HMAC-SHA256.
    fn rfc6979_k(priv_scalar: &[u8; 32], digest_be32: &[u8; 32]) -> BigUint {
        type Hmac256 = Hmac<Sha256>;
        let n = n();
        let h1_num = BigUint::from_bytes_be(digest_be32) % &n;
        let h1 = to_be32(&h1_num);

        let mut v = [0x01u8; 32];
        let mut k = [0x00u8; 32];

        let mut mac = <Hmac256 as Mac>::new_from_slice(&k).expect("hmac");
        mac.update(&v);
        mac.update(&[0x00]);
        mac.update(priv_scalar);
        mac.update(&h1);
        k = mac.finalize().into_bytes().into();

        let mut mac = <Hmac256 as Mac>::new_from_slice(&k).expect("hmac");
        mac.update(&v);
        v = mac.finalize().into_bytes().into();

        let mut mac = <Hmac256 as Mac>::new_from_slice(&k).expect("hmac");
        mac.update(&v);
        mac.update(&[0x01]);
        mac.update(priv_scalar);
        mac.update(&h1);
        k = mac.finalize().into_bytes().into();

        let mut mac = <Hmac256 as Mac>::new_from_slice(&k).expect("hmac");
        mac.update(&v);
        v = mac.finalize().into_bytes().into();

        loop {
            let mut mac = <Hmac256 as Mac>::new_from_slice(&k).expect("hmac");
            mac.update(&v);
            v = mac.finalize().into_bytes().into();
            let cand = BigUint::from_bytes_be(&v);
            if !cand.is_zero() && cand < n {
                k.zeroize();
                v.zeroize();
                return cand;
            }
            let mut mac = <Hmac256 as Mac>::new_from_slice(&k).expect("hmac");
            mac.update(&v);
            mac.update(&[0x00]);
            k = mac.finalize().into_bytes().into();

            let mut mac = <Hmac256 as Mac>::new_from_slice(&k).expect("hmac");
            mac.update(&v);
            v = mac.finalize().into_bytes().into();
        }
    }

    fn sign_digest_rs(priv_scalar: &[u8; 32], digest: &[u8]) -> Result<(BigUint, BigUint)> {
        let n = n();
        let d = BigUint::from_bytes_be(priv_scalar);
        if d.is_zero() || d >= n {
            return Err(IMessageError::Crypto("ECDSA private scalar out of range".into()));
        }
        // FIPS 186-4: take leftmost 256 bits when digest > 32 bytes; zero-pad on left when < 32 bytes.
        let z_bytes = if digest.len() > 32 {
            &digest[..32]
        } else {
            digest
        };
        let z = BigUint::from_bytes_be(z_bytes) % &n;
        let z_be32 = to_be32(&z);

        let k = rfc6979_k(priv_scalar, &z_be32);
        let (rx, _) = scalar_mul_base(&k)
            .ok_or_else(|| IMessageError::Crypto("ECDSA nonce point at infinity".into()))?;
        let r = rx % &n;
        if r.is_zero() {
            return Err(IMessageError::Crypto("ECDSA r == 0".into()));
        }
        let k_inv = fe_inv(&k, &n)
            .ok_or_else(|| IMessageError::Crypto("ECDSA nonce not invertible".into()))?;
        let s = (k_inv * ((z + &r * &d) % &n)) % &n;
        if s.is_zero() {
            return Err(IMessageError::Crypto("ECDSA s == 0".into()));
        }
        Ok((r, s))
    }

    /// Sign a 32-byte SHA-256 digest with ECDSA-P256, returning raw 64-byte `r || s`.
    pub fn ecdsa_sign_raw(priv_scalar: &[u8; 32], digest: &[u8; 32]) -> Result<[u8; 64]> {
        let (r, s) = sign_digest_rs(priv_scalar, digest)?;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&to_be32(&r));
        out[32..].copy_from_slice(&to_be32(&s));
        Ok(out)
    }

    /// Verify a raw 64-byte `r || s` ECDSA-P256 signature against a 32-byte compact public key.
    pub fn ecdsa_verify_raw(
        pub_compact_x: &[u8; 32],
        digest: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<bool> {
        let pt = decompress_x(&BigUint::from_bytes_be(pub_compact_x))
            .ok_or_else(|| IMessageError::Crypto("invalid compact P-256 signing key".into()))?;
        let r = BigUint::from_bytes_be(&sig[..32]);
        let s = BigUint::from_bytes_be(&sig[32..]);
        Ok(verify_sha256(&pt, digest, &r, &s))
    }

    /// Verify an ECDSA-P256 signature `(r, s)` over a 32-byte SHA-256 digest
    /// against an affine public point `point`.
    pub fn verify_sha256(
        point: &(BigUint, BigUint),
        digest: &[u8; 32],
        r: &BigUint,
        s: &BigUint,
    ) -> bool {
        verify_digest(point, digest, r, s)
    }

    /// Verify an ECDSA-P256 signature `(r, s)` over an arbitrary-length hash
    /// digest (e.g. 20-byte SHA-1 for Legacy Pair or 32-byte SHA-256 for NGM/Tetra).
    pub fn verify_digest(
        point: &(BigUint, BigUint),
        digest: &[u8],
        r: &BigUint,
        s: &BigUint,
    ) -> bool {
        let n = n();
        if r.is_zero() || *r >= n || s.is_zero() || *s >= n || !is_on_curve(point) {
            return false;
        }
        let Some(w) = fe_inv(s, &n) else {
            return false;
        };
        let z_slice = if digest.len() > 32 {
            &digest[..32]
        } else {
            digest
        };
        let z = BigUint::from_bytes_be(z_slice) % &n;
        let u1 = (z * &w) % &n;
        let u2 = (r * &w) % &n;
        let p = p();
        let a = a();
        let p1 = if u1.is_zero() {
            None
        } else {
            scalar_mul_base(&u1)
        };
        let p2 = if u2.is_zero() {
            None
        } else {
            scalar_mul(&u2, point)
        };
        let Some((x, _)) = point_add(&p1, &p2, &p, &a) else {
            return false;
        };
        (x % &n) == *r
    }

    /// Sign a hash digest with ECDSA-P256 and encode as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub fn ecdsa_sign_der(priv_scalar: &[u8; 32], digest: &[u8]) -> Result<Vec<u8>> {
        let (r, s) = sign_digest_rs(priv_scalar, digest)?;
        let mut inner = Vec::new();
        der_write_uint(&mut inner, &r);
        der_write_uint(&mut inner, &s);
        let mut out = Vec::with_capacity(inner.len() + 4);
        der_write_tlv(&mut out, 0x30, &inner);
        Ok(out)
    }

    /// Verify an ASN.1 DER ECDSA-P256 signature over `digest` against `point`.
    pub fn ecdsa_verify_der(point: &(BigUint, BigUint), digest: &[u8], sig_der: &[u8]) -> bool {
        let Ok((tag, (start, end), next)) = der_read_tlv(sig_der, 0) else {
            return false;
        };
        if tag != 0x30 || next != sig_der.len() {
            return false;
        }
        let Ok((t1, (r0, r1), p2)) = der_read_tlv(sig_der, start) else {
            return false;
        };
        let Ok((t2, (s0, s1), p3)) = der_read_tlv(sig_der, p2) else {
            return false;
        };
        if t1 != 0x02 || t2 != 0x02 || p3 != end || r0 >= r1 || s0 >= s1 {
            return false;
        }
        // Reject negative DER integers.
        if (sig_der[r0] & 0x80) != 0 || (sig_der[s0] & 0x80) != 0 {
            return false;
        }
        let r = BigUint::from_bytes_be(&sig_der[r0..r1]);
        let s = BigUint::from_bytes_be(&sig_der[s0..s1]);
        verify_digest(point, digest, &r, &s)
    }
}

// ---------------------------------------------------------------------------
// Deterministic Binary Plist Writer (`bplist00`)
// ---------------------------------------------------------------------------

/// Value tree for the deterministic Apple `bplist00` writer [`write_bplist`].
#[derive(Clone, Debug, PartialEq)]
pub enum BValue {
    Bool(bool),
    UInt(u64),
    Int(i64),
    Real(f64),
    /// Apple CoreData timestamp (seconds since 2001-01-01T00:00:00Z).
    Date(f64),
    Data(Vec<u8>),
    Str(String),
    /// `NSKeyedArchiver` `CF$UID` object reference.
    Uid(u64),
    Array(Vec<BValue>),
    Dict(Vec<(String, BValue)>),
}

impl BValue {
    /// Construct a [`BValue::Str`] from a string slice.
    pub fn str(s: &str) -> Self {
        Self::Str(s.to_owned())
    }

    /// Construct a [`BValue::Data`] from a byte slice.
    pub fn data(b: &[u8]) -> Self {
        Self::Data(b.to_vec())
    }
}

enum FlatNode {
    Bool(bool),
    UInt(u64),
    Int(i64),
    Real(f64),
    Date(f64),
    Data(Vec<u8>),
    Str(String),
    Uid(u64),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
}

fn flatten_bvalue(val: &BValue, nodes: &mut Vec<FlatNode>) -> usize {
    let idx = nodes.len();
    match val {
        BValue::Bool(b) => {
            nodes.push(FlatNode::Bool(*b));
            idx
        }
        BValue::UInt(u) => {
            nodes.push(FlatNode::UInt(*u));
            idx
        }
        BValue::Int(i) => {
            nodes.push(FlatNode::Int(*i));
            idx
        }
        BValue::Real(f) => {
            nodes.push(FlatNode::Real(*f));
            idx
        }
        BValue::Date(d) => {
            nodes.push(FlatNode::Date(*d));
            idx
        }
        BValue::Data(b) => {
            nodes.push(FlatNode::Data(b.clone()));
            idx
        }
        BValue::Str(s) => {
            nodes.push(FlatNode::Str(s.clone()));
            idx
        }
        BValue::Uid(u) => {
            nodes.push(FlatNode::Uid(*u));
            idx
        }
        BValue::Array(items) => {
            nodes.push(FlatNode::Array(Vec::new()));
            let mut refs = Vec::with_capacity(items.len());
            for item in items {
                refs.push(flatten_bvalue(item, nodes));
            }
            nodes[idx] = FlatNode::Array(refs);
            idx
        }
        BValue::Dict(entries) => {
            nodes.push(FlatNode::Dict(Vec::new()));
            let mut pairs = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let k_idx = nodes.len();
                nodes.push(FlatNode::Str(k.clone()));
                let v_idx = flatten_bvalue(v, nodes);
                pairs.push((k_idx, v_idx));
            }
            nodes[idx] = FlatNode::Dict(pairs);
            idx
        }
    }
}

fn write_bplist_uint(out: &mut Vec<u8>, v: u64) {
    if v <= 0xff {
        out.push(0x10);
        out.push(v as u8);
    } else if v <= 0xffff {
        out.push(0x11);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else if v <= 0xffff_ffff {
        out.push(0x12);
        out.extend_from_slice(&(v as u32).to_be_bytes());
    } else if v <= i64::MAX as u64 {
        out.push(0x13);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        // Apple bplist00 stores unsigned values > i64::MAX as 16-byte integers.
        out.push(0x14);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn write_bplist_count(out: &mut Vec<u8>, high_nibble: u8, count: usize) {
    if count < 15 {
        out.push(high_nibble | (count as u8));
    } else {
        out.push(high_nibble | 0x0f);
        write_bplist_uint(out, count as u64);
    }
}

fn write_be_sized(out: &mut Vec<u8>, val: u64, size: u8) {
    match size {
        1 => out.push(val as u8),
        2 => out.extend_from_slice(&(val as u16).to_be_bytes()),
        4 => out.extend_from_slice(&(val as u32).to_be_bytes()),
        8 => out.extend_from_slice(&val.to_be_bytes()),
        _ => unreachable!(),
    }
}

/// Serialize `root` into a deterministic Apple `bplist00` binary property list.
pub fn write_bplist(root: &BValue) -> Vec<u8> {
    let mut nodes = Vec::new();
    let top_idx = flatten_bvalue(root, &mut nodes);
    let num_objects = nodes.len();
    let ref_size: u8 = if num_objects <= 0xff {
        1
    } else if num_objects <= 0xffff {
        2
    } else {
        4
    };

    let mut out = Vec::with_capacity(64 + num_objects * 16);
    out.extend_from_slice(b"bplist00");

    let mut offsets = Vec::with_capacity(num_objects);
    for node in &nodes {
        offsets.push(out.len() as u64);
        match node {
            FlatNode::Bool(false) => out.push(0x08),
            FlatNode::Bool(true) => out.push(0x09),
            FlatNode::UInt(u) => write_bplist_uint(&mut out, *u),
            FlatNode::Int(i) => {
                if *i >= 0 {
                    write_bplist_uint(&mut out, *i as u64);
                } else {
                    // bplist00 requires negative integers to be 8 bytes (0x13).
                    out.push(0x13);
                    out.extend_from_slice(&i.to_be_bytes());
                }
            }
            FlatNode::Real(f) => {
                out.push(0x23);
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            FlatNode::Date(d) => {
                out.push(0x33);
                out.extend_from_slice(&d.to_bits().to_be_bytes());
            }
            FlatNode::Data(b) => {
                write_bplist_count(&mut out, 0x40, b.len());
                out.extend_from_slice(b);
            }
            FlatNode::Str(s) => {
                if s.is_ascii() {
                    write_bplist_count(&mut out, 0x50, s.len());
                    out.extend_from_slice(s.as_bytes());
                } else {
                    let units: Vec<u16> = s.encode_utf16().collect();
                    write_bplist_count(&mut out, 0x60, units.len());
                    for u in units {
                        out.extend_from_slice(&u.to_be_bytes());
                    }
                }
            }
            FlatNode::Uid(u) => {
                if *u <= 0xff {
                    out.push(0x80);
                    out.push(*u as u8);
                } else if *u <= 0xffff {
                    out.push(0x81);
                    out.extend_from_slice(&(*u as u16).to_be_bytes());
                } else if *u <= 0xffff_ffff {
                    out.push(0x83);
                    out.extend_from_slice(&(*u as u32).to_be_bytes());
                } else {
                    out.push(0x87);
                    out.extend_from_slice(&u.to_be_bytes());
                }
            }
            FlatNode::Array(items) => {
                write_bplist_count(&mut out, 0xa0, items.len());
                for &r in items {
                    write_be_sized(&mut out, r as u64, ref_size);
                }
            }
            FlatNode::Dict(pairs) => {
                write_bplist_count(&mut out, 0xd0, pairs.len());
                for &(k, _) in pairs {
                    write_be_sized(&mut out, k as u64, ref_size);
                }
                for &(_, v) in pairs {
                    write_be_sized(&mut out, v as u64, ref_size);
                }
            }
        }
    }

    let offset_table_offset = out.len() as u64;
    let offset_size: u8 = if offset_table_offset <= 0xff {
        1
    } else if offset_table_offset <= 0xffff {
        2
    } else if offset_table_offset <= 0xffff_ffff {
        4
    } else {
        8
    };
    for off in offsets {
        write_be_sized(&mut out, off, offset_size);
    }

    // 32-byte bplist00 trailer.
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_size);
    out.push(ref_size);
    out.extend_from_slice(&(num_objects as u64).to_be_bytes());
    out.extend_from_slice(&(top_idx as u64).to_be_bytes());
    out.extend_from_slice(&offset_table_offset.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER & RSA-1280 helpers for Legacy Pair (`E = "pair"`)
// ---------------------------------------------------------------------------

fn der_write_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn der_write_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    der_write_len(out, content.len());
    out.extend_from_slice(content);
}

fn der_write_uint(out: &mut Vec<u8>, v: &BigUint) {
    let bytes = v.to_bytes_be();
    if bytes.is_empty() {
        der_write_tlv(out, 0x02, &[0]);
    } else if bytes[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(bytes.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(&bytes);
        der_write_tlv(out, 0x02, &padded);
    } else {
        der_write_tlv(out, 0x02, &bytes);
    }
}

fn der_read_tlv(der: &[u8], pos: usize) -> Result<(u8, (usize, usize), usize)> {
    if pos + 2 > der.len() {
        return Err(IMessageError::Crypto("DER truncated header".into()));
    }
    let tag = der[pos];
    let first = der[pos + 1];
    let (len, hdr) = if first < 0x80 {
        (usize::from(first), 2)
    } else if first == 0x81 {
        if pos + 3 > der.len() {
            return Err(IMessageError::Crypto("DER truncated 1-byte len".into()));
        }
        (usize::from(der[pos + 2]), 3)
    } else if first == 0x82 {
        if pos + 4 > der.len() {
            return Err(IMessageError::Crypto("DER truncated 2-byte len".into()));
        }
        (usize::from(u16::from_be_bytes([der[pos + 2], der[pos + 3]])), 4)
    } else {
        return Err(IMessageError::Crypto("DER unsupported length".into()));
    };
    let start = pos + hdr;
    let end = start
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("DER length overflow".into()))?;
    if end > der.len() {
        return Err(IMessageError::Crypto("DER content exceeds buffer".into()));
    }
    Ok((tag, (start, end), end))
}

fn der_read_uint(der: &[u8], pos: usize) -> Result<(BigUint, usize)> {
    let (tag, (s, e), next) = der_read_tlv(der, pos)?;
    if tag != 0x02 || s >= e || (der[s] & 0x80) != 0 {
        return Err(IMessageError::Crypto("DER expected non-negative INTEGER".into()));
    }
    Ok((BigUint::from_bytes_be(&der[s..e]), next))
}

/// Pure-Rust RSA-1280 keypair for Apple Legacy Pair (`public-message-identity-key`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct PairRsaKey {
    #[zeroize(skip)]
    n: BigUint,
    #[zeroize(skip)]
    e: BigUint,
    #[zeroize(skip)]
    d: BigUint,
    #[zeroize(skip)]
    p: BigUint,
    #[zeroize(skip)]
    q: BigUint,
    #[zeroize(skip)]
    dp: BigUint,
    #[zeroize(skip)]
    dq: BigUint,
    #[zeroize(skip)]
    qinv: BigUint,
    pkcs1_der: Vec<u8>,
}

const SMALL_PRIMES: &[u32] = &[
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
];

fn is_probable_prime(n: &BigUint) -> bool {
    let one = BigUint::one();
    let two = BigUint::from(2u32);
    if *n < two {
        return false;
    }
    for &sp in SMALL_PRIMES {
        let sp_b = BigUint::from(sp);
        if *n == sp_b {
            return true;
        }
        if (n % &sp_b).is_zero() {
            return false;
        }
    }
    let n_minus_1 = n - &one;
    let s = n_minus_1.trailing_zeros().unwrap_or(0);
    let d = &n_minus_1 >> (s as usize);

    // 16 rounds of Miller-Rabin with fixed + random bases.
    let bases = [2u32, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53];
    for &a_u32 in &bases {
        let a = BigUint::from(a_u32);
        if a >= *n {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn gen_prime(bits: usize) -> BigUint {
    let byte_len = bits / 8;
    let mut buf = vec![0u8; byte_len];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut buf);
        // Set top two bits so p*q always has exact target bit length (MSB = 1).
        buf[0] |= 0xc0;
        buf[byte_len - 1] |= 0x01;
        let cand = BigUint::from_bytes_be(&buf);
        if is_probable_prime(&cand) {
            return cand;
        }
    }
}

fn modinv_big(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    use num_bigint::BigInt;
    let mut t = BigInt::from(0);
    let mut new_t = BigInt::from(1);
    let mut r = BigInt::from(m.clone());
    let mut new_r = BigInt::from(a.clone());

    while !new_r.is_zero() {
        let q = &r / &new_r;
        let next_t = &t - &q * &new_t;
        t = new_t;
        new_t = next_t;
        let next_r = &r - &q * &new_r;
        r = new_r;
        new_r = next_r;
    }
    if r != BigInt::from(1) {
        return None;
    }
    if t < BigInt::from(0) {
        t += BigInt::from(m.clone());
    }
    t.to_biguint()
}

impl PairRsaKey {
    fn generate_1280() -> Result<Self> {
        let e = BigUint::from(65_537u32);
        let one = BigUint::one();
        loop {
            let p = gen_prime(640);
            let q = gen_prime(640);
            if p == q {
                continue;
            }
            let n = &p * &q;
            if n.bits() != 1280 {
                continue;
            }
            let pm1 = &p - &one;
            let qm1 = &q - &one;
            let phi = &pm1 * &qm1;
            let Some(d) = modinv_big(&e, &phi) else {
                continue;
            };
            let dp = &d % &pm1;
            let dq = &d % &qm1;
            let Some(qinv) = modinv_big(&q, &p) else {
                continue;
            };
            let pkcs1_der = encode_rsa_pkcs1_private(&n, &e, &d, &p, &q, &dp, &dq, &qinv);
            return Ok(Self {
                n,
                e,
                d,
                p,
                q,
                dp,
                dq,
                qinv,
                pkcs1_der,
            });
        }
    }

    fn from_pkcs1_der(der: &[u8]) -> Result<Self> {
        let (tag, (start, end), next) = der_read_tlv(der, 0)?;
        if tag != 0x30 || next != der.len() {
            return Err(IMessageError::Crypto("RSA PKCS#1 private key not SEQUENCE".into()));
        }
        let (_ver, p1) = der_read_uint(der, start)?;
        let (n, p2) = der_read_uint(der, p1)?;
        let (e, p3) = der_read_uint(der, p2)?;
        let (d, p4) = der_read_uint(der, p3)?;
        let (p, p5) = der_read_uint(der, p4)?;
        let (q, p6) = der_read_uint(der, p5)?;
        let (dp, p7) = der_read_uint(der, p6)?;
        let (dq, p8) = der_read_uint(der, p7)?;
        let (qinv, p9) = der_read_uint(der, p8)?;
        if p9 != end {
            return Err(IMessageError::Crypto("RSA PKCS#1 trailing bytes".into()));
        }
        Ok(Self {
            n,
            e,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
            pkcs1_der: der.to_vec(),
        })
    }

    fn public_pkcs1_der(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        der_write_uint(&mut inner, &self.n);
        der_write_uint(&mut inner, &self.e);
        let mut out = Vec::with_capacity(inner.len() + 4);
        der_write_tlv(&mut out, 0x30, &inner);
        out
    }

    fn decrypt_raw(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let k = (self.n.bits() as usize).div_ceil(8);
        if ciphertext.len() != k {
            return Err(IMessageError::Crypto(format!(
                "RSA ciphertext len {} != modulus len {k}",
                ciphertext.len()
            )));
        }
        let c = BigUint::from_bytes_be(ciphertext);
        if c >= self.n {
            return Err(IMessageError::Crypto("RSA ciphertext >= modulus".into()));
        }
        // CRT exponentiation.
        let m1 = (&c % &self.p).modpow(&self.dp, &self.p);
        let m2 = (&c % &self.q).modpow(&self.dq, &self.q);
        let m2_mod_p = &m2 % &self.p;
        let diff = if m1 >= m2_mod_p {
            &m1 - &m2_mod_p
        } else {
            &self.p + &m1 - &m2_mod_p
        };
        let h = (&self.qinv * diff) % &self.p;
        let m = &m2 + &h * &self.q;
        let raw = m.to_bytes_be();
        let mut out = vec![0u8; k];
        let take = raw.len().min(k);
        out[k - take..].copy_from_slice(&raw[raw.len() - take..]);
        Ok(out)
    }
}

fn encode_rsa_pkcs1_private(
    n: &BigUint,
    e: &BigUint,
    d: &BigUint,
    p: &BigUint,
    q: &BigUint,
    dp: &BigUint,
    dq: &BigUint,
    qinv: &BigUint,
) -> Vec<u8> {
    let mut inner = Vec::new();
    der_write_uint(&mut inner, &BigUint::zero());
    der_write_uint(&mut inner, n);
    der_write_uint(&mut inner, e);
    der_write_uint(&mut inner, d);
    der_write_uint(&mut inner, p);
    der_write_uint(&mut inner, q);
    der_write_uint(&mut inner, dp);
    der_write_uint(&mut inner, dq);
    der_write_uint(&mut inner, qinv);
    let mut out = Vec::with_capacity(inner.len() + 4);
    der_write_tlv(&mut out, 0x30, &inner);
    out
}

fn parse_rsa_public_pkcs1(der: &[u8]) -> Result<(BigUint, BigUint)> {
    let (tag, (start, end), next) = der_read_tlv(der, 0)?;
    if tag != 0x30 || next != der.len() {
        return Err(IMessageError::Crypto("RSAPublicKey DER not SEQUENCE".into()));
    }
    let (n, p2) = der_read_uint(der, start)?;
    let (e, p3) = der_read_uint(der, p2)?;
    if p3 != end || e < BigUint::from(3u32) {
        return Err(IMessageError::Crypto("invalid RSAPublicKey DER".into()));
    }
    Ok((n, e))
}

/// Encode a P-256 private scalar + public point into RFC 5958 PKCS#8 DER.
fn encode_p256_pkcs8(scalar: &[u8; 32], pub_uncompressed: &[u8]) -> Vec<u8> {
    // ECPrivateKey ::= SEQUENCE { version(1), privateKey OCTET STRING(32), [1] BIT STRING }
    let mut ec_inner = Vec::new();
    der_write_tlv(&mut ec_inner, 0x02, &[0x01]);
    der_write_tlv(&mut ec_inner, 0x04, scalar);
    let mut pub_bits = Vec::with_capacity(1 + pub_uncompressed.len());
    pub_bits.push(0x00);
    pub_bits.extend_from_slice(pub_uncompressed);
    let mut bit_tlv = Vec::new();
    der_write_tlv(&mut bit_tlv, 0x03, &pub_bits);
    der_write_tlv(&mut ec_inner, 0xa1, &bit_tlv);
    let mut ec_seq = Vec::new();
    der_write_tlv(&mut ec_seq, 0x30, &ec_inner);

    // AlgorithmIdentifier: id-ecPublicKey (1.2.840.10045.2.1), prime256v1 (1.2.840.10045.3.1.7)
    let alg_id: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];

    let mut pkcs8_inner = Vec::new();
    der_write_tlv(&mut pkcs8_inner, 0x02, &[0x00]);
    pkcs8_inner.extend_from_slice(alg_id);
    der_write_tlv(&mut pkcs8_inner, 0x04, &ec_seq);
    let mut out = Vec::new();
    der_write_tlv(&mut out, 0x30, &pkcs8_inner);
    out
}

/// Extract the 32-byte P-256 private scalar from an RFC 5958 PKCS#8 or SEC-1 ECPrivateKey DER.
fn parse_p256_private_der(der: &[u8]) -> Result<[u8; 32]> {
    let (tag, (start, _), _) = der_read_tlv(der, 0)?;
    if tag != 0x30 {
        return Err(IMessageError::Crypto("EC key DER not a SEQUENCE".into()));
    }
    let (v_tag, (vs, ve), next) = der_read_tlv(der, start)?;
    if v_tag != 0x02 || ve != vs + 1 {
        return Err(IMessageError::Crypto("EC key DER missing version".into()));
    }
    let ver = der[vs];
    let ec_slice = if ver == 0 {
        // PKCS#8: version(0), algId SEQUENCE, privateKey OCTET STRING (wrapping ECPrivateKey)
        let (_, _, after_alg) = der_read_tlv(der, next)?;
        let (oct_tag, (os, oe), _) = der_read_tlv(der, after_alg)?;
        if oct_tag != 0x04 {
            return Err(IMessageError::Crypto("PKCS#8 missing privateKey OCTET STRING".into()));
        }
        &der[os..oe]
    } else if ver == 1 {
        der
    } else {
        return Err(IMessageError::Crypto("unsupported EC private key version".into()));
    };
    let (t0, (s0, _), _) = der_read_tlv(ec_slice, 0)?;
    if t0 != 0x30 {
        return Err(IMessageError::Crypto("ECPrivateKey not a SEQUENCE".into()));
    }
    let (_, _, after_v) = der_read_tlv(ec_slice, s0)?;
    let (k_tag, (ks, ke), _) = der_read_tlv(ec_slice, after_v)?;
    if k_tag != 0x04 || ke - ks > 32 || ks == ke {
        return Err(IMessageError::Crypto("ECPrivateKey scalar invalid".into()));
    }
    let mut scalar = [0u8; 32];
    scalar[32 - (ke - ks)..].copy_from_slice(&ec_slice[ks..ke]);
    Ok(scalar)
}

// ---------------------------------------------------------------------------
// Legacy Pair Public & Private Identity (`public-message-identity-key`, 249 B)
// ---------------------------------------------------------------------------

/// Decoded `public-message-identity-key` (249-byte ASN.1 DER sequence containing
/// an uncompressed P-256 signing key and a PKCS#1 RSA-1280 encryption key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdsPublicIdentity {
    /// 65-byte uncompressed SEC-1 P-256 public signing key (`0x04 || X || Y`).
    pub ec_public: Vec<u8>,
    /// PKCS#1 `RSAPublicKey` DER (172 bytes for RSA-1280).
    pub rsa_public_der: Vec<u8>,
}

impl IdsPublicIdentity {
    fn content_1(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.ec_public.len());
        out.extend_from_slice(&(self.ec_public.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.ec_public);
        out
    }

    fn content_2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.rsa_public_der.len());
        out.extend_from_slice(&(self.rsa_public_der.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.rsa_public_der);
        out
    }

    /// Encode into Apple's 249-byte `public-message-identity-key` ASN.1 DER blob
    /// (`SEQUENCE { [1] ec_content, [2] rsa_content }`).
    pub fn encode(&self) -> Vec<u8> {
        let c1 = self.content_1();
        let c2 = self.content_2();
        let mut inner = Vec::with_capacity(c1.len() + c2.len() + 8);
        der_write_tlv(&mut inner, 0x81, &c1);
        der_write_tlv(&mut inner, 0x82, &c2);
        let mut out = Vec::with_capacity(inner.len() + 4);
        der_write_tlv(&mut out, 0x30, &inner);
        out
    }

    /// Decode a `public-message-identity-key` ASN.1 DER blob and validate both keys.
    pub fn decode(der: &[u8]) -> Result<Self> {
        let (tag, (start, end), next) = der_read_tlv(der, 0)?;
        if tag != 0x30 || next != der.len() {
            return Err(IMessageError::Crypto(
                "public-message-identity-key not an ASN.1 SEQUENCE".into(),
            ));
        }
        let (t1, (s1, e1), p2) = der_read_tlv(der, start)?;
        let (t2, (s2, e2), p3) = der_read_tlv(der, p2)?;
        if p3 != end || (t1 != 0x04 && t1 != 0x81) || (t2 != 0x04 && t2 != 0x82) {
            return Err(IMessageError::Crypto(
                "public-message-identity-key malformed items".into(),
            ));
        }
        let b1 = &der[s1..e1];
        let b2 = &der[s2..e2];
        if b1.len() < 2 || b2.len() < 2 {
            return Err(IMessageError::Crypto(
                "public-message-identity-key truncated length prefix".into(),
            ));
        }
        let ec_len = usize::from(u16::from_be_bytes([b1[0], b1[1]]));
        let rsa_len = usize::from(u16::from_be_bytes([b2[0], b2[1]]));
        if b1.len() != 2 + ec_len || b2.len() != 2 + rsa_len {
            return Err(IMessageError::Crypto(
                "public-message-identity-key inner length mismatch".into(),
            ));
        }
        let ec_public = b1[2..].to_vec();
        let rsa_public_der = b2[2..].to_vec();
        p256::parse_uncompressed_point(&ec_public)?;
        parse_rsa_public_pkcs1(&rsa_public_der)?;
        Ok(Self {
            ec_public,
            rsa_public_der,
        })
    }

    /// Compute Apple's Legacy Pair identity hash: `SHA-256(content_1 || content_2)`.
    pub fn identity_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.content_1());
        h.update(self.content_2());
        h.finalize().into()
    }
}

/// Device Legacy Pair private identity (P-256 signing + RSA-1280 encryption).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdsMessageIdentity {
    ec_scalar: [u8; 32],
    #[zeroize(skip)]
    ec_public: Vec<u8>,
    ec_pkcs8: Vec<u8>,
    rsa: PairRsaKey,
}

impl IdsMessageIdentity {
    /// Generate a fresh Legacy Pair identity (P-256 + RSA-1280).
    pub fn generate() -> Result<Self> {
        let ec_scalar = p256::random_scalar();
        let pt = p256::scalar_mul_base(&BigUint::from_bytes_be(&ec_scalar))
            .ok_or_else(|| IMessageError::Crypto("P-256 keygen failed".into()))?;
        let ec_public = p256::encode_uncompressed_point(&pt);
        let ec_pkcs8 = encode_p256_pkcs8(&ec_scalar, &ec_public);
        let rsa = PairRsaKey::generate_1280()?;
        Ok(Self {
            ec_scalar,
            ec_public,
            ec_pkcs8,
            rsa,
        })
    }

    /// Reconstruct from persisted EC PKCS#8 DER (`msg_ec.der`) and RSA PKCS#1 DER (`msg_rsa.der`).
    pub fn from_der(ec_pkcs8: &[u8], rsa_pkcs1: &[u8]) -> Result<Self> {
        let ec_scalar = parse_p256_private_der(ec_pkcs8)?;
        let pt = p256::scalar_mul_base(&BigUint::from_bytes_be(&ec_scalar))
            .ok_or_else(|| IMessageError::Crypto("invalid EC private scalar".into()))?;
        let ec_public = p256::encode_uncompressed_point(&pt);
        let rsa = PairRsaKey::from_pkcs1_der(rsa_pkcs1)?;
        Ok(Self {
            ec_scalar,
            ec_public,
            ec_pkcs8: ec_pkcs8.to_vec(),
            rsa,
        })
    }

    /// PKCS#8 DER bytes of the P-256 signing private key.
    pub fn signing_pkcs8(&self) -> &[u8] {
        &self.ec_pkcs8
    }

    /// PKCS#1 DER bytes of the RSA-1280 encryption private key.
    pub fn encryption_pkcs1(&self) -> Vec<u8> {
        self.rsa.pkcs1_der.clone()
    }

    /// Extract the public identity bundle.
    pub fn public_identity(&self) -> IdsPublicIdentity {
        IdsPublicIdentity {
            ec_public: self.ec_public.clone(),
            rsa_public_der: self.rsa.public_pkcs1_der(),
        }
    }

    /// Encode the 249-byte `public-message-identity-key` ASN.1 DER blob.
    pub fn encode_public(&self) -> Vec<u8> {
        self.public_identity().encode()
    }
}

fn aes128_ctr_xor(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut out = Vec::with_capacity(data.len());
    let mut counter = u128::from_be_bytes(*iv);
    for chunk in data.chunks(16) {
        let mut block = GenericArray::clone_from_slice(&counter.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// Seal `plaintext` using Apple's Legacy Pair protocol (`E = "pair"`).
pub fn pair_encrypt(
    sender: &IdsMessageIdentity,
    recipient: &IdsPublicIdentity,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let hash_a = sender.public_identity().identity_hash();
    let hash_b = recipient.identity_hash();

    let mut seed = [0u8; 11];
    rand::rngs::OsRng.fill_bytes(&mut seed);

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&seed).expect("hmac");
    mac.update(plaintext);
    mac.update(&[0x02]);
    mac.update(&hash_a);
    mac.update(&hash_b);
    let hm = mac.finalize().into_bytes();

    let mut aes_key = [0u8; 16];
    aes_key[..11].copy_from_slice(&seed);
    aes_key[11..16].copy_from_slice(&hm[..5]);
    seed.zeroize();

    let mut iv = [0u8; 16];
    iv[15] = 0x01;
    let c = aes128_ctr_xor(&aes_key, &iv, plaintext);

    let split = c.len().min(100);
    let mut rsa_plain = Vec::with_capacity(16 + split);
    rsa_plain.extend_from_slice(&aes_key);
    rsa_plain.extend_from_slice(&c[..split]);
    aes_key.zeroize();

    let (n, e) = parse_rsa_public_pkcs1(&recipient.rsa_public_der)?;
    let mod_len = (n.bits() as usize).div_ceil(8);
    let mut oaep_seed = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut oaep_seed);
    let em = oaep_sha1_encode(&rsa_plain, &oaep_seed, mod_len)?;
    rsa_plain.zeroize();
    oaep_seed.zeroize();

    let ct_num = BigUint::from_bytes_be(&em).modpow(&e, &n);
    let ct_raw = ct_num.to_bytes_be();
    let mut rsa_body = vec![0u8; mod_len];
    let take = ct_raw.len().min(mod_len);
    rsa_body[mod_len - take..].copy_from_slice(&ct_raw[ct_raw.len() - take..]);

    let mut body = Vec::with_capacity(rsa_body.len() + (c.len() - split));
    body.extend_from_slice(&rsa_body);
    body.extend_from_slice(&c[split..]);

    let body_len = u16::try_from(body.len())
        .map_err(|_| IMessageError::Crypto("Legacy Pair body exceeds u16 length".into()))?;
    let digest = Sha1::digest(&body);
    let sig = p256::ecdsa_sign_der(&sender.ec_scalar, &digest)?;
    let sig_len = u8::try_from(sig.len())
        .map_err(|_| IMessageError::Crypto("Legacy Pair signature exceeds u8 length".into()))?;

    let mut payload = Vec::with_capacity(4 + body.len() + sig.len());
    payload.push(0x02);
    payload.extend_from_slice(&body_len.to_be_bytes());
    payload.extend_from_slice(&body);
    payload.push(sig_len);
    payload.extend_from_slice(&sig);
    Ok(payload)
}

/// Verify and decrypt an Apple Legacy Pair payload (`E = "pair"`).
pub fn pair_decrypt(
    recipient: &IdsMessageIdentity,
    sender: &IdsPublicIdentity,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() < 4 || payload[0] != 0x02 {
        return Err(IMessageError::Crypto(
            "Legacy Pair payload missing version 0x02 header".into(),
        ));
    }
    let body_len = usize::from(u16::from_be_bytes([payload[1], payload[2]]));
    if payload.len() < 3 + body_len + 1 {
        return Err(IMessageError::Crypto("Legacy Pair payload truncated".into()));
    }
    let body = &payload[3..3 + body_len];
    let sig_len = usize::from(payload[3 + body_len]);
    let sig = payload
        .get(4 + body_len..4 + body_len + sig_len)
        .ok_or_else(|| IMessageError::Crypto("Legacy Pair signature truncated".into()))?;

    // Verify ECDSA-P256-SHA1 signature before touching RSA decryption.
    let sender_pt = p256::parse_uncompressed_point(&sender.ec_public)?;
    let body_digest = Sha1::digest(body);
    if !p256::ecdsa_verify_der(&sender_pt, &body_digest, sig) {
        return Err(IMessageError::Crypto(
            "Legacy Pair ECDSA signature verification failed".into(),
        ));
    }

    let mod_len = (recipient.rsa.n.bits() as usize).div_ceil(8);
    if body.len() < mod_len {
        return Err(IMessageError::Crypto(
            "Legacy Pair body shorter than RSA modulus".into(),
        ));
    }
    let em = recipient.rsa.decrypt_raw(&body[..mod_len])?;
    let mut rsa_plain = oaep_sha1_decode(&em)?;
    if rsa_plain.len() < 16 {
        rsa_plain.zeroize();
        return Err(IMessageError::Crypto(
            "Legacy Pair decrypted RSA block shorter than AES key".into(),
        ));
    }
    let mut aes_key = [0u8; 16];
    aes_key.copy_from_slice(&rsa_plain[..16]);
    let mut c = Vec::with_capacity((rsa_plain.len() - 16) + (body.len() - mod_len));
    c.extend_from_slice(&rsa_plain[16..]);
    c.extend_from_slice(&body[mod_len..]);
    rsa_plain.zeroize();

    let mut iv = [0u8; 16];
    iv[15] = 0x01;
    let plaintext = aes128_ctr_xor(&aes_key, &iv, &c);

    // Recompute HMAC-SHA256 integrity check over plaintext || 0x02 || hash_A || hash_B.
    let hash_a = sender.identity_hash();
    let hash_b = recipient.public_identity().identity_hash();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&aes_key[..11]).expect("hmac");
    mac.update(&plaintext);
    mac.update(&[0x02]);
    mac.update(&hash_a);
    mac.update(&hash_b);
    let hm = mac.finalize().into_bytes();
    let tag_ok = ct_eq(&hm[..5], &aes_key[11..16]);
    aes_key.zeroize();
    if !tag_ok {
        return Err(IMessageError::Crypto(
            "Legacy Pair HMAC integrity check failed".into(),
        ));
    }
    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// Peer Capabilities, Device Targets, Messages, and Events
// ---------------------------------------------------------------------------

/// Signing credentials for IDS `c = 96` (`id-query`) requests.
pub enum IdSigningKey<'a> {
    Rsa {
        key: &'a RsaPrivateKey,
        cert_der: &'a [u8],
    },
}

/// Capabilities advertised by a peer device in `id-query` `client-data`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerCapabilities {
    pub ngm_version: Option<u64>,
    pub ec_version: Option<u64>,
    pub kt_version: Option<u64>,
    pub supports_ack_v1: bool,
    pub supports_emoji_tapbacks: bool,
    pub supports_typing: bool,
    pub supports_certified_delivery: bool,
    pub supports_media_v2: bool,
    pub supports_balloons: bool,
    pub supports_send_later: bool,
}

/// Classical NGM-EC public key material for a peer device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NgmDevicePublic {
    pub device_public: [u8; 32],
    pub prekey_public: [u8; 32],
    pub prekey_timestamp_bits: u64,
    pub prekey_signature: [u8; 64],
    pub tetra_version: Option<u32>,
}

/// One resolved peer device from `c = 96` `id-query`.
#[derive(Clone, Debug)]
pub struct DeviceTarget {
    pub participant: String,
    pub push_token: Vec<u8>,
    pub session_token: Vec<u8>,
    pub identity: IdsPublicIdentity,
    pub ngm: Option<NgmDevicePublic>,
    pub tetra: Option<TetraPrekeyBundle>,
    pub capabilities: PeerCapabilities,
    pub linked_uris: Vec<String>,
}

/// Minimum acceptable E2E protocol floor enforced by [`Messenger`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum MinEncryption {
    #[default]
    Pair,
    NgmEc,
    Tetra,
}

/// Decoded or outbound iMessage (`c = 100`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IMMessage {
    pub id: String,
    pub text: String,
    pub xml: Option<String>,
    pub participants: Vec<String>,
    pub sender: String,
    pub group_id: String,
    pub group_name: Option<String>,
    pub group_version: u64,
    pub subject: Option<String>,
    pub reply_to_guid: Option<String>,
    pub reply_to_part: Option<u64>,
    pub effect: Option<String>,
    pub is_audio_message: bool,
    pub attachments: Vec<AttachmentXml>,
    pub rich_text: Vec<RichTextRun>,
    pub ati_blob: Option<Vec<u8>>,
    pub schedule_type: Option<u64>,
    pub scheduled_date_bits: Option<u64>,
    pub nickname_record_id: Option<String>,
    pub nickname_record_key: Option<Vec<u8>>,
    pub balloon_bundle_id: Option<String>,
    pub balloon_payload: Option<Vec<u8>>,
}

impl IMMessage {
    /// Construct a plain-text iMessage with a fresh uppercase UUIDv4 GUID.
    pub fn new_text(text: &str, participants: Vec<String>, sender: String) -> Self {
        let (_, id) = random_uuid();
        let (_, group_id) = random_uuid();
        Self {
            id,
            text: text.to_owned(),
            participants,
            sender,
            group_id,
            ..Default::default()
        }
    }

    /// Construct a rich-text / iOS 18 text-effect iMessage carrying an `ati` blob.
    pub fn new_rich_text(runs: Vec<RichTextRun>, participants: Vec<String>, sender: String) -> Self {
        let text: String = runs.iter().map(|r| r.text.as_str()).collect();
        let ati_blob = crate::message_ops::build_ati_blob(&runs).ok();
        let mut msg = Self::new_text(&text, participants, sender);
        msg.rich_text = runs;
        msg.ati_blob = ati_blob;
        msg
    }

    /// Construct an attachment iMessage with `<FILE .../>` XML markup.
    pub fn new_attachments(
        attachments: Vec<AttachmentXml>,
        caption: Option<&str>,
        participants: Vec<String>,
        sender: String,
    ) -> Self {
        let xml = render_attachment_xml(&attachments, caption);
        let mut msg = Self::new_text(caption.unwrap_or(""), participants, sender);
        msg.xml = Some(xml);
        msg.attachments = attachments;
        msg
    }

    /// Construct a native Apple iMessage Audio Message (`c = 100`, `am = true`,
    /// `t = "\u{FFFC}"`) carrying a single `<FILE .../>` attachment element.
    ///
    /// Fills in native Apple Voice Message defaults (`"Audio Message.caf"`,
    /// `"com.apple.coreaudio-format"`, `"audio/x-caf"`) when omitted, clears
    /// image dimensions (`width`/`height`), and clears `is_inline` so iOS/macOS
    /// Messages renders a native waveform bubble rather than a generic file card.
    pub fn new_audio_message(
        mut att: AttachmentXml,
        participants: Vec<String>,
        sender: String,
    ) -> Self {
        if att.name.trim().is_empty() {
            att.name = AUDIO_MESSAGE_FILENAME.to_owned();
        }
        if att.uti_type.is_none() {
            att.uti_type = Some(AUDIO_MESSAGE_UTI.to_owned());
        }
        if att.mime_type.is_none() {
            att.mime_type = Some(AUDIO_MESSAGE_MIME.to_owned());
        }
        att.width = None;
        att.height = None;
        att.is_inline = false;
        let mut msg = Self::new_attachments(vec![att], None, participants, sender);
        msg.text = "\u{fffc}".to_owned();
        msg.is_audio_message = true;
        msg
    }

    /// Serialize into the inner `c = 100` payload bytes.
    ///
    /// Gzips with zlib level 9 (`mtime = 0`) unless `x` XML markup is present,
    /// matching Apple's requirement that XML messages travel uncompressed.
    pub fn to_inner_payload(&self) -> Result<Vec<u8>> {
        let wire_text = if self.is_audio_message && self.text.is_empty() {
            "\u{fffc}"
        } else {
            self.text.as_str()
        };
        let mut entries = vec![
            ("gv".into(), BValue::str("8")),
            (
                "p".into(),
                BValue::Array(self.participants.iter().map(|p| BValue::str(p)).collect()),
            ),
            ("pv".into(), BValue::UInt(self.group_version)),
            ("r".into(), BValue::str(&self.id)),
            ("t".into(), BValue::str(wire_text)),
            ("v".into(), BValue::str("1")),
        ];
        if !self.group_id.is_empty() {
            entries.push(("gid".into(), BValue::str(&self.group_id)));
        }
        if let Some(name) = &self.group_name {
            entries.push(("n".into(), BValue::str(name)));
        }
        if !self.is_audio_message {
            if let Some(subj) = &self.subject {
                entries.push(("s".into(), BValue::str(subj)));
            }
        }
        if let Some(reply_guid) = &self.reply_to_guid {
            if let Some(tg) = format_reply_tg(reply_guid, self.reply_to_part) {
                entries.push(("tg".into(), BValue::str(&tg)));
            }
        }
        if let Some(effect) = &self.effect {
            entries.push(("iid".into(), BValue::str(effect)));
        }
        if self.is_audio_message {
            entries.push(("am".into(), BValue::Bool(true)));
        }
        if let Some(ati) = &self.ati_blob {
            entries.push(("ati".into(), BValue::data(ati)));
        }
        if let Some(st) = self.schedule_type {
            entries.push(("st".into(), BValue::UInt(st)));
        }
        if let Some(sd) = self.scheduled_date_bits {
            entries.push(("sd".into(), BValue::Date(f64::from_bits(sd))));
        }
        if let Some(nr) = &self.nickname_record_id {
            entries.push(("nr".into(), BValue::str(nr)));
        }
        if let Some(nk) = &self.nickname_record_key {
            entries.push(("nk".into(), BValue::data(nk)));
        }
        if let Some(bid) = &self.balloon_bundle_id {
            entries.push(("bid".into(), BValue::str(bid)));
        }
        if let Some(bp) = &self.balloon_payload {
            entries.push(("bp".into(), BValue::data(bp)));
        }
        let xml_str = self.xml.clone().or_else(|| {
            if self.attachments.is_empty() {
                None
            } else {
                let cleaned_caption = if self.is_audio_message {
                    None
                } else {
                    let stripped = self.text.replace('\u{fffc}', "");
                    (!stripped.is_empty()).then_some(stripped)
                };
                Some(render_attachment_xml(
                    &self.attachments,
                    cleaned_caption.as_deref(),
                ))
            }
        });
        let has_xml = if let Some(x) = &xml_str {
            entries.push(("x".into(), BValue::str(x)));
            true
        } else {
            false
        };

        let raw = write_bplist(&BValue::Dict(entries));
        if has_xml {
            Ok(raw)
        } else {
            gzip_compress(&raw)
        }
    }

    /// Decode an inner `c = 100` payload (raw or gzipped bplist) into [`IMMessage`].
    pub fn from_inner_dict(d: &plist::Dictionary, fallback_id: &str, sender: &str) -> Result<Self> {
        let get_s = |k: &str| d.get(k).and_then(plist::Value::as_string).map(str::to_owned);
        let xml = get_s("x");
        let attachments = xml
            .as_deref()
            .map(parse_attachments_xml)
            .unwrap_or_default();
        let ati_blob = d
            .get("ati")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec);
        let rich_text = ati_blob
            .as_deref()
            .and_then(|b| parse_ati_blob(b).ok())
            .unwrap_or_default();
        let (reply_to_part, reply_to_guid) = match get_s("tg") {
            Some(tg) => {
                let (part, guid) = parse_part_guid(&tg);
                (part, Some(guid))
            }
            None => (None, None),
        };
        let participants = d
            .get("p")
            .and_then(plist::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(plist::Value::as_string)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let nb_dict: Option<plist::Dictionary> = d.get("nb").and_then(|v| {
            if let Some(dict) = v.as_dictionary() {
                Some(dict.clone())
            } else if let Some(raw) = v.as_data() {
                plist::from_bytes::<plist::Value>(raw)
                    .ok()
                    .and_then(plist::Value::into_dictionary)
            } else {
                None
            }
        });
        let nickname_record_id = get_s("nr")
            .or_else(|| get_s("nicknameRecordID"))
            .or_else(|| {
                nb_dict.as_ref().and_then(|nb| {
                    nb.get("nr")
                        .or_else(|| nb.get("nicknameRecordID"))
                        .and_then(plist::Value::as_string)
                        .map(str::to_owned)
                })
            })
            .filter(|s| !s.trim().is_empty());
        let nickname_record_key = d
            .get("nk")
            .or_else(|| d.get("truncatedNicknameRecordKey"))
            .and_then(extract_nickname_key_bytes)
            .or_else(|| {
                nb_dict.as_ref().and_then(|nb| {
                    nb.get("nk")
                        .or_else(|| nb.get("truncatedNicknameRecordKey"))
                        .and_then(extract_nickname_key_bytes)
                })
            });
        let raw_text = get_s("t").unwrap_or_default();
        let text = if !attachments.is_empty() && raw_text.contains('\u{fffc}') {
            raw_text.replace('\u{fffc}', "").trim().to_owned()
        } else {
            raw_text
        };
        let is_audio_message = d
            .get("am")
            .and_then(|v| {
                v.as_boolean()
                    .or_else(|| v.as_unsigned_integer().map(|n| n != 0))
                    .or_else(|| v.as_signed_integer().map(|n| n != 0))
            })
            .unwrap_or(false);
        let balloon_bundle_id = get_s("bid");
        let balloon_payload = d
            .get("bp")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec);
        Ok(Self {
            id: get_s("r").unwrap_or_else(|| fallback_id.to_owned()),
            text,
            xml,
            participants,
            sender: sender.to_owned(),
            group_id: get_s("gid").unwrap_or_default(),
            group_name: get_s("n"),
            group_version: d
                .get("pv")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0),
            subject: get_s("s"),
            reply_to_guid,
            reply_to_part,
            effect: get_s("iid"),
            is_audio_message,
            attachments,
            rich_text,
            ati_blob,
            schedule_type: d.get("st").and_then(plist::Value::as_unsigned_integer),
            scheduled_date_bits: None,
            nickname_record_id,
            nickname_record_key,
            balloon_bundle_id,
            balloon_payload,
        })
    }
}

/// Normalize an inline-reply target GUID and part index into Apple's canonical
/// `"p:<part>/<UPPERCASE_UUID>"` wire format for the `tg` field.
///
/// Strips accidental `p:<n>/`, `bp:`, or `r:...` prefixes (case-insensitive,
/// including stacked prefixes) and uppercases the bare GUID.
pub fn format_reply_tg(reply_guid: &str, reply_part: Option<u64>) -> Option<String> {
    let mut s = reply_guid.trim();
    let mut embedded_part: Option<u64> = None;
    loop {
        if s.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("bp:")) {
            s = s[3..].trim();
            continue;
        }
        if s.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("p:")) {
            let rest = &s[2..];
            if let Some((idx_str, after)) = rest.split_once('/') {
                if !idx_str.is_empty() && idx_str.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(idx) = idx_str.parse::<u64>() {
                        if embedded_part.is_none() {
                            embedded_part = Some(idx);
                        }
                        s = after.trim();
                        continue;
                    }
                }
            }
        }
        if s.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("r:")) {
            let mut rest = s[2..].trim();
            let mut first_segment = true;
            // Apple range/reply GUIDs can carry multiple numeric segments (e.g. `r:0:0:39:UUID`).
            while let Some(pos) = rest.find([':', '/']) {
                let prefix = &rest[..pos];
                if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) {
                    if first_segment && embedded_part.is_none() {
                        if let Ok(idx) = prefix.parse::<u64>() {
                            embedded_part = Some(idx);
                        }
                    }
                    first_segment = false;
                    rest = rest[pos + 1..].trim();
                } else {
                    break;
                }
            }
            s = rest;
            continue;
        }
        break;
    }
    if s.is_empty() {
        return None;
    }
    let part = reply_part.or(embedded_part).unwrap_or(0);
    Some(format!("p:{part}/{}", s.to_ascii_uppercase()))
}

/// Envelope metadata attached to non-message received events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventMeta {
    pub sender: Option<String>,
    pub uuid: Option<String>,
    pub timestamp_ns: Option<u64>,
    pub verified: Option<bool>,
}

/// Incoming APNs courier event decoded by [`Messenger::poll_messages_with_signer`].
#[derive(Clone, Debug)]
pub enum ReceivedEvent {
    Message {
        msg: IMMessage,
        sender: String,
        verified: Option<bool>,
        wants_delivered: bool,
        timestamp_ns: Option<u64>,
        target_uri: Option<String>,
    },
    Reaction {
        payload: ReactionPayload,
        meta: EventMeta,
    },
    Edit {
        payload: EditPayload,
        meta: EventMeta,
    },
    Unsend {
        payload: UnsendPayload,
        meta: EventMeta,
    },
    Typing {
        payload: TypingPayload,
        meta: EventMeta,
    },
    Rename {
        payload: RenamePayload,
        meta: EventMeta,
    },
    Participants {
        payload: ParticipantChange,
        meta: EventMeta,
    },
    GroupPhoto {
        payload: GroupPhotoPayload,
        meta: EventMeta,
    },
    Balloon {
        payload: BalloonPayload,
        meta: EventMeta,
    },
    Delivered {
        uuid: Option<String>,
        sender: Option<String>,
        timestamp_ns: Option<u64>,
    },
    Read {
        uuid: Option<String>,
        sender: Option<String>,
        timestamp_ns: Option<u64>,
    },
    Played {
        uuid: Option<String>,
        sender: Option<String>,
        timestamp_ns: Option<u64>,
    },
    Saved {
        uuid: Option<String>,
        sender: Option<String>,
        timestamp_ns: Option<u64>,
    },
    SendConfirm {
        uuid: Option<String>,
        status: i64,
    },
    Error {
        for_uuid: Option<String>,
        status: Option<i64>,
        error: Option<String>,
        sender: Option<String>,
        sender_token: Option<Vec<u8>>,
    },
    KeyMismatch {
        sender: Option<String>,
        token: Option<Vec<u8>>,
    },
    RegistrationRefreshRequired {
        command: u64,
    },
    /// Non-transport packet decode failure (strictly secret-free: command code,
    /// sorted top-level outer plist key names, and error message — never plaintext,
    /// handles, or key material). Emitted so a single malformed or undecodable
    /// packet never aborts the poll loop or drops subsequent queued notifications.
    DecodeError {
        command: i64,
        outer_keys: Vec<String>,
        error: String,
    },
    /// Incoming FaceTime signaling (`com.apple.private.alloy.facetime.multi` /
    /// `com.apple.private.alloy.facetime.video`) or QuickRelay allocation
    /// (`com.apple.private.alloy.quickrelay`) event.
    FaceTime(crate::facetime::FaceTimeEvent),
    Unknown {
        command: i64,
        raw: plist::Dictionary,
    },
}

#[derive(Clone, Debug)]
struct SentEnvelope {
    req_i: u64,
    tokens: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Confirm5032Action {
    AllOk,
    Done,
    DoneNeedsRetry,
    KeepWaiting,
    QueueAndKeepWaiting,
    QueueAndStop,
    Unrelated,
}

#[derive(Clone, Debug)]
struct Confirm5032Tracker {
    guid: String,
    sent_envelopes: usize,
    ok_count: usize,
    failed_5032_count: usize,
    other_err_count: usize,
    needs_retry: bool,
    envelopes: Vec<SentEnvelope>,
    seen_req_is: HashSet<u64>,
    succeeded_req_is: HashSet<u64>,
    failed_5032_req_is: HashSet<u64>,
}

impl Confirm5032Tracker {
    fn new(guid: &str, envelopes: &[SentEnvelope]) -> Self {
        Self {
            guid: guid.to_owned(),
            sent_envelopes: envelopes.len(),
            ok_count: 0,
            failed_5032_count: 0,
            other_err_count: 0,
            needs_retry: false,
            envelopes: envelopes.to_vec(),
            seen_req_is: HashSet::new(),
            succeeded_req_is: HashSet::new(),
            failed_5032_req_is: HashSet::new(),
        }
    }

    fn observe(
        &mut self,
        confirm_uuid: Option<&str>,
        status: i64,
        req_i: Option<u64>,
    ) -> Confirm5032Action {
        let matches_guid = confirm_uuid.is_some_and(|u| u.eq_ignore_ascii_case(&self.guid));
        let matches_req_i = req_i.is_some_and(|i| self.envelopes.iter().any(|e| e.req_i == i));

        // If the confirmation carries an explicit `i` that belongs to another send (not ours)
        // and does not match our GUID, treat it as unrelated.
        if !matches_guid && req_i.is_some() && !matches_req_i {
            return Confirm5032Action::Unrelated;
        }
        // Deduplicate repeated confirmations carrying the same `i` so a duplicate OK
        // cannot mask a sibling envelope's 5032.
        if let Some(i) = req_i {
            if matches_req_i && !self.seen_req_is.insert(i) {
                return Confirm5032Action::KeepWaiting;
            }
        }

        if matches_guid && status == 0 {
            self.ok_count += 1;
            if let Some(i) = req_i {
                if matches_req_i {
                    self.succeeded_req_is.insert(i);
                }
            }
            let seen = self.ok_count + self.failed_5032_count + self.other_err_count;
            if !self.needs_retry && self.ok_count >= self.sent_envelopes {
                return Confirm5032Action::AllOk;
            }
            if seen >= self.sent_envelopes {
                return if self.needs_retry {
                    Confirm5032Action::DoneNeedsRetry
                } else {
                    Confirm5032Action::Done
                };
            }
            return Confirm5032Action::KeepWaiting;
        }
        if status == 5032
            && (matches_guid || (confirm_uuid.is_none() && (req_i.is_none() || matches_req_i)))
        {
            self.needs_retry = true;
            self.failed_5032_count += 1;
            if let Some(i) = req_i {
                if matches_req_i {
                    self.failed_5032_req_is.insert(i);
                }
            }
            let seen = self.ok_count + self.failed_5032_count + self.other_err_count;
            if (confirm_uuid.is_none() && req_i.is_none()) || seen >= self.sent_envelopes {
                return Confirm5032Action::DoneNeedsRetry;
            }
            return Confirm5032Action::KeepWaiting;
        }
        if matches_guid {
            self.other_err_count += 1;
            let seen = self.ok_count + self.failed_5032_count + self.other_err_count;
            if seen >= self.sent_envelopes {
                return Confirm5032Action::QueueAndStop;
            }
            return Confirm5032Action::QueueAndKeepWaiting;
        }
        Confirm5032Action::Unrelated
    }
}

fn target_changed_from_prev(
    old_by_token: &HashMap<&[u8], &DeviceTarget>,
    candidate: &DeviceTarget,
) -> bool {
    match old_by_token.get(candidate.push_token.as_slice()) {
        None => true,
        Some(prev) => prev.session_token != candidate.session_token || prev.tetra != candidate.tetra,
    }
}

fn select_5032_retry_targets(
    old_targets: &[DeviceTarget],
    refreshed: &[DeviceTarget],
    tracker: &Confirm5032Tracker,
) -> Vec<DeviceTarget> {
    let old_by_token: HashMap<&[u8], &DeviceTarget> = old_targets
        .iter()
        .map(|t| (t.push_token.as_slice(), t))
        .collect();

    if !tracker.succeeded_req_is.is_empty() {
        let mut healthy_tokens: HashSet<&[u8]> = HashSet::new();
        for env in &tracker.envelopes {
            if tracker.succeeded_req_is.contains(&env.req_i)
                && !tracker.failed_5032_req_is.contains(&env.req_i)
            {
                for tok in &env.tokens {
                    healthy_tokens.insert(tok.as_slice());
                }
            }
        }
        // Always exclude devices whose envelope was confirmed status=0, even if the
        // failing device disappeared from `refreshed` (leaving an empty retry list).
        return refreshed
            .iter()
            .filter(|t| !healthy_tokens.contains(t.push_token.as_slice()))
            .cloned()
            .collect();
    }

    if tracker.ok_count > 0 {
        let changed: Vec<DeviceTarget> = refreshed
            .iter()
            .filter(|t| target_changed_from_prev(&old_by_token, t))
            .cloned()
            .collect();
        if !changed.is_empty() {
            return changed;
        }
        // If at least one old target disappeared on refresh while all remaining targets
        // are unchanged and an envelope succeeded, the stale device was removed from IDS.
        let disappeared = old_targets
            .iter()
            .any(|old| !refreshed.iter().any(|r| r.push_token == old.push_token));
        if disappeared {
            return Vec::new();
        }
    }

    refreshed.to_vec()
}

// ---------------------------------------------------------------------------
// Messenger: Madrid transport, E2E encryption, and session management
// ---------------------------------------------------------------------------

/// Per-peer and per-message rate limiter preventing `c = 120` Tetra NACK storms.
#[derive(Default)]
struct TetraNackRateLimiter {
    seen_order: VecDeque<(Vec<u8>, String)>,
    seen_set: HashSet<(Vec<u8>, String)>,
    last_sent_by_peer: HashMap<Vec<u8>, Instant>,
}

impl TetraNackRateLimiter {
    fn can_send_at(&self, now: Instant, peer_token: &[u8], for_uuid: &str) -> bool {
        let guid = for_uuid.trim().to_ascii_uppercase();
        if peer_token.is_empty() || guid.is_empty() {
            return false;
        }
        if self.seen_set.contains(&(peer_token.to_vec(), guid)) {
            return false;
        }
        if self
            .last_sent_by_peer
            .get(peer_token)
            .is_some_and(|&prev| now.saturating_duration_since(prev) < TETRA_NACK_COOLDOWN)
        {
            return false;
        }
        true
    }

    fn record_sent_at(&mut self, now: Instant, peer_token: &[u8], for_uuid: &str) {
        let guid = for_uuid.trim().to_ascii_uppercase();
        if peer_token.is_empty() || guid.is_empty() {
            return;
        }
        let key = (peer_token.to_vec(), guid);
        if self.seen_set.insert(key.clone()) {
            self.seen_order.push_back(key);
            while self.seen_order.len() > TETRA_NACK_SEEN_CAP {
                if let Some(evicted) = self.seen_order.pop_front() {
                    self.seen_set.remove(&evicted);
                }
            }
        }
        if self.last_sent_by_peer.len() >= 512 {
            self.last_sent_by_peer
                .retain(|_, ts| now.saturating_duration_since(*ts) < TETRA_NACK_COOLDOWN);
        }
        self.last_sent_by_peer.insert(peer_token.to_vec(), now);
    }
}

/// High-level iMessage courier messenger managing `id-query` (`c = 96`),
/// per-device PQ3/Tetra, NGM-EC, and Legacy Pair sealing/opening, MMCS
/// attachment transfers, and incoming event dispatch.
pub struct Messenger {
    /// Active APNs packed courier connection.
    pub courier: Courier,
    identity: IdsMessageIdentity,
    ngm: Option<NgmIdentity>,
    self_handle: String,
    id_query_url: String,
    min_encryption: MinEncryption,
    tetra_sessions: HashMap<Vec<u8>, TetraSessionStore<TetraSessionState>>,
    ec_send_counters: HashMap<Vec<u8>, u32>,
    ec_recv_windows: HashMap<Vec<u8>, RecvCounterWindow>,
    peer_cache: HashMap<Vec<u8>, DeviceTarget>,
    pending_notifications: VecDeque<ApnsNotification>,
    mmcs_cfg: MmcsConfig,
    tetra_nack_limiter: TetraNackRateLimiter,
}

impl Messenger {
    /// Create a new [`Messenger`] bound to an active [`Courier`], Legacy Pair
    /// [`IdsMessageIdentity`], and caller handle (`mailto:...` or `tel:...`).
    ///
    /// Preserves any topics already subscribed on `courier` (such as
    /// `com.apple.private.alloy.sms`) while ensuring `TOPIC_MADRID`,
    /// `TOPIC_PRIVATE_IDS`, `TOPIC_FACETIME_MULTI`, `TOPIC_FACETIME_VIDEO`, and
    /// `TOPIC_QUICKRELAY` are included.
    pub fn new(
        mut courier: Courier,
        identity: IdsMessageIdentity,
        self_handle: String,
    ) -> Result<Self> {
        let mut topics: Vec<String> = courier.enabled_topics().to_vec();
        for required in DEFAULT_APNS_TOPICS {
            if !topics.iter().any(|t| t == required) {
                topics.push((*required).to_owned());
            }
        }
        courier.set_state(1)?;
        courier.filter_topics(&[])?;
        courier.filter_topics(&topics)?;
        Ok(Self {
            courier,
            identity,
            ngm: None,
            self_handle,
            id_query_url: DEFAULT_ID_QUERY_URL.to_owned(),
            min_encryption: MinEncryption::Pair,
            tetra_sessions: HashMap::new(),
            ec_send_counters: HashMap::new(),
            ec_recv_windows: HashMap::new(),
            peer_cache: HashMap::new(),
            pending_notifications: VecDeque::new(),
            mmcs_cfg: MmcsConfig::default(),
            tetra_nack_limiter: TetraNackRateLimiter::default(),
        })
    }

    #[cfg(test)]
    fn new_for_test(
        courier: Courier,
        identity: IdsMessageIdentity,
        self_handle: String,
    ) -> Self {
        Self {
            courier,
            identity,
            ngm: None,
            self_handle,
            id_query_url: DEFAULT_ID_QUERY_URL.to_owned(),
            min_encryption: MinEncryption::Pair,
            tetra_sessions: HashMap::new(),
            ec_send_counters: HashMap::new(),
            ec_recv_windows: HashMap::new(),
            peer_cache: HashMap::new(),
            pending_notifications: VecDeque::new(),
            mmcs_cfg: MmcsConfig::default(),
            tetra_nack_limiter: TetraNackRateLimiter::default(),
        }
    }

    /// Override the [`MmcsConfig`] used when automatically fetching oversized
    /// MMCS-offloaded APNs payloads.
    pub fn set_mmcs_config(&mut self, cfg: MmcsConfig) {
        self.mmcs_cfg = cfg;
    }

    /// Number of queued APNs notifications awaiting dispatch by [`Self::poll_messages`].
    pub fn pending_notification_count(&self) -> usize {
        self.pending_notifications.len()
    }

    /// Attach the local NGM / PQ3 device identity (enabling `tetra` and `pair-ec`).
    pub fn set_ngm(&mut self, ngm: NgmIdentity) {
        self.ngm = Some(ngm);
    }

    /// Enforce a minimum outbound encryption protocol floor.
    pub fn set_min_encryption(&mut self, min: MinEncryption) {
        self.min_encryption = min;
    }

    /// Override the `id-query` endpoint URL (e.g. from a live `IdsServerBag`).
    pub fn set_id_query_url(&mut self, url: impl Into<String>) {
        self.id_query_url = url.into();
    }

    /// Reconnect the underlying APNs courier via `lifecycle`. Returns `true`
    /// when Apple rotated the push token (requiring IDS re-registration).
    pub fn reconnect(&mut self, lifecycle: &mut CourierLifecycle) -> Result<bool> {
        let prev_token = lifecycle.token().map(<[u8]>::to_vec);
        let new_courier = lifecycle.connect()?;
        let changed = prev_token.as_deref() != lifecycle.token();
        self.courier = new_courier;
        Ok(changed)
    }

    /// Send a `c = 160` storage flush ack on `com.apple.madrid`.
    pub fn send_cache_flush(&mut self) -> Result<()> {
        let (uuid_bytes, _) = random_uuid();
        let env = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&uuid_bytes)),
            ("c".into(), BValue::UInt(160)),
            ("i".into(), BValue::UInt(random_msg_id() as u64)),
            ("ua".into(), BValue::str(&crate::ids::device_ua())),
            ("v".into(), BValue::UInt(8)),
        ]));
        let msg_id = self.courier.next_msg_id();
        self.courier.send_message(TOPIC_MADRID, &env, msg_id)?;
        Ok(())
    }

    /// Resolve peer devices and E2E prekeys via APNs dual-mode `c = 96` `id-query`
    /// on `com.apple.madrid`.
    ///
    /// Enforces the PQ3 no-downgrade invariant: any device advertising a PQ3
    /// prekey (`PreKeyData` field 4) whose registration signature fails
    /// verification is omitted rather than downgraded to classical encryption.
    pub fn query_devices(
        &mut self,
        uris: &[String],
        signer: &IdSigningKey<'_>,
    ) -> Result<Vec<DeviceTarget>> {
        self.query_devices_for_service(TOPIC_MADRID, TOPIC_MADRID, uris, signer)
    }

    /// Resolve peer devices for an explicit `(topic, main_service)` using a raw RSA
    /// registration key and the per-service issued `service_cert` DER bytes.
    ///
    /// Sends `x-id-sub-service: <topic>` whenever `topic != main_service`.
    pub fn query_devices_with_cert(
        &mut self,
        topic: &str,
        main_service: &str,
        uris: &[String],
        key: &RsaPrivateKey,
        service_cert: &[u8],
    ) -> Result<Vec<DeviceTarget>> {
        let signer = IdSigningKey::Rsa {
            key,
            cert_der: service_cert,
        };
        self.query_devices_for_service(topic, main_service, uris, &signer)
    }

    /// Parameterized `c = 96` `id-query` supporting arbitrary IDS services and sub-services
    /// (e.g. `com.apple.private.alloy.facetime.multi` or `com.apple.private.alloy.facetime.video`
    /// under main service `com.apple.ess`).
    ///
    /// Sends `x-id-sub-service: <topic>` when `topic != main_service`.
    pub fn query_devices_for_service(
        &mut self,
        topic: &str,
        main_service: &str,
        uris: &[String],
        signer: &IdSigningKey<'_>,
    ) -> Result<Vec<DeviceTarget>> {
        let mut xml_dict = plist::Dictionary::new();
        xml_dict.insert(
            "uris".into(),
            plist::Value::Array(uris.iter().cloned().map(plist::Value::String).collect()),
        );
        let mut xml_bytes = Vec::new();
        plist::to_writer_xml(&mut xml_bytes, &plist::Value::Dictionary(xml_dict))
            .map_err(|e| IMessageError::Plist(format!("id-query xml: {e}")))?;
        let gz_body = gzip_compress(&xml_bytes)?;

        let (req_uuid, _) = random_uuid();
        let headers = build_id_query_headers_for_service(
            signer,
            &gz_body,
            self.courier.token(),
            &self.self_handle,
            topic,
            main_service,
        );
        let mut h_entries: Vec<(String, BValue)> = headers
            .into_iter()
            .map(|(k, v)| (k, BValue::Str(v)))
            .collect();
        h_entries.push(("Content-Encoding".into(), BValue::str("gzip")));

        let env = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&req_uuid)),
            ("b".into(), BValue::data(&gz_body)),
            ("c".into(), BValue::UInt(96)),
            ("cT".into(), BValue::str("application/x-apple-plist")),
            ("h".into(), BValue::Dict(h_entries)),
            ("u".into(), BValue::str(&self.id_query_url)),
            ("v".into(), BValue::UInt(2)),
        ]));
        let msg_id = self.courier.next_msg_id();
        self.courier.send_message(main_service, &env, msg_id)?;

        let main_hash = topic_sha1(main_service);
        let topic_hash = topic_sha1(topic);
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            let Some(pkt) = self.courier.read_packet_timeout(rem)? else {
                break;
            };
            if let Some((_ack_id, status)) = pkt.as_ack() {
                if status != 0 {
                    return Err(IMessageError::Apns(format!(
                        "APNs rejected outbound packet with ack status {status}"
                    )));
                }
                continue;
            }
            let Some(notif) = pkt.as_notification() else {
                continue;
            };
            let _ = self.courier.send_ack(&notif.message_id, 0);
            let matching_dict =
                if notif.topic_hash == main_hash || notif.topic_hash == topic_hash {
                    plist::from_bytes::<plist::Value>(&notif.payload)
                        .ok()
                        .and_then(plist::Value::into_dictionary)
                        .filter(|d| d.get("U").and_then(plist::Value::as_data) == Some(&req_uuid[..]))
                } else {
                    None
                };
            let Some(dict) = matching_dict else {
                self.pending_notifications.push_back(notif);
                continue;
            };
            let body = dict
                .get("b")
                .and_then(plist::Value::as_data)
                .ok_or_else(|| IMessageError::Ids("id-query reply missing body 'b'".into()))?;
            let raw = if body.starts_with(&[0x1f, 0x8b]) {
                gzip_decompress(body)?
            } else {
                body.to_vec()
            };
            let targets = parse_id_query_response(&raw)?;
            for t in &targets {
                self.peer_cache.insert(t.push_token.clone(), t.clone());
            }
            return Ok(targets);
        }
        Err(IMessageError::Network(
            "timed out waiting for c=96 id-query response".into(),
        ))
    }

    /// Seal and send an [`IMMessage`] (`c = 100`) to `targets`. Returns the message GUID.
    pub fn send_message_to_devices(
        &mut self,
        msg: &IMMessage,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        Ok(self.send_message_to_devices_counted(msg, targets)?.0)
    }

    /// Seal and send an [`IMMessage`] (`c = 100`) to `targets`, returning
    /// `(guid, sent_envelopes)` where `sent_envelopes` is the number of
    /// protocol-grouped APNs envelopes (`pair-tetra`, `pair-ec`, `pair`) written.
    pub fn send_message_to_devices_counted(
        &mut self,
        msg: &IMMessage,
        targets: &[DeviceTarget],
    ) -> Result<(String, usize)> {
        let envelopes = self.send_message_to_devices_detailed(msg, targets)?;
        Ok((msg.id.clone(), envelopes.len()))
    }

    fn send_message_to_devices_detailed(
        &mut self,
        msg: &IMMessage,
        targets: &[DeviceTarget],
    ) -> Result<Vec<SentEnvelope>> {
        let inner = msg.to_inner_payload()?;
        let uuid_bytes = parse_uuid_bytes(&msg.id).unwrap_or_else(|_| random_uuid().0);
        self.send_encrypted_command_on_topic_detailed(
            TOPIC_MADRID,
            100,
            &uuid_bytes,
            targets,
            true,
            &[],
            |_| Ok(Some(inner.clone())),
        )
    }

    /// Send an [`IMMessage`] and automatically handle Apple `c = 255` `status = 5032`
    /// (stale peer key / session token) by re-querying `id-query` and retrying once.
    ///
    /// Waits until all sent protocol envelopes have received matching `c = 255`
    /// confirmations with `status == 0` (so a healthy envelope cannot mask a
    /// `5032` rejection on a sibling protocol envelope), while queuing unrelated
    /// APNs notifications onto `self.pending_notifications` so no live messages
    /// or receipts are dropped.
    pub fn send_with_5032_retry(
        &mut self,
        msg: &IMMessage,
        recipients: &[String],
        signer: &IdSigningKey<'_>,
        wait: Duration,
    ) -> Result<String> {
        let mut uris = recipients.to_vec();
        if !uris.contains(&self.self_handle) {
            uris.push(self.self_handle.clone());
        }
        let targets = self.query_devices(&uris, signer)?;
        let sent_envelopes = self.send_message_to_devices_detailed(msg, &targets)?;
        let guid = msg.id.clone();
        if sent_envelopes.is_empty() {
            return Ok(guid);
        }

        let madrid_hash = topic_sha1(TOPIC_MADRID);
        let deadline = Instant::now() + wait;
        let mut tracker = Confirm5032Tracker::new(&guid, &sent_envelopes);

        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let pkt = match self.courier.read_packet_timeout(rem) {
                Ok(Some(pkt)) => pkt,
                Ok(None) => break,
                Err(e) => {
                    // The outbound c=100 message has already been written and flushed to
                    // Apple's courier. Returning Ok(guid) keeps the delivered message in
                    // local storage while the poisoned courier forces the caller to reconnect.
                    log::warn!(
                        "APNs read failed while awaiting c=255 confirmation after send (guid={guid}): {e}; keeping sent message"
                    );
                    break;
                }
            };
            if let Some((_ack_id, status)) = pkt.as_ack() {
                if status != 0 {
                    return Err(IMessageError::Apns(format!(
                        "APNs rejected outbound packet with ack status {status}"
                    )));
                }
                continue;
            }
            let Some(notif) = pkt.as_notification() else {
                continue;
            };
            let _ = self.courier.send_ack(&notif.message_id, 0);

            if notif.topic_hash == madrid_hash {
                if let Ok(val) = plist::from_bytes::<plist::Value>(&notif.payload) {
                    if let Some(d) = val.as_dictionary() {
                        let cmd = d.get("c").and_then(plist::Value::as_signed_integer);
                        if cmd == Some(255) {
                            let confirm_uuid = d
                                .get("U")
                                .and_then(plist::Value::as_data)
                                .map(uuid_string)
                                .or_else(|| {
                                    d.get("U")
                                        .and_then(plist::Value::as_string)
                                        .map(str::to_owned)
                                });
                            let status = d
                                .get("s")
                                .and_then(plist::Value::as_signed_integer)
                                .unwrap_or(0);
                            let req_i = d
                                .get("i")
                                .and_then(plist::Value::as_unsigned_integer)
                                .or_else(|| {
                                    d.get("i")
                                        .and_then(plist::Value::as_signed_integer)
                                        .and_then(|v| u64::try_from(v).ok())
                                });
                            match tracker.observe(confirm_uuid.as_deref(), status, req_i) {
                                Confirm5032Action::AllOk => return Ok(guid),
                                Confirm5032Action::Done | Confirm5032Action::DoneNeedsRetry => {
                                    break;
                                }
                                Confirm5032Action::KeepWaiting => continue,
                                Confirm5032Action::QueueAndKeepWaiting => {
                                    self.pending_notifications.push_back(notif);
                                    continue;
                                }
                                Confirm5032Action::QueueAndStop => {
                                    self.pending_notifications.push_back(notif);
                                    break;
                                }
                                Confirm5032Action::Unrelated => {}
                            }
                        }
                    }
                }
            }
            self.pending_notifications.push_back(notif);
        }

        if tracker.needs_retry {
            let refreshed = self.query_devices(&uris, signer)?;
            for t in &targets {
                if !refreshed.iter().any(|r| r.push_token == t.push_token) {
                    self.tetra_sessions.remove(&t.push_token);
                }
            }
            let retry_targets = select_5032_retry_targets(&targets, &refreshed, &tracker);
            for t in &retry_targets {
                self.tetra_sessions.remove(&t.push_token);
            }
            if !retry_targets.is_empty() {
                self.send_message_to_devices(msg, &retry_targets)?;
            }
        }
        Ok(guid)
    }

    /// Send a rich URL preview balloon (`c = 100`, `LPLinkMetadata`).
    pub fn send_url_preview(
        &mut self,
        payload: &UrlPreviewPayload,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_url_preview(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(100, &uuid_bytes, &inner, targets, true)?;
        Ok(guid)
    }

    /// Send a generic extension balloon (`c = 100`).
    pub fn send_balloon(
        &mut self,
        payload: &BalloonPayload,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_balloon(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(100, &uuid_bytes, &inner, targets, true)?;
        Ok(guid)
    }

    fn build_participants(&self, targets: &[DeviceTarget]) -> Vec<String> {
        let mut participants: Vec<String> = targets
            .iter()
            .map(|t| t.participant.clone())
            .collect();
        participants.sort();
        participants.dedup();
        participants.retain(|p| p != &self.self_handle);
        participants.push(self.self_handle.clone());
        participants
    }

    /// Encrypt and upload a file via MMCS (`c = 150`), then send an uncompressed
    /// `<FILE .../>` iMessage (`c = 100`) to `targets`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_attachment_with_meta(
        &mut self,
        group_id: &str,
        filename: &str,
        data: &[u8],
        uti: Option<&str>,
        mime: Option<&str>,
        caption: Option<&str>,
        targets: &[DeviceTarget],
        mmcs_cfg: &MmcsConfig,
    ) -> Result<(String, AttachmentXml)> {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let prepared = crate::mmcs_upload::prepare_attachment(data, key);
        let agent = crate::mmcs::mmcs_agent();
        let msg_id = random_msg_id();
        let uploaded = crate::mmcs_upload::upload_attachment(
            &mut self.courier,
            &agent,
            mmcs_cfg,
            &prepared,
            msg_id,
        )?;
        let dims = crate::mmcs_upload::parse_image_dimensions(data);
        let att = AttachmentXml {
            name: filename.to_owned(),
            mmcs_url: uploaded.url.clone(),
            mmcs_owner: uploaded.object.clone(),
            signature: uploaded.signature.clone(),
            decryption_key: key,
            file_size: uploaded.size as u64,
            uti_type: uti.map(str::to_owned),
            mime_type: mime.map(str::to_owned),
            width: dims.map(|(w, _)| u64::from(w)),
            height: dims.map(|(_, h)| u64::from(h)),
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        };
        let participants = self.build_participants(targets);

        let mut msg = IMMessage::new_attachments(
            vec![att.clone()],
            caption,
            participants,
            self.self_handle.clone(),
        );
        msg.group_id = group_id.to_owned();
        let guid = self.send_message_to_devices(&msg, targets)?;
        Ok((guid, att))
    }

    /// Encrypt and upload a `.caf` Voice Message via MMCS (`c = 150`, `cV = 2`)
    /// and send it as a native Apple iMessage Audio Message (`c = 100`, `am = true`,
    /// `t = "\u{FFFC}"`, `<FILE name="Audio Message.caf" uti-type="com.apple.coreaudio-format" mime-type="audio/x-caf" .../>`).
    pub fn send_audio_message(
        &mut self,
        group_id: &str,
        data: &[u8],
        targets: &[DeviceTarget],
        mmcs_cfg: &MmcsConfig,
    ) -> Result<(String, AttachmentXml)> {
        self.send_audio_message_with_transcription(group_id, data, None, targets, mmcs_cfg)
    }

    /// Same as [`Messenger::send_audio_message`], optionally attaching Apple's
    /// `audio-transcription` `<FILE>` XML attribute.
    pub fn send_audio_message_with_transcription(
        &mut self,
        group_id: &str,
        data: &[u8],
        audio_transcription: Option<&str>,
        targets: &[DeviceTarget],
        mmcs_cfg: &MmcsConfig,
    ) -> Result<(String, AttachmentXml)> {
        if data.is_empty() {
            return Err(IMessageError::Protocol(
                "audio message payload is empty".into(),
            ));
        }
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let prepared = crate::mmcs_upload::prepare_attachment(data, key);
        let agent = crate::mmcs::mmcs_agent();
        let msg_id = random_msg_id();
        let uploaded = crate::mmcs_upload::upload_attachment(
            &mut self.courier,
            &agent,
            mmcs_cfg,
            &prepared,
            msg_id,
        )?;
        let mut att = AttachmentXml::audio_message(
            uploaded.url,
            uploaded.object,
            uploaded.signature,
            key,
            uploaded.size as u64,
        );
        if let Some(tr) = audio_transcription {
            let trimmed = tr.trim();
            if !trimmed.is_empty() {
                att.audio_transcription = Some(trimmed.to_owned());
            }
        }
        let participants = self.build_participants(targets);
        let mut msg = IMMessage::new_audio_message(
            att.clone(),
            participants,
            self.self_handle.clone(),
        );
        msg.group_id = group_id.to_owned();
        let guid = self.send_message_to_devices(&msg, targets)?;
        Ok((guid, att))
    }

    /// Request a signed MMCS download token (`c = 151`), fetch encrypted bytes
    /// over HTTPS, and decrypt with `AES-256-CTR(att.decryption_key, IV = 0)`.
    /// Request an MMCS `c = 151` download authorization over APNs without performing the
    /// blocking HTTP transfer. Call [`finish_attachment_download`] on a background thread
    /// to download and decrypt large media without stalling the APNs receive loop.
    pub fn request_attachment_download_auth(
        &mut self,
        att: &AttachmentXml,
        mmcs_cfg: &MmcsConfig,
    ) -> Result<MmcsDownloadAuth> {
        validate_mmcs_url(&att.mmcs_url, mmcs_cfg.allow_insecure_http)?;
        let req_id = random_msg_id();
        let req = write_bplist(&BValue::Dict(vec![
            ("c".into(), BValue::UInt(151)),
            ("cV".into(), BValue::UInt(0)),
            ("i".into(), BValue::Int(i64::from(req_id))),
            ("mO".into(), BValue::str(&att.mmcs_owner)),
            ("mR".into(), BValue::str(&att.mmcs_url)),
            ("mS".into(), BValue::data(&att.signature)),
            ("ua".into(), BValue::str(&mmcs_cfg.mini_ua)),
            ("v".into(), BValue::UInt(3)),
        ]));
        self.courier
            .send_message(TOPIC_MADRID, &req, req_id as u32)?;

        let madrid_hash = topic_sha1(TOPIC_MADRID);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut auth_token: Option<String> = None;
        let mut inline_cb: Option<Vec<u8>> = None;
        let mut requestor_id: Option<String> = None;

        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            let Some(pkt) = self.courier.read_packet_timeout(rem)? else {
                break;
            };
            if let Some((_ack_id, status)) = pkt.as_ack() {
                if status != 0 {
                    return Err(IMessageError::Apns(format!(
                        "APNs rejected outbound packet with ack status {status}"
                    )));
                }
                continue;
            }
            let Some(notif) = pkt.as_notification() else {
                continue;
            };
            let _ = self.courier.send_ack(&notif.message_id, 0);
            let matching_dict = if notif.topic_hash == madrid_hash {
                plist::from_bytes::<plist::Value>(&notif.payload)
                    .ok()
                    .and_then(plist::Value::into_dictionary)
                    .filter(|d| {
                        let cmd = d.get("c").and_then(plist::Value::as_signed_integer);
                        let rid = d.get("i").and_then(plist::Value::as_signed_integer);
                        rid == Some(i64::from(req_id)) && matches!(cmd, Some(151) | Some(255))
                    })
            } else {
                None
            };
            let Some(d) = matching_dict else {
                self.pending_notifications.push_back(notif);
                continue;
            };
            let cmd = d.get("c").and_then(plist::Value::as_signed_integer);
            if cmd == Some(255) {
                let status = d.get("s").and_then(plist::Value::as_signed_integer);
                return Err(IMessageError::Protocol(format!(
                    "MMCS c=151 rejected with c=255 status={status:?}"
                )));
            }
            if let Some(status) = d.get("s").and_then(plist::Value::as_signed_integer) {
                if status != 0 {
                    return Err(IMessageError::Protocol(format!(
                        "MMCS c=151 download auth failed with status={status}"
                    )));
                }
            }
            auth_token = d
                .get("mA")
                .or_else(|| d.get("mT"))
                .and_then(plist::Value::as_string)
                .map(str::to_owned);
            inline_cb = d.get("cB").and_then(plist::Value::as_data).map(<[u8]>::to_vec);
            requestor_id = d
                .get("mU")
                .and_then(plist::Value::as_string)
                .map(str::to_owned);
            break;
        }

        if inline_cb.is_none() && auth_token.is_none() {
            return Err(IMessageError::Network(
                "timed out waiting for c=151 MMCS download token".into(),
            ));
        }

        Ok(MmcsDownloadAuth {
            auth_token,
            inline_cb,
            requestor_id,
        })
    }

    pub fn download_attachment(
        &mut self,
        att: &AttachmentXml,
        mmcs_cfg: &MmcsConfig,
    ) -> Result<Vec<u8>> {
        let auth = self.request_attachment_download_auth(att, mmcs_cfg)?;
        finish_attachment_download(att, mmcs_cfg, &auth)
    }

    /// Fetch an oversized APNs `c=100`/`118`/`190` payload that Apple offloaded to
    /// MMCS (omitting inline `"P"`). Requests `c=151` download authorization when no
    /// inline auth token is present, downloads the MMCS object via `mmcs_agent()`,
    /// and decrypts with AES-256-CTR when `offloaded.decryption_key` is provided.
    ///
    /// Courier socket failures (`Io`, `Apns`, courier EOF) propagate as transport
    /// errors; per-object MMCS auth timeouts and HTTP failures return
    /// [`IMessageError::Protocol`] so callers emit [`ReceivedEvent::DecodeError`]
    /// without dropping subsequent queued APNs notifications.
    pub fn fetch_offloaded_payload(
        &mut self,
        offloaded: &OffloadedPayloadRef,
        mmcs_cfg: &MmcsConfig,
    ) -> Result<Vec<u8>> {
        crate::mmcs::validate_apple_mmcs_url(&offloaded.mmcs_url, mmcs_cfg.allow_insecure_http)?;
        let att = AttachmentXml {
            name: "offloaded-payload".to_owned(),
            mmcs_url: offloaded.mmcs_url.clone(),
            mmcs_owner: offloaded.mmcs_owner.clone(),
            signature: offloaded.signature.clone(),
            decryption_key: offloaded.decryption_key.unwrap_or([0u8; 32]),
            file_size: offloaded.file_size,
            ..Default::default()
        };
        let auth = if let Some(tok) = &offloaded.auth_token {
            MmcsDownloadAuth {
                auth_token: Some(tok.clone()),
                inline_cb: None,
                requestor_id: None,
            }
        } else {
            match self.request_attachment_download_auth(&att, mmcs_cfg) {
                Ok(auth) => auth,
                Err(e @ (IMessageError::Io(_) | IMessageError::Apns(_))) => return Err(e),
                Err(IMessageError::Network(msg)) if msg.contains("courier") => {
                    return Err(IMessageError::Network(msg));
                }
                Err(e) => {
                    return Err(IMessageError::Protocol(format!(
                        "offloaded payload MMCS auth failed: {e}"
                    )));
                }
            }
        };
        let fetched = if offloaded.decryption_key.is_some() {
            finish_attachment_download(&att, mmcs_cfg, &auth)
        } else {
            finish_attachment_download_raw(&att, mmcs_cfg, &auth)
        };
        fetched.map_err(|e| {
            IMessageError::Protocol(format!("offloaded payload MMCS download failed: {e}"))
        })
    }

    /// Rename a group chat (`c = 190`, `type = "n"`).
    pub fn rename_group(
        &mut self,
        payload: &RenamePayload,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_rename(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(190, &uuid_bytes, &inner, targets, false)?;
        Ok(guid)
    }

    /// Add or remove group chat participants (`c = 190`, `type = "p"`).
    pub fn change_group(
        &mut self,
        payload: &ParticipantChange,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_participant_change(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(190, &uuid_bytes, &inner, targets, false)?;
        Ok(guid)
    }

    /// Set or clear a group chat photo (`c = 190`, `type = "gp"`).
    pub fn set_group_photo(
        &mut self,
        payload: &GroupPhotoPayload,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_group_photo(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(190, &uuid_bytes, &inner, targets, false)?;
        Ok(guid)
    }

    /// Send an unencrypted delivery/read/played/saved receipt (`c = 101..=104`)
    /// to peer devices and cross-device sync to own devices.
    pub fn send_receipt_with_self_sync(
        &mut self,
        command: u8,
        guid: &str,
        targets: &[DeviceTarget],
    ) -> Result<()> {
        let Some(env) = build_receipt_envelope(
            command,
            guid,
            &self.self_handle,
            self.courier.token(),
            targets,
            random_msg_id() as u64,
        )? else {
            return Ok(());
        };
        let msg_id = self.courier.next_msg_id();
        self.courier.send_message(TOPIC_MADRID, &env, msg_id)?;
        Ok(())
    }

    /// Send a rate-limited `c = 120` Madrid decryption-error NACK (`fR = 200`)
    /// to a single peer device so it evicts its stale PQ3 ratchet and re-initiates.
    ///
    /// Enforces strict loop prevention (never NACKs our own push token, max 1
    /// NACK per `(peer_token, for_uuid)`, and 30s per-peer cooldown). Returns
    /// `Ok(true)` if a `c = 120` packet was sent, `Ok(false)` if suppressed.
    pub fn send_tetra_decryption_error(
        &mut self,
        for_uuid: &str,
        reason_message: &str,
        peer_uri: &str,
        peer_token: &[u8],
        peer_session_token: &[u8],
    ) -> Result<bool> {
        self.send_tetra_decryption_error_from(
            None,
            for_uuid,
            reason_message,
            peer_uri,
            peer_token,
            peer_session_token,
        )
    }

    /// Same as [`Self::send_tetra_decryption_error`], using `self_uri_override`
    /// (typically the incoming envelope's `tP` alias) as `sP` when non-empty.
    pub fn send_tetra_decryption_error_from(
        &mut self,
        self_uri_override: Option<&str>,
        for_uuid: &str,
        reason_message: &str,
        peer_uri: &str,
        peer_token: &[u8],
        peer_session_token: &[u8],
    ) -> Result<bool> {
        let now = Instant::now();
        if peer_token.is_empty()
            || peer_token == self.courier.token()
            || peer_uri.trim().is_empty()
            || for_uuid.trim().is_empty()
        {
            return Ok(false);
        }
        if !self.tetra_nack_limiter.can_send_at(now, peer_token, for_uuid) {
            return Ok(false);
        }
        let sender_uri = self_uri_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.self_handle);
        let Some(env) = build_tetra_decryption_error_envelope(
            for_uuid,
            reason_message,
            sender_uri,
            self.courier.token(),
            peer_uri,
            peer_token,
            peer_session_token,
            random_msg_id() as u64,
        )?
        else {
            return Ok(false);
        };
        let msg_id = self.courier.next_msg_id();
        self.courier.send_message(TOPIC_MADRID, &env, msg_id)?;
        self.tetra_nack_limiter
            .record_sent_at(now, peer_token, for_uuid);
        Ok(true)
    }

    /// Send an unencrypted `c = 103` Played receipt for an incoming Audio Message
    /// to peer devices and own devices (cross-device self-sync).
    pub fn send_played_receipt(
        &mut self,
        guid: &str,
        targets: &[DeviceTarget],
    ) -> Result<()> {
        self.send_receipt_with_self_sync(RECEIPT_PLAYED, guid, targets)
    }

    /// Send a plain-text message edit (`c = 118`, `et = 1`).
    pub fn send_edit_plain(
        &mut self,
        guid: &str,
        part_index: u64,
        new_text: &str,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        self.send_edit(
            &EditPayload {
                target_guid: guid.to_owned(),
                new_text: new_text.to_owned(),
                new_html: None,
                part_index,
            },
            targets,
        )
    }

    /// Send a structured message edit (`c = 118`, `et = 1`).
    pub fn send_edit(
        &mut self,
        payload: &EditPayload,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_edit(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(118, &uuid_bytes, &inner, targets, false)?;
        Ok(guid)
    }

    /// Retract (unsend) a previously sent message (`c = 118`, `et = 2`).
    pub fn retract(&mut self, guid: &str, targets: &[DeviceTarget]) -> Result<String> {
        let inner = build_unsend(&UnsendPayload {
            target_guid: guid.to_owned(),
            part_index: 0,
        })?;
        let (uuid_bytes, req_guid) = random_uuid();
        self.send_encrypted_command(118, &uuid_bytes, &inner, targets, false)?;
        Ok(req_guid)
    }

    /// Send a tapback reaction (`c = 100`).
    pub fn send_reaction(
        &mut self,
        payload: &ReactionPayload,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_reaction(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(100, &uuid_bytes, &inner, targets, true)?;
        Ok(guid)
    }

    /// Send a typing indicator (`c = 100`).
    pub fn send_typing(
        &mut self,
        payload: &TypingPayload,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let inner = build_typing(payload)?;
        let (uuid_bytes, guid) = random_uuid();
        self.send_encrypted_command(100, &uuid_bytes, &inner, targets, false)?;
        Ok(guid)
    }

    // -----------------------------------------------------------------------
    // FaceTime Phase 1 signaling & QuickRelay allocation sends
    // -----------------------------------------------------------------------

    /// Send an unencrypted `c = 200` QuickRelay allocation request on
    /// `com.apple.private.alloy.quickrelay`. Returns the correlating request UUID string.
    pub fn send_quickrelay_alloc(
        &mut self,
        group_id: &str,
        targets: &[DeviceTarget],
        member_count: u64,
    ) -> Result<String> {
        if self.courier.is_poisoned() {
            return Err(IMessageError::Network(
                "APNs courier stream desynced; reconnect required".into(),
            ));
        }
        let (req_uuid, req_uuid_str) = random_uuid();
        let env = build_quickrelay_alloc_envelope(
            &req_uuid,
            group_id,
            &self.self_handle,
            self.courier.token(),
            targets,
            member_count,
        );
        let msg_id = self.courier.next_msg_id();
        self.courier.send_message(TOPIC_QUICKRELAY, &env, msg_id)?;
        Ok(req_uuid_str)
    }

    /// Allocate a QuickRelay session (`c = 200` on `com.apple.private.alloy.quickrelay`).
    /// The asynchronous [`crate::facetime::QuickRelayAllocation`] reply arrives via
    /// [`Self::poll_messages`] as `ReceivedEvent::FaceTime(FaceTimeEvent::QuickRelayAllocation(_))`.
    pub fn allocate_quickrelay(
        &mut self,
        group_id: &str,
        targets: &[DeviceTarget],
        member_count: u64,
    ) -> Result<String> {
        self.send_quickrelay_alloc(group_id, targets, member_count)
    }

    /// Ring remote peers (`c = 207` on `com.apple.private.alloy.facetime.multi`).
    ///
    /// Peer targets receive an embedded `ConversationMessage` with `type = Invitation (1)`
    /// so iPhones/Macs ring natively, while own sibling devices receive `type = Unknown (0)`.
    pub fn send_facetime_ring(
        &mut self,
        params: &crate::facetime::FaceTimeJoinParams,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let (uuid_bytes, guid) = random_uuid();
        let peer_payload = params.build_wire_message(true).encode_bplist();
        let self_payload = params.build_wire_message(false).encode_bplist();
        let self_handle = self.self_handle.clone();
        let extras = vec![
            ("is-initiator-key".into(), BValue::Bool(true)),
            ("up1".into(), BValue::Bool(true)),
        ];
        self.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            crate::facetime::CMD_FT_JOIN,
            &uuid_bytes,
            targets,
            false,
            &extras,
            |target| {
                if target.participant.eq_ignore_ascii_case(&self_handle) {
                    Ok(Some(self_payload.clone()))
                } else {
                    Ok(Some(peer_payload.clone()))
                }
            },
        )?;
        Ok(guid)
    }

    /// Accept an incoming FaceTime call: notifies own sibling devices with `c = 242`
    /// `RespondedElsewhere` (`disconnected_reason = 4`) and sends `c = 207` (`ring = false`)
    /// to all call targets.
    pub fn send_facetime_accept(
        &mut self,
        params: &crate::facetime::FaceTimeJoinParams,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let self_targets: Vec<DeviceTarget> = targets
            .iter()
            .filter(|t| t.participant.eq_ignore_ascii_case(&self.self_handle))
            .cloned()
            .collect();
        if !self_targets.is_empty() {
            let responded = crate::facetime::build_responded_elsewhere_message(&params.group_id);
            self.send_facetime_control(&responded, &self_targets, None)?;
        }

        let (uuid_bytes, guid) = random_uuid();
        let payload = params.build_wire_message(false).encode_bplist();
        let extras = vec![
            ("is-initiator-key".into(), BValue::Bool(false)),
            ("up1".into(), BValue::Bool(true)),
        ];
        self.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            crate::facetime::CMD_FT_JOIN,
            &uuid_bytes,
            targets,
            false,
            &extras,
            |_| Ok(Some(payload.clone())),
        )?;
        Ok(guid)
    }

    /// Decline an incoming FaceTime call (`c = 242` `Decline`).
    pub fn send_facetime_decline(
        &mut self,
        group_id: &str,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let msg = crate::facetime::build_decline_message(group_id);
        self.send_facetime_control(&msg, targets, None)
    }

    /// Leave, cancel, or hang up a FaceTime call (`c = 208`).
    pub fn send_facetime_leave(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        is_initiator: bool,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let (uuid_bytes, guid) = random_uuid();
        let payload = crate::facetime::FTWireMessage::leave(group_id, participant_id).encode_bplist();
        let extras = vec![
            ("H".into(), BValue::UInt(3)),
            ("cc".into(), BValue::UInt(1)),
            ("is-initiator-key".into(), BValue::Bool(is_initiator)),
            ("up1".into(), BValue::Bool(true)),
        ];
        self.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            crate::facetime::CMD_FT_LEAVE,
            &uuid_bytes,
            targets,
            false,
            &extras,
            |_| Ok(Some(payload.clone())),
        )?;
        Ok(guid)
    }

    /// Send a Group FaceTime membership update (`c = 209`).
    pub fn send_facetime_update(
        &mut self,
        wire: &crate::facetime::FTWireMessage,
        is_initiator: bool,
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let (uuid_bytes, guid) = random_uuid();
        let payload = wire.encode_bplist();
        let extras = vec![
            ("is-initiator-key".into(), BValue::Bool(is_initiator)),
            ("up1".into(), BValue::Bool(true)),
        ];
        self.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            crate::facetime::CMD_FT_UPDATE,
            &uuid_bytes,
            targets,
            false,
            &extras,
            |_| Ok(Some(payload.clone())),
        )?;
        Ok(guid)
    }

    /// Broadcast our ephemeral 65-byte P-256 PreKey (`c = 210`, `rtmpk`, `rtmpwm: 1`).
    pub fn send_facetime_prekey(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        rtmpk: &[u8],
        targets: &[DeviceTarget],
    ) -> Result<String> {
        let (uuid_bytes, guid) = random_uuid();
        let payload =
            crate::facetime::FTWireMessage::prekey(group_id, participant_id, rtmpk.to_vec())
                .encode_bplist();
        let extras = vec![("siu".into(), BValue::Bool(false))];
        self.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            crate::facetime::CMD_FT_PREKEY,
            &uuid_bytes,
            targets,
            false,
            &extras,
            |_| Ok(Some(payload.clone())),
        )?;
        Ok(guid)
    }

    /// Unicast wrapped MKM / SKM media & session keys (`c = 211`) to a specific peer device.
    pub fn send_facetime_wrapped_keys(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        wrapped_mkm: Option<&[u8]>,
        wrapped_skm: Option<&[u8]>,
        mkm_target_uri: Option<&str>,
        target: &DeviceTarget,
    ) -> Result<String> {
        let (uuid_bytes, guid) = random_uuid();
        let payload = crate::facetime::FTWireMessage::wrapped_keys(
            group_id,
            participant_id,
            wrapped_mkm.map(<[u8]>::to_vec),
            wrapped_skm.map(<[u8]>::to_vec),
            mkm_target_uri.map(str::to_owned),
        )
        .encode_bplist();
        let expiry_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(605);
        let extras = vec![
            ("eX".into(), BValue::UInt(expiry_s)),
            ("siu".into(), BValue::Bool(false)),
        ];
        self.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            crate::facetime::CMD_FT_WRAPPED_KEYS,
            &uuid_bytes,
            std::slice::from_ref(target),
            false,
            &extras,
            |_| Ok(Some(payload.clone())),
        )?;
        Ok(guid)
    }

    /// Send a raw protobuf [`crate::facetime::ConversationMessage`] (`c = 242`) on
    /// `com.apple.private.alloy.facetime.multi` with the appropriate outer `"cc"` code
    /// and optional `"sP"` sender override (e.g. `"pseud:..."` for `LetMeInResponse`).
    pub fn send_facetime_control(
        &mut self,
        msg: &crate::facetime::ConversationMessage,
        targets: &[DeviceTarget],
        sender_override: Option<&str>,
    ) -> Result<String> {
        use prost::Message as _;
        let (uuid_bytes, guid) = random_uuid();
        let payload = msg.encode_to_vec();
        let cc = crate::facetime::control_code_for_message(msg);
        let mut extras = vec![("cc".into(), BValue::UInt(cc))];
        if let Some(sp) = sender_override.map(str::trim).filter(|s| !s.is_empty()) {
            extras.push(("sP".into(), BValue::str(sp)));
        }
        self.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            crate::facetime::CMD_FT_CONTROL,
            &uuid_bytes,
            targets,
            false,
            &extras,
            |_| Ok(Some(payload.clone())),
        )?;
        Ok(guid)
    }

    /// Poll incoming APNs notifications for up to `timeout` without on-demand `id-query`.
    pub fn poll_messages(
        &mut self,
        timeout: Duration,
        known_peers: &HashMap<Vec<u8>, DeviceTarget>,
    ) -> Result<Vec<ReceivedEvent>> {
        self.poll_messages_with_signer(timeout, known_peers, None)
    }

    fn dispatch_notification(
        &mut self,
        notif: &ApnsNotification,
        madrid_hash: &[u8],
        private_ids_hash: &[u8],
        ft_multi_hash: &[u8],
        ft_video_hash: &[u8],
        quickrelay_hash: &[u8],
        signer: Option<&IdSigningKey<'_>>,
    ) -> Result<Option<ReceivedEvent>> {
        if notif.topic_hash == private_ids_hash {
            return Ok(parse_private_ids_control(&notif.payload));
        }
        if notif.topic_hash == quickrelay_hash {
            return match crate::facetime::QuickRelayAllocation::from_plist_bytes(&notif.payload) {
                Ok(alloc) => Ok(Some(ReceivedEvent::FaceTime(
                    crate::facetime::FaceTimeEvent::QuickRelayAllocation(alloc),
                ))),
                Err(e) => {
                    let (command, outer_keys) = extract_outer_plist_summary(&notif.payload);
                    Ok(Some(ReceivedEvent::DecodeError {
                        command,
                        outer_keys,
                        error: e.to_string(),
                    }))
                }
            };
        }
        if notif.topic_hash == ft_multi_hash || notif.topic_hash == ft_video_hash {
            let topic = if notif.topic_hash == ft_multi_hash {
                TOPIC_FACETIME_MULTI
            } else {
                TOPIC_FACETIME_VIDEO
            };
            return match self.handle_facetime_payload(topic, &notif.payload, signer) {
                Ok(ev) => Ok(ev),
                Err(
                    e @ (IMessageError::Io(_)
                    | IMessageError::Apns(_)
                    | IMessageError::Network(_)),
                ) => Err(e),
                Err(e) => {
                    let (command, outer_keys) = extract_outer_plist_summary(&notif.payload);
                    Ok(Some(ReceivedEvent::DecodeError {
                        command,
                        outer_keys,
                        error: e.to_string(),
                    }))
                }
            };
        }
        if notif.topic_hash != madrid_hash {
            return Ok(None);
        }
        match self.handle_madrid_payload(&notif.payload, signer) {
            Ok(ev) => Ok(ev),
            Err(e @ (IMessageError::Io(_) | IMessageError::Apns(_) | IMessageError::Network(_))) => {
                Err(e)
            }
            Err(e) => {
                let (command, outer_keys) = extract_outer_plist_summary(&notif.payload);
                Ok(Some(ReceivedEvent::DecodeError {
                    command,
                    outer_keys,
                    error: e.to_string(),
                }))
            }
        }
    }

    /// Poll incoming APNs notifications for up to `timeout`, resolving unknown
    /// senders on demand via `c = 96` `id-query` when `signer` is provided.
    pub fn poll_messages_with_signer(
        &mut self,
        timeout: Duration,
        known_peers: &HashMap<Vec<u8>, DeviceTarget>,
        signer: Option<&IdSigningKey<'_>>,
    ) -> Result<Vec<ReceivedEvent>> {
        for (tok, dev) in known_peers {
            self.peer_cache.insert(tok.clone(), dev.clone());
        }

        let madrid_hash = topic_sha1(TOPIC_MADRID);
        let private_ids_hash = topic_sha1(TOPIC_PRIVATE_IDS);
        let ft_multi_hash = topic_sha1(TOPIC_FACETIME_MULTI);
        let ft_video_hash = topic_sha1(TOPIC_FACETIME_VIDEO);
        let quickrelay_hash = topic_sha1(TOPIC_QUICKRELAY);
        let deadline = Instant::now() + timeout;
        let mut events = Vec::new();

        loop {
            while let Some(queued) = self.pending_notifications.pop_front() {
                if let Some(ev) = self.dispatch_notification(
                    &queued,
                    &madrid_hash,
                    &private_ids_hash,
                    &ft_multi_hash,
                    &ft_video_hash,
                    &quickrelay_hash,
                    signer,
                )? {
                    events.push(ev);
                }
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let Some(pkt) = self.courier.read_packet_timeout(rem)? else {
                break;
            };
            if let Some((_ack_id, status)) = pkt.as_ack() {
                if status != 0 {
                    return Err(IMessageError::Apns(format!(
                        "APNs rejected outbound packet with ack status {status}"
                    )));
                }
                continue;
            }
            let Some(notif) = pkt.as_notification() else {
                continue;
            };
            // Immediately acknowledge every 0x0A notification to prevent redelivery/disconnect.
            let _ = self.courier.send_ack(&notif.message_id, 0);

            if let Some(ev) = self.dispatch_notification(
                &notif,
                &madrid_hash,
                &private_ids_hash,
                &ft_multi_hash,
                &ft_video_hash,
                &quickrelay_hash,
                signer,
            )? {
                events.push(ev);
            }
        }
        Ok(events)
    }

    // -----------------------------------------------------------------------
    // Ratchet & counter persistence snapshots (used by LocalStore)
    // -----------------------------------------------------------------------

    /// Export all active Tetra/PQ3 session stores as JSON.
    pub fn dump_tetra_sessions(&self) -> Result<String> {
        let mut map = serde_json::Map::new();
        for (tok, store) in &self.tetra_sessions {
            let def = store.default_session();
            let mut others = Vec::new();
            for o in store.other_sessions() {
                others.push(serde_json::json!({
                    "prekeyHash": hex::encode(&o.prekey_hash),
                    "state": o.state.dump_state()?,
                }));
            }
            map.insert(
                hex::encode(tok),
                serde_json::json!({
                    "default": {
                        "prekeyHash": hex::encode(&def.prekey_hash),
                        "state": def.state.dump_state()?,
                    },
                    "others": others,
                }),
            );
        }
        Ok(serde_json::Value::Object(map).to_string())
    }

    /// Restore previously dumped Tetra/PQ3 session stores from JSON.
    pub fn load_tetra_sessions(&mut self, json: &str) -> Result<()> {
        if json.trim().is_empty() {
            return Ok(());
        }
        let val: serde_json::Value = serde_json::from_str(json)
            .map_err(|e| IMessageError::Storage(format!("tetra sessions json: {e}")))?;
        let Some(obj) = val.as_object() else {
            return Ok(());
        };
        for (tok_hex, entry) in obj {
            let Ok(tok) = hex::decode(tok_hex) else {
                log::warn!("Skipping tetra session entry with invalid token hex");
                continue;
            };
            let def_obj = &entry["default"];
            let def_hash = hex::decode(def_obj["prekeyHash"].as_str().unwrap_or_default())
                .unwrap_or_default();
            let Some(def_state_str) = def_obj["state"].as_str() else {
                log::warn!("Skipping tetra session entry missing default state");
                continue;
            };
            let def_state = match TetraSessionState::load_state(def_state_str) {
                Ok(st) => st,
                Err(err) => {
                    log::warn!("Skipping corrupt tetra default session entry: {err}");
                    continue;
                }
            };
            let mut store = TetraSessionStore::new(SessionEntry {
                prekey_hash: def_hash,
                state: def_state,
            });
            if let Some(arr) = entry["others"].as_array() {
                for o in arr {
                    let h = hex::decode(o["prekeyHash"].as_str().unwrap_or_default())
                        .unwrap_or_default();
                    if let Some(st_str) = o["state"].as_str() {
                        if let Ok(st) = TetraSessionState::load_state(st_str) {
                            store.add_session(SessionEntry {
                                prekey_hash: h,
                                state: st,
                            });
                        }
                    }
                }
            }
            self.tetra_sessions.insert(tok, store);
        }
        Ok(())
    }

    /// Export classical NGM-EC outbound send counters as JSON.
    pub fn dump_ec_counters(&self) -> String {
        let map: HashMap<String, u32> = self
            .ec_send_counters
            .iter()
            .map(|(k, &v)| (hex::encode(k), v))
            .collect();
        serde_json::to_string(&map).unwrap_or_else(|_| "{}".into())
    }

    /// Restore classical NGM-EC outbound send counters from JSON.
    pub fn load_ec_counters(&mut self, json: &str) {
        if let Ok(map) = serde_json::from_str::<HashMap<String, u32>>(json) {
            for (k_hex, v) in map {
                if let Ok(k) = hex::decode(&k_hex) {
                    self.ec_send_counters.insert(k, v);
                }
            }
        }
    }

    /// Export classical NGM-EC inbound replay windows as JSON.
    pub fn dump_ec_recv_windows(&self) -> String {
        let map: HashMap<String, &RecvCounterWindow> = self
            .ec_recv_windows
            .iter()
            .map(|(k, v)| (hex::encode(k), v))
            .collect();
        serde_json::to_string(&map).unwrap_or_else(|_| "{}".into())
    }

    /// Restore classical NGM-EC inbound replay windows from JSON.
    pub fn load_ec_recv_windows(&mut self, json: &str) -> Result<()> {
        if json.trim().is_empty() {
            return Ok(());
        }
        let map: HashMap<String, RecvCounterWindow> = serde_json::from_str(json)
            .map_err(|e| IMessageError::Storage(format!("ec recv windows json: {e}")))?;
        for (k_hex, win) in map {
            if let Ok(k) = hex::decode(&k_hex) {
                self.ec_recv_windows.insert(k, win);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal encryption dispatch & incoming packet handling
    // -----------------------------------------------------------------------

    fn send_encrypted_command(
        &mut self,
        command: u64,
        uuid_bytes: &[u8; 16],
        inner_payload: &[u8],
        targets: &[DeviceTarget],
        request_delivery_receipt: bool,
    ) -> Result<usize> {
        self.send_encrypted_command_on_topic(
            TOPIC_MADRID,
            command,
            uuid_bytes,
            targets,
            request_delivery_receipt,
            &[],
            |_| Ok(Some(inner_payload.to_vec())),
        )
    }

    /// Generalized encrypted APNs command fanout supporting arbitrary topics,
    /// extra outer plist keys (e.g. `is-initiator-key`, `up1`, `cc`, `H`, `siu`, `eX`,
    /// or `sP` override), and per-target payload construction.
    ///
    /// Returns the number of protocol-grouped envelopes actually written to the courier.
    #[allow(clippy::too_many_arguments)]
    pub fn send_encrypted_command_on_topic<F>(
        &mut self,
        topic: &str,
        command: u64,
        uuid_bytes: &[u8; 16],
        targets: &[DeviceTarget],
        request_delivery_receipt: bool,
        extras: &[(String, BValue)],
        per_target_payload: F,
    ) -> Result<usize>
    where
        F: FnMut(&DeviceTarget) -> Result<Option<Vec<u8>>>,
    {
        let envelopes = self.send_encrypted_command_on_topic_detailed(
            topic,
            command,
            uuid_bytes,
            targets,
            request_delivery_receipt,
            extras,
            per_target_payload,
        )?;
        Ok(envelopes.len())
    }

    #[allow(clippy::too_many_arguments)]
    fn send_encrypted_command_on_topic_detailed<F>(
        &mut self,
        topic: &str,
        command: u64,
        uuid_bytes: &[u8; 16],
        targets: &[DeviceTarget],
        request_delivery_receipt: bool,
        extras: &[(String, BValue)],
        mut per_target_payload: F,
    ) -> Result<Vec<SentEnvelope>>
    where
        F: FnMut(&DeviceTarget) -> Result<Option<Vec<u8>>>,
    {
        if self.courier.is_poisoned() {
            return Err(IMessageError::Network(
                "APNs courier stream desynced; reconnect required".into(),
            ));
        }
        let own_token = self.courier.token().to_vec();
        let mut by_proto: HashMap<&'static str, Vec<BValue>> = HashMap::new();
        let mut tokens_by_proto: HashMap<&'static str, Vec<Vec<u8>>> = HashMap::new();
        let mut staged_tetra: HashMap<Vec<u8>, TetraSessionStore<TetraSessionState>> =
            HashMap::new();
        let mut staged_ec_counters: HashMap<Vec<u8>, u32> = HashMap::new();

        for target in targets {
            if target.push_token == own_token {
                continue;
            }
            let Some(inner_payload) = per_target_payload(target)? else {
                continue;
            };
            let Some((proto, sealed)) = self.seal_for_target_on_topic_staged(
                topic,
                target,
                &inner_payload,
                &mut staged_tetra,
                &mut staged_ec_counters,
            )?
            else {
                continue;
            };
            let mut item = vec![
                ("P".into(), BValue::data(&sealed)),
                ("sT".into(), BValue::data(&target.session_token)),
                ("t".into(), BValue::data(&target.push_token)),
                ("tP".into(), BValue::str(&target.participant)),
            ];
            if request_delivery_receipt {
                item.push(("D".into(), BValue::Bool(true)));
            }
            if proto != "pair" {
                item.push(("E".into(), BValue::str(proto)));
            }
            by_proto.entry(proto).or_default().push(BValue::Dict(item));
            tokens_by_proto
                .entry(proto)
                .or_default()
                .push(target.push_token.clone());
        }

        let has_sp_override = extras.iter().any(|(k, _)| k == "sP");
        let mut sent = Vec::new();
        for proto in ["pair-tetra", "pair-ec", "pair"] {
            let Some(dtl) = by_proto.remove(proto) else {
                continue;
            };
            if dtl.is_empty() {
                continue;
            }
            let req_i = random_msg_id() as u64;
            let mut env_entries = vec![
                ("U".into(), BValue::data(uuid_bytes)),
                ("c".into(), BValue::UInt(command)),
                ("dtl".into(), BValue::Array(dtl)),
                ("fcn".into(), BValue::UInt(1)),
                ("i".into(), BValue::UInt(req_i)),
                ("ua".into(), BValue::str(&crate::ids::device_ua())),
                ("v".into(), BValue::UInt(8)),
            ];
            if !has_sp_override {
                env_entries.push(("sP".into(), BValue::str(&self.self_handle)));
            }
            for (k, v) in extras {
                if let Some((_, existing)) = env_entries.iter_mut().find(|(ek, _)| ek == k) {
                    *existing = v.clone();
                } else {
                    env_entries.push((k.clone(), v.clone()));
                }
            }
            if proto != "pair" {
                env_entries.insert(0, ("E".into(), BValue::str(proto)));
            }
            let env = write_bplist(&BValue::Dict(env_entries));
            let msg_id = self.courier.next_msg_id();
            self.courier.send_message(topic, &env, msg_id)?;
            // Commit staged ratchet / counter state ONLY after the courier write
            // succeeds for this protocol batch, so a TLS failure + reconnect retry
            // never advances or skips send_index = 0.
            if proto == "pair-tetra" {
                for (tok, store) in std::mem::take(&mut staged_tetra) {
                    self.tetra_sessions.insert(tok, store);
                }
            } else if proto == "pair-ec" {
                for (tok, ctr) in std::mem::take(&mut staged_ec_counters) {
                    self.ec_send_counters.insert(tok, ctr);
                }
            }
            sent.push(SentEnvelope {
                req_i,
                tokens: tokens_by_proto.remove(proto).unwrap_or_default(),
            });
        }
        Ok(sent)
    }

    /// Select the highest protocol supported by `target` on `topic` and seal `plaintext`
    /// against staged per-target state so caller commits only after network I/O succeeds.
    /// Enforces the no-downgrade invariant and [`MinEncryption`] floor.
    ///
    /// On `com.apple.madrid`, prefers PQ3/Tetra -> NGM-EC -> Legacy Pair.
    /// On non-Madrid services (such as FaceTime GFT), uses NGM-EC (`pair-ec`) or
    /// Legacy Pair (`pair`) per Apple's IDS signaling envelope.
    fn seal_for_target_on_topic_staged(
        &self,
        topic: &str,
        target: &DeviceTarget,
        plaintext: &[u8],
        staged_tetra: &mut HashMap<Vec<u8>, TetraSessionStore<TetraSessionState>>,
        staged_ec_counters: &mut HashMap<Vec<u8>, u32>,
    ) -> Result<Option<(&'static str, Vec<u8>)>> {
        // 1. PQ3 / Tetra (highest priority on com.apple.madrid).
        if topic == TOPIC_MADRID {
            if let Some(bundle) = &target.tetra {
                let Some(ngm) = self.ngm.clone() else {
                    return Err(IMessageError::Protocol(
                        "peer requires PQ3/Tetra but local NgmIdentity is not configured".into(),
                    ));
                };
                let own_token = self.courier.token().to_vec();
                let ids = TetraConversationIds {
                    sender_uri: self.self_handle.as_bytes().to_vec(),
                    sender_push_token: own_token,
                    sender_id_pub: ngm.device_public_compact().to_vec(),
                    receiver_uri: target.participant.as_bytes().to_vec(),
                    receiver_push_token: target.push_token.clone(),
                    receiver_id_pub: bundle.id_pub.clone(),
                };
                let prekey_hash = crate::tetra::registration_hash(
                    &bundle.ecdh_pre,
                    &bundle.kem_pre,
                    &bundle.prekey_sig,
                )?;

                if !staged_tetra.contains_key(&target.push_token) {
                    let initial_store = match self.tetra_sessions.get(&target.push_token) {
                        Some(existing) => {
                            let mut cloned = existing.clone();
                            if cloned.default_session().state.is_sender_initiated()
                                && cloned.default_session().prekey_hash != prekey_hash
                            {
                                let fresh = TetraSessionState::from_sender(&ngm, bundle, &ids)?;
                                cloned.promote_new(SessionEntry {
                                    prekey_hash,
                                    state: fresh,
                                });
                            }
                            cloned
                        }
                        None => {
                            let fresh = TetraSessionState::from_sender(&ngm, bundle, &ids)?;
                            TetraSessionStore::new(SessionEntry {
                                prekey_hash,
                                state: fresh,
                            })
                        }
                    };
                    staged_tetra.insert(target.push_token.clone(), initial_store);
                }
                let store = staged_tetra.get_mut(&target.push_token).unwrap();
                let outgoing = store
                    .default_session_mut()
                    .state
                    .seal_message_with_aad(&ngm, plaintext, topic.as_bytes())?;
                return Ok(Some(("pair-tetra", outgoing.encode_outer())));
            }
        }

        // 2. Classical NGM-EC (`pair-ec`).
        if let Some(ngm_peer) = &target.ngm {
            if self.min_encryption > MinEncryption::NgmEc {
                return Ok(None);
            }
            if let Some(ngm) = &self.ngm {
                let ctr = staged_ec_counters
                    .entry(target.push_token.clone())
                    .or_insert_with(|| {
                        self.ec_send_counters
                            .get(&target.push_token)
                            .copied()
                            .unwrap_or(0)
                    });
                *ctr = ctr.wrapping_add(1);
                let sealed = seal_ec(
                    ngm,
                    &ngm_peer.device_public,
                    &ngm_peer.prekey_public,
                    plaintext,
                    *ctr,
                )?;
                return Ok(Some(("pair-ec", sealed)));
            }
        }

        // 3. Legacy Pair (`pair`).
        if self.min_encryption > MinEncryption::Pair {
            return Ok(None);
        }
        let sealed = pair_encrypt(&self.identity, &target.identity, plaintext)?;
        Ok(Some(("pair", sealed)))
    }

    fn handle_facetime_payload(
        &mut self,
        topic: &str,
        payload: &[u8],
        signer: Option<&IdSigningKey<'_>>,
    ) -> Result<Option<ReceivedEvent>> {
        use prost::Message as _;

        let val: plist::Value = plist::from_bytes(payload)
            .map_err(|e| IMessageError::Plist(format!("FaceTime outer plist: {e}")))?;
        let d = val
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("FaceTime outer plist not a dict".into()))?;

        let cmd = d
            .get("c")
            .and_then(plist::Value::as_signed_integer)
            .unwrap_or(-1);
        let uuid = d
            .get("U")
            .and_then(plist::Value::as_data)
            .map(uuid_string)
            .or_else(|| d.get("U").and_then(plist::Value::as_string).map(str::to_owned));
        let sender = d
            .get("sP")
            .and_then(plist::Value::as_string)
            .map(str::to_owned);
        let target_uri = d
            .get("tP")
            .and_then(plist::Value::as_string)
            .map(str::to_owned);
        let sender_token = d.get("t").and_then(plist::Value::as_data).map(<[u8]>::to_vec);
        let ts_ns = d.get("e").and_then(plist::Value::as_unsigned_integer);

        match cmd {
            255 => {
                let status = d
                    .get("s")
                    .and_then(plist::Value::as_signed_integer)
                    .unwrap_or(0);
                Ok(Some(ReceivedEvent::FaceTime(
                    crate::facetime::FaceTimeEvent::SendConfirm {
                        topic: topic.to_owned(),
                        uuid,
                        status,
                    },
                )))
            }
            120 => {
                let for_uuid = d
                    .get("fU")
                    .and_then(plist::Value::as_data)
                    .map(uuid_string)
                    .or_else(|| d.get("fU").and_then(plist::Value::as_string).map(str::to_owned));
                let status = d.get("fR").and_then(plist::Value::as_signed_integer);
                let error = d
                    .get("fRM")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned);
                Ok(Some(ReceivedEvent::FaceTime(
                    crate::facetime::FaceTimeEvent::Error {
                        topic: topic.to_owned(),
                        for_uuid,
                        status,
                        error,
                    },
                )))
            }
            207 | 208 | 209 | 210 | 211 | 242 => {
                let enc_mode = d
                    .get("E")
                    .and_then(plist::Value::as_string)
                    .unwrap_or("pair");
                let enc_payload = d
                    .get("P")
                    .and_then(plist::Value::as_data)
                    .ok_or_else(|| {
                        IMessageError::Protocol(format!("FaceTime c={cmd} missing 'P' payload"))
                    })?;
                let (plain, verified) = self.open_incoming_payload_with_topic(
                    topic,
                    enc_mode,
                    enc_payload,
                    sender.as_deref(),
                    target_uri.as_deref(),
                    sender_token.as_deref(),
                    signer,
                )?;
                let meta = crate::facetime::FaceTimeEventMeta {
                    sender: sender.clone(),
                    target_uri: target_uri.clone(),
                    sender_token,
                    uuid,
                    timestamp_ns: ts_ns,
                    verified,
                };
                match cmd {
                    242 => {
                        let raw_pb = if plain.starts_with(&[0x1f, 0x8b]) {
                            gzip_decompress(&plain)?
                        } else {
                            plain
                        };
                        let message =
                            crate::facetime::ConversationMessage::decode(raw_pb.as_slice())
                                .map_err(|e| {
                                    IMessageError::Protocol(format!(
                                        "FaceTime c=242 ConversationMessage decode: {e}"
                                    ))
                                })?;
                        let control_code = d.get("cc").and_then(plist::Value::as_signed_integer);
                        Ok(Some(ReceivedEvent::FaceTime(
                            crate::facetime::FaceTimeEvent::Control {
                                topic: topic.to_owned(),
                                message,
                                control_code,
                                meta,
                            },
                        )))
                    }
                    207 => {
                        let wire = crate::facetime::FTWireMessage::decode_plist(&plain)?;
                        let context = wire.decode_join_context()?;
                        let av_mode = crate::facetime::resolve_join_av_mode(context.as_ref());
                        let is_ring = crate::facetime::is_ring_invitation(
                            context.as_ref(),
                            sender.as_deref(),
                            target_uri.as_deref(),
                        );
                        let is_initiator = d
                            .get("is-initiator-key")
                            .and_then(plist::Value::as_boolean)
                            .unwrap_or(false);
                        Ok(Some(ReceivedEvent::FaceTime(
                            crate::facetime::FaceTimeEvent::Join {
                                topic: topic.to_owned(),
                                wire,
                                context,
                                av_mode,
                                is_ring,
                                is_initiator,
                                meta,
                            },
                        )))
                    }
                    208 => {
                        let wire = crate::facetime::FTWireMessage::decode_plist(&plain)?;
                        Ok(Some(ReceivedEvent::FaceTime(
                            crate::facetime::FaceTimeEvent::Leave {
                                topic: topic.to_owned(),
                                wire,
                                meta,
                            },
                        )))
                    }
                    209 => {
                        let wire = crate::facetime::FTWireMessage::decode_plist(&plain)?;
                        Ok(Some(ReceivedEvent::FaceTime(
                            crate::facetime::FaceTimeEvent::Update {
                                topic: topic.to_owned(),
                                wire,
                                meta,
                            },
                        )))
                    }
                    210 => {
                        let wire = crate::facetime::FTWireMessage::decode_plist(&plain)?;
                        Ok(Some(ReceivedEvent::FaceTime(
                            crate::facetime::FaceTimeEvent::PreKey {
                                topic: topic.to_owned(),
                                wire,
                                meta,
                            },
                        )))
                    }
                    211 => {
                        let wire = crate::facetime::FTWireMessage::decode_plist(&plain)?;
                        Ok(Some(ReceivedEvent::FaceTime(
                            crate::facetime::FaceTimeEvent::WrappedKeys {
                                topic: topic.to_owned(),
                                wire,
                                meta,
                            },
                        )))
                    }
                    _ => unreachable!(),
                }
            }
            _ => Ok(Some(ReceivedEvent::FaceTime(
                crate::facetime::FaceTimeEvent::Unknown {
                    topic: topic.to_owned(),
                    command: cmd,
                    raw: d.clone(),
                },
            ))),
        }
    }

    fn handle_madrid_payload(
        &mut self,
        payload: &[u8],
        signer: Option<&IdSigningKey<'_>>,
    ) -> Result<Option<ReceivedEvent>> {
        let val: plist::Value = plist::from_bytes(payload)
            .map_err(|e| IMessageError::Plist(format!("Madrid outer plist: {e}")))?;
        let d = val
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("Madrid outer plist not a dict".into()))?;

        let cmd = d
            .get("c")
            .and_then(plist::Value::as_signed_integer)
            .unwrap_or(-1);
        let uuid = d
            .get("U")
            .and_then(plist::Value::as_data)
            .map(uuid_string)
            .or_else(|| d.get("U").and_then(plist::Value::as_string).map(str::to_owned));
        let sender = d
            .get("sP")
            .and_then(plist::Value::as_string)
            .map(str::to_owned);
        let target_uri = d
            .get("tP")
            .and_then(plist::Value::as_string)
            .map(str::to_owned);
        let sender_token = d.get("t").and_then(plist::Value::as_data).map(<[u8]>::to_vec);
        let ts_ns = d.get("e").and_then(plist::Value::as_unsigned_integer);

        match cmd {
            101 => Ok(Some(ReceivedEvent::Delivered {
                uuid,
                sender,
                timestamp_ns: ts_ns,
            })),
            102 => Ok(Some(ReceivedEvent::Read {
                uuid,
                sender,
                timestamp_ns: ts_ns,
            })),
            103 => Ok(Some(ReceivedEvent::Played {
                uuid,
                sender,
                timestamp_ns: ts_ns,
            })),
            104 => Ok(Some(ReceivedEvent::Saved {
                uuid,
                sender,
                timestamp_ns: ts_ns,
            })),
            120 => {
                let for_uuid = d
                    .get("fU")
                    .and_then(plist::Value::as_data)
                    .map(uuid_string)
                    .or_else(|| d.get("fU").and_then(plist::Value::as_string).map(str::to_owned));
                let status = d.get("fR").and_then(plist::Value::as_signed_integer);
                let error = d
                    .get("fRM")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned);
                // Evict stale Tetra session when peer reports a Tetra decryption failure
                // (e.g. status=200 TetraAKE-0 missingRegisteredKeysHash) so the next send re-initiates.
                if status == Some(200)
                    || error
                        .as_deref()
                        .is_some_and(|e| e.contains("Tetra"))
                {
                    if let Some(tok) = &sender_token {
                        self.tetra_sessions.remove(tok);
                    }
                }
                Ok(Some(ReceivedEvent::Error {
                    for_uuid,
                    status,
                    error,
                    sender,
                    sender_token,
                }))
            }
            130 => {
                // Encryption key mismatch / reset: evict stale peer target & Tetra session.
                if let Some(tok) = &sender_token {
                    self.peer_cache.remove(tok);
                    self.tetra_sessions.remove(tok);
                }
                Ok(Some(ReceivedEvent::KeyMismatch {
                    sender,
                    token: sender_token,
                }))
            }
            255 => {
                let status = d
                    .get("s")
                    .and_then(plist::Value::as_signed_integer)
                    .unwrap_or(0);
                Ok(Some(ReceivedEvent::SendConfirm { uuid, status }))
            }
            100 | 118 | 190 => {
                let enc_mode = d
                    .get("E")
                    .and_then(plist::Value::as_string)
                    .unwrap_or("pair");
                let wants_delivered = d
                    .get("D")
                    .and_then(plist::Value::as_boolean)
                    .unwrap_or(false);

                let open_res = if let Some(enc_payload) =
                    d.get("P").and_then(plist::Value::as_data)
                {
                    self.open_incoming_payload(
                        enc_mode,
                        enc_payload,
                        sender.as_deref(),
                        target_uri.as_deref(),
                        sender_token.as_deref(),
                        signer,
                    )
                } else if let Some(offloaded) = extract_offloaded_payload_ref(d) {
                    let mmcs_cfg = self.mmcs_cfg.clone();
                    let fetched = self.fetch_offloaded_payload(&offloaded, &mmcs_cfg)?;
                    self.open_offloaded_payload(
                        enc_mode,
                        &fetched,
                        sender.as_deref(),
                        target_uri.as_deref(),
                        sender_token.as_deref(),
                        signer,
                    )
                } else if cmd == 100
                    && !d.contains_key("E")
                    && d.get("htu").and_then(plist::Value::as_boolean) == Some(true)
                    && d.get("nr").and_then(plist::Value::as_boolean) == Some(true)
                {
                    log::debug!(
                        "Ignoring unencrypted c=100 ephemeral control envelope (htu=true, nr=true)"
                    );
                    return Ok(None);
                } else {
                    let mut outer_keys: Vec<String> = d.keys().cloned().collect();
                    outer_keys.sort();
                    let mut ctrl_meta = Vec::new();
                    for k in ["e", "eX", "htu", "nr", "v", "sc", "E"] {
                        if let Some(val) = d.get(k) {
                            let desc = match val {
                                plist::Value::Boolean(b) => format!("{k}={b}"),
                                plist::Value::Integer(n) => format!("{k}={n}"),
                                plist::Value::Real(r) => format!("{k}={r}"),
                                plist::Value::String(s) if s.len() <= 16 => format!("{k}={s:?}"),
                                plist::Value::String(s) => format!("{k}=str({})", s.len()),
                                plist::Value::Data(b) => format!("{k}=data({})", b.len()),
                                plist::Value::Array(a) => format!("{k}=arr({})", a.len()),
                                plist::Value::Dictionary(m) => format!("{k}=dict({})", m.len()),
                                plist::Value::Date(_) => format!("{k}=date"),
                                plist::Value::Uid(_) => format!("{k}=uid"),
                                _ => format!("{k}=other"),
                            };
                            ctrl_meta.push(desc);
                        }
                    }
                    return Err(IMessageError::Protocol(format!(
                        "c={cmd} missing 'P' and no MMCS offload pointers (outer_keys={outer_keys:?}, meta=[{}])",
                        ctrl_meta.join(", ")
                    )));
                };
                let (plain, verified) = match open_res {
                    Ok(v) => v,
                    Err(IMessageError::TetraRatchetDesync {
                        reason,
                        peer_token,
                        peer_uri,
                        session_token,
                    }) => {
                        // cmd is strictly 100 | 118 | 190 here (never c=120), so sending a
                        // rate-limited c=120 NACK back to this specific peer device cannot loop.
                        // Evict stale session ONLY when a c=120 NACK is actually sent so a
                        // delayed packet from an older session during cooldown can never wipe
                        // a freshly established replacement session.
                        // Never abort poll_messages_with_signer on a best-effort NACK send error:
                        // earlier messages in the same batch may already have consumed keys.
                        if let (Some(for_uuid), Some(uri)) =
                            (uuid.as_deref(), peer_uri.as_deref())
                        {
                            let wire_reason = if reason.contains("missingRegisteredKeysHash") {
                                "TetraAKE-0 missingRegisteredKeysHash"
                            } else {
                                "TetraRatchetingErrors nonInitiationKemEncap"
                            };
                            match self.send_tetra_decryption_error_from(
                                target_uri.as_deref(),
                                for_uuid,
                                wire_reason,
                                uri,
                                &peer_token,
                                &session_token,
                            ) {
                                Ok(true) => {
                                    self.tetra_sessions.remove(&peer_token);
                                    log::warn!(
                                        "Incoming c={cmd} Tetra ratchet desync ({reason}); evicted stale session and sent c=120 NACK"
                                    );
                                }
                                Ok(false) => {
                                    log::warn!(
                                        "Incoming c={cmd} Tetra ratchet desync ({reason}); c=120 NACK suppressed by rate limit (preserving existing session)"
                                    );
                                }
                                Err(e) => {
                                    log::warn!(
                                        "Incoming c={cmd} Tetra ratchet desync ({reason}); best-effort c=120 NACK failed: {e}"
                                    );
                                }
                            }
                        }
                        return Err(IMessageError::TetraRatchetDesync {
                            reason,
                            peer_token,
                            peer_uri,
                            session_token,
                        });
                    }
                    Err(e) => return Err(e),
                };
                let meta = EventMeta {
                    sender: sender.clone(),
                    uuid: uuid.clone(),
                    timestamp_ns: ts_ns,
                    verified,
                };
                match cmd {
                    118 => match parse_edit_or_unsend(&plain)? {
                        EditOrUnsend::Edit(payload) => Ok(Some(ReceivedEvent::Edit { payload, meta })),
                        EditOrUnsend::Unsend(payload) => {
                            Ok(Some(ReceivedEvent::Unsend { payload, meta }))
                        }
                    },
                    190 => match parse_group_op(&plain)? {
                        GroupOp::Rename(payload) => Ok(Some(ReceivedEvent::Rename { payload, meta })),
                        GroupOp::Participants(payload) => {
                            Ok(Some(ReceivedEvent::Participants { payload, meta }))
                        }
                        GroupOp::Photo(payload) => {
                            Ok(Some(ReceivedEvent::GroupPhoto { payload, meta }))
                        }
                    },
                    100 => {
                        let raw_inner = if plain.starts_with(&[0x1f, 0x8b]) {
                            gzip_decompress(&plain)?
                        } else {
                            plain
                        };
                        let inner_val: plist::Value = plist::from_bytes(&raw_inner)
                            .map_err(|e| IMessageError::Plist(format!("c=100 inner plist: {e}")))?;
                        let inner_dict = inner_val.as_dictionary().ok_or_else(|| {
                            IMessageError::Plist("c=100 inner not a dict".into())
                        })?;

                        if inner_dict.contains_key("typing") {
                            let payload = parse_typing_dict(inner_dict)?;
                            return Ok(Some(ReceivedEvent::Typing { payload, meta }));
                        }
                        if inner_dict.contains_key("amt")
                            && (inner_dict.contains_key("amk") || inner_dict.contains_key("amg"))
                        {
                            let payload = parse_reaction_dict(inner_dict)?;
                            return Ok(Some(ReceivedEvent::Reaction { payload, meta }));
                        }
                        let has_file_attachments = inner_dict
                            .get("x")
                            .and_then(plist::Value::as_string)
                            .is_some_and(|xml| !parse_attachments_xml(xml).is_empty());
                        if inner_dict.contains_key("bid") && !has_file_attachments {
                            let payload = parse_balloon_dict(inner_dict)?;
                            return Ok(Some(ReceivedEvent::Balloon { payload, meta }));
                        }
                        let sender_str = sender.unwrap_or_default();
                        let fallback_id = uuid.unwrap_or_default();
                        let msg = IMMessage::from_inner_dict(inner_dict, &fallback_id, &sender_str)?;
                        Ok(Some(ReceivedEvent::Message {
                            msg,
                            sender: sender_str,
                            verified,
                            wants_delivered,
                            timestamp_ns: ts_ns,
                            target_uri,
                        }))
                    }
                    _ => unreachable!(),
                }
            }
            _ => Ok(Some(ReceivedEvent::Unknown {
                command: cmd,
                raw: d.clone(),
            })),
        }
    }

    fn open_offloaded_payload(
        &mut self,
        enc_mode: &str,
        fetched: &[u8],
        sender_uri: Option<&str>,
        target_uri: Option<&str>,
        sender_token: Option<&[u8]>,
        signer: Option<&IdSigningKey<'_>>,
    ) -> Result<(Vec<u8>, Option<bool>)> {
        let primary_err = match self.open_incoming_payload(
            enc_mode,
            fetched,
            sender_uri,
            target_uri,
            sender_token,
            signer,
        ) {
            Ok(res) => return Ok(res),
            Err(e) => e,
        };
        let maybe_decompressed = if fetched.starts_with(&[0x1f, 0x8b]) {
            gzip_decompress(fetched).ok()
        } else {
            None
        };
        if let Some(ref raw) = maybe_decompressed {
            match self.open_incoming_payload(
                enc_mode,
                raw,
                sender_uri,
                target_uri,
                sender_token,
                signer,
            ) {
                Ok(res) => return Ok(res),
                Err(e @ IMessageError::TetraRatchetDesync { .. }) => return Err(e),
                Err(_) => {}
            }
        }
        let candidate = maybe_decompressed.as_deref().unwrap_or(fetched);
        if let Ok(val) = plist::from_bytes::<plist::Value>(candidate) {
            if let Some(dict) = val.as_dictionary() {
                if let Some(inner_p) = dict.get("P").and_then(plist::Value::as_data) {
                    let inner_mode = dict
                        .get("E")
                        .and_then(plist::Value::as_string)
                        .unwrap_or(enc_mode);
                    return self.open_incoming_payload(
                        inner_mode,
                        inner_p,
                        sender_uri,
                        target_uri,
                        sender_token,
                        signer,
                    );
                }
            }
        }
        Err(primary_err)
    }

    fn resolve_peer(
        &mut self,
        sender_uri: Option<&str>,
        sender_token: Option<&[u8]>,
        signer: Option<&IdSigningKey<'_>>,
    ) -> Option<DeviceTarget> {
        if let Some(tok) = sender_token {
            if let Some(cached) = self.peer_cache.get(tok) {
                return Some(cached.clone());
            }
        }
        if let (Some(uri), Some(sig)) = (sender_uri, signer) {
            if let Ok(targets) = self.query_devices(&[uri.to_owned()], sig) {
                if let Some(tok) = sender_token {
                    if let Some(found) = targets.into_iter().find(|t| t.push_token == tok) {
                        return Some(found);
                    }
                } else {
                    return targets.into_iter().next();
                }
            }
        }
        None
    }

    fn open_incoming_payload(
        &mut self,
        enc_mode: &str,
        enc_payload: &[u8],
        sender_uri: Option<&str>,
        target_uri: Option<&str>,
        sender_token: Option<&[u8]>,
        signer: Option<&IdSigningKey<'_>>,
    ) -> Result<(Vec<u8>, Option<bool>)> {
        self.open_incoming_payload_with_topic(
            TOPIC_MADRID,
            enc_mode,
            enc_payload,
            sender_uri,
            target_uri,
            sender_token,
            signer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_incoming_payload_with_topic(
        &mut self,
        topic: &str,
        enc_mode: &str,
        enc_payload: &[u8],
        sender_uri: Option<&str>,
        target_uri: Option<&str>,
        sender_token: Option<&[u8]>,
        signer: Option<&IdSigningKey<'_>>,
    ) -> Result<(Vec<u8>, Option<bool>)> {
        let peer = self.resolve_peer(sender_uri, sender_token, signer);
        match enc_mode {
            "pair-tetra" | "tetra" => {
                let ngm = self.ngm.clone().ok_or_else(|| {
                    IMessageError::Crypto("received tetra message without local NgmIdentity".into())
                })?;
                let peer_dev = peer.ok_or_else(|| {
                    IMessageError::Crypto("cannot verify tetra message: unknown peer device".into())
                })?;
                let peer_id_pub = peer_dev
                    .tetra
                    .as_ref()
                    .map(|t| t.id_pub.clone())
                    .or_else(|| peer_dev.ngm.as_ref().map(|n| n.device_public.to_vec()))
                    .ok_or_else(|| {
                        IMessageError::Crypto("peer device missing NGM signing public key".into())
                    })?;

                let outgoing = TetraOutgoing::decode(enc_payload)?;
                let wire = outgoing.wire();
                let prekey_hash = wire.used_registered_keys.as_deref();
                let tok_key = peer_dev.push_token.clone();

                let had_session = self.tetra_sessions.contains_key(&tok_key);
                if let Some(store) = self.tetra_sessions.get_mut(&tok_key) {
                    match store.open(prekey_hash, |st| {
                        match st.open_message_with_aad(&outgoing, topic.as_bytes()) {
                            Ok(pt) => Ok(pt),
                            Err(IMessageError::TetraKeyConsumed) => {
                                Err(IMessageError::TetraKeyConsumed)
                            }
                            Err(_) => match st
                                .open_message_with_aad(&outgoing, TOPIC_MADRID.as_bytes())
                            {
                                Ok(pt) => Ok(pt),
                                Err(IMessageError::TetraKeyConsumed) => {
                                    Err(IMessageError::TetraKeyConsumed)
                                }
                                Err(_) => st.open_message(&outgoing),
                            },
                        }
                    }) {
                        Ok(pt) => return Ok((pt, Some(true))),
                        Err(IMessageError::TetraKeyConsumed) => {
                            return Err(IMessageError::Tetra(
                                "duplicate Tetra message (key already consumed)".into(),
                            ));
                        }
                        Err(_) => {}
                    }
                }

                // Only attempt fresh PQ3 receiver initiation when the wire packet
                // carries both `used_registered_keys` and a 1568-byte ML-KEM-1024
                // encapsulation. Otherwise this is an undecryptable continuation /
                // ratchet packet (missing persisted session or genuine ratchet desync).
                let has_registered_keys = prekey_hash.is_some_and(|h| !h.is_empty());
                let kem_len = wire.kem_encap.as_deref().map(<[u8]>::len);
                if !has_registered_keys || kem_len != Some(MLKEM1024_CIPHERTEXT_LEN) {
                    let kind = if !has_registered_keys {
                        "TetraAKE-0 missingRegisteredKeysHash"
                    } else {
                        "TetraRatchetingErrors nonInitiationKemEncap"
                    };
                    let peer_uri = sender_uri
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .or_else(|| {
                            (!peer_dev.participant.trim().is_empty())
                                .then(|| peer_dev.participant.clone())
                        });
                    return Err(IMessageError::TetraRatchetDesync {
                        reason: format!(
                            "{kind} (had_session={had_session}, kem_len={kem_len:?})"
                        ),
                        peer_token: tok_key,
                        peer_uri,
                        session_token: peer_dev.session_token.clone(),
                    });
                }

                // New incoming PQ3 initiation (has 1568-byte kem_encap and used_registered_keys).
                let receiver_uri = target_uri
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&self.self_handle);
                let ids = TetraConversationIds {
                    sender_uri: sender_uri.unwrap_or_default().as_bytes().to_vec(),
                    sender_push_token: peer_dev.push_token.clone(),
                    sender_id_pub: peer_id_pub.clone(),
                    receiver_uri: receiver_uri.as_bytes().to_vec(),
                    receiver_push_token: self.courier.token().to_vec(),
                    receiver_id_pub: ngm.device_public_compact().to_vec(),
                };
                let mut state = TetraSessionState::from_receiver_wire(&ngm, wire, &ids, &peer_id_pub)?;
                let pt = state
                    .open_message_with_aad(&outgoing, topic.as_bytes())
                    .or_else(|_| state.open_message_with_aad(&outgoing, TOPIC_MADRID.as_bytes()))
                    .or_else(|_| state.open_message(&outgoing))?;
                let hash = prekey_hash.unwrap_or_default().to_vec();
                match self.tetra_sessions.get_mut(&tok_key) {
                    Some(store) => store.promote_new(SessionEntry {
                        prekey_hash: hash,
                        state,
                    }),
                    None => {
                        self.tetra_sessions.insert(
                            tok_key,
                            TetraSessionStore::new(SessionEntry {
                                prekey_hash: hash,
                                state,
                            }),
                        );
                    }
                }
                Ok((pt, Some(true)))
            }
            "pair-ec" => {
                let ngm = self.ngm.as_ref().ok_or_else(|| {
                    IMessageError::Crypto("received pair-ec message without local NgmIdentity".into())
                })?;
                // If an outer message actually carries a field-4 Tetra payload, handle it safely.
                if let Ok(outer) = NgmOuterMessage::decode(enc_payload) {
                    if outer.tetra_message.is_some() && outer.encrypted_payload.is_empty() {
                        return self.open_incoming_payload_with_topic(
                            topic,
                            "tetra",
                            enc_payload,
                            sender_uri,
                            target_uri,
                            sender_token,
                            signer,
                        );
                    }
                }
                let peer_dev = peer.ok_or_else(|| {
                    IMessageError::Crypto("cannot verify pair-ec message: unknown peer device".into())
                })?;
                let sender_pub = peer_dev
                    .ngm
                    .as_ref()
                    .map(|n| n.device_public)
                    .ok_or_else(|| {
                        IMessageError::Crypto("peer device missing NGM public key".into())
                    })?;
                let inner = open_ec(ngm, &sender_pub, enc_payload)?;
                self.ec_recv_windows
                    .entry(peer_dev.push_token)
                    .or_default()
                    .check_and_accept(inner.counter)?;
                Ok((inner.message, Some(true)))
            }
            "pair" => {
                let peer_dev = peer.ok_or_else(|| {
                    IMessageError::Crypto("cannot verify Legacy Pair message: unknown peer".into())
                })?;
                let pt = pair_decrypt(&self.identity, &peer_dev.identity, enc_payload)?;
                Ok((pt, Some(true)))
            }
            other => Err(IMessageError::Protocol(format!(
                "unsupported Madrid encryption mode E='{other}'"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers for c=96 id-query signing, parsing, private IDS control, MMCS
// ---------------------------------------------------------------------------

fn topic_sha1(topic: &str) -> Vec<u8> {
    Sha1::digest(topic.as_bytes()).to_vec()
}

fn extract_outer_plist_summary(payload: &[u8]) -> (i64, Vec<String>) {
    let Ok(val) = plist::from_bytes::<plist::Value>(payload) else {
        return (-1, Vec::new());
    };
    let Some(d) = val.as_dictionary() else {
        return (-1, Vec::new());
    };
    let cmd = d
        .get("c")
        .and_then(plist::Value::as_signed_integer)
        .unwrap_or(-1);
    let mut keys: Vec<String> = d.keys().cloned().collect();
    keys.sort();
    (cmd, keys)
}

fn extract_nickname_key_bytes(val: &plist::Value) -> Option<Vec<u8>> {
    if let Some(b) = val.as_data() {
        if !b.is_empty() {
            return Some(b.to_vec());
        }
    }
    if let Some(s) = val.as_string() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.len() >= 16
            && trimmed.len() % 2 == 0
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            if let Ok(decoded) = hex::decode(trimmed) {
                return Some(decoded);
            }
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
        if let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed) {
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    None
}

fn random_msg_id() -> i32 {
    let mut b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut b);
    (i32::from_be_bytes(b) & 0x7fff_ffff).max(1)
}

fn build_quickrelay_alloc_envelope(
    req_uuid: &[u8; 16],
    group_id: &str,
    self_handle: &str,
    own_token: &[u8],
    targets: &[DeviceTarget],
    member_count: u64,
) -> Vec<u8> {
    let group_uuid_bytes = parse_uuid_bytes(group_id).unwrap_or_else(|_| random_uuid().0);
    let dtl: Vec<BValue> = targets
        .iter()
        .filter(|t| t.push_token.as_slice() != own_token)
        .map(|t| {
            BValue::Dict(vec![
                ("D".into(), BValue::Bool(false)),
                ("sT".into(), BValue::data(&t.session_token)),
                ("t".into(), BValue::data(&t.push_token)),
                ("tP".into(), BValue::str(&t.participant)),
            ])
        })
        .collect();

    write_bplist(&BValue::Dict(vec![
        ("U".into(), BValue::data(req_uuid)),
        ("c".into(), BValue::UInt(crate::facetime::CMD_QUICKRELAY_ALLOC)),
        ("dtl".into(), BValue::Array(dtl)),
        ("i".into(), BValue::UInt(random_msg_id() as u64)),
        ("qai".into(), BValue::str(TOPIC_FACETIME_MULTI)),
        (
            "qat".into(),
            BValue::UInt(crate::facetime::QUICKRELAY_ALLOC_TYPE_GFT),
        ),
        ("qgid".into(), BValue::str(group_id)),
        ("qgmc".into(), BValue::UInt(member_count)),
        ("qids".into(), BValue::data(&group_uuid_bytes)),
        ("qr".into(), BValue::UInt(0)),
        ("qv".into(), BValue::UInt(crate::facetime::QUICKRELAY_VERSION)),
        ("sP".into(), BValue::str(self_handle)),
        ("ua".into(), BValue::str(&crate::ids::device_ua())),
    ]))
}

fn build_id_query_headers_for_service(
    signer: &IdSigningKey<'_>,
    body: &[u8],
    push_token: &[u8],
    self_uri: &str,
    topic: &str,
    main_service: &str,
) -> Vec<(String, String)> {
    let IdSigningKey::Rsa { key, cert_der } = signer;
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut nonce = [0u8; 17];
    nonce[0] = 0x01;
    nonce[1..9].copy_from_slice(&unix_ms.to_be_bytes());
    rand::rngs::OsRng.fill_bytes(&mut nonce[9..17]);

    let bag_key = b"id-query";
    let query = b"";
    let mut to_sign =
        Vec::with_capacity(17 + 16 + bag_key.len() + query.len() + body.len() + push_token.len());
    to_sign.extend_from_slice(&nonce);
    to_sign.extend_from_slice(&(bag_key.len() as u32).to_be_bytes());
    to_sign.extend_from_slice(bag_key);
    to_sign.extend_from_slice(&(query.len() as u32).to_be_bytes());
    to_sign.extend_from_slice(query);
    to_sign.extend_from_slice(&(body.len() as u32).to_be_bytes());
    to_sign.extend_from_slice(body);
    to_sign.extend_from_slice(&(push_token.len() as u32).to_be_bytes());
    to_sign.extend_from_slice(push_token);

    let raw_sig = key.sign_pkcs1_sha1(&to_sign);
    let mut sig_hdr = Vec::with_capacity(2 + raw_sig.len());
    sig_hdr.extend_from_slice(&[0x01, 0x01]);
    sig_hdr.extend_from_slice(&raw_sig);

    let b64 = base64::engine::general_purpose::STANDARD;
    let mut headers = vec![
        ("x-id-sig".into(), b64.encode(&sig_hdr)),
        ("x-id-nonce".into(), b64.encode(nonce)),
        ("x-id-cert".into(), b64.encode(cert_der)),
        ("x-id-self-uri".into(), self_uri.to_owned()),
        ("x-push-token".into(), b64.encode(push_token)),
        ("x-protocol-version".into(), "1640".into()),
        (
            "user-agent".into(),
            format!("{main_service}-lookup {}", crate::ids::device_ua()),
        ),
        ("x-required-for-message".into(), "true".into()),
        ("x-result-expected".into(), "true".into()),
    ];
    if topic != main_service {
        headers.push(("x-id-sub-service".into(), topic.to_owned()));
    }
    headers
}

/// Encode an unencrypted APNs Madrid receipt outer envelope (`c = 101..=104`:
/// Delivered, Read, Played, Saved) targeting every device in `targets` whose push
/// token differs from `self_token`.
///
/// Returns `Ok(None)` when `targets` contains no non-self devices.
pub fn build_receipt_envelope(
    command: u8,
    guid: &str,
    self_handle: &str,
    self_token: &[u8],
    targets: &[DeviceTarget],
    msg_id: u64,
) -> Result<Option<Vec<u8>>> {
    if !(RECEIPT_DELIVERED..=RECEIPT_SAVED).contains(&command) {
        return Err(IMessageError::Protocol(format!(
            "invalid receipt command c={command} (expected 101..=104)"
        )));
    }
    let uuid_bytes = parse_uuid_bytes(guid)?;
    let dtl: Vec<BValue> = targets
        .iter()
        .filter(|t| t.push_token.as_slice() != self_token)
        .map(|t| {
            BValue::Dict(vec![
                ("sT".into(), BValue::data(&t.session_token)),
                ("t".into(), BValue::data(&t.push_token)),
                ("tP".into(), BValue::str(&t.participant)),
            ])
        })
        .collect();
    if dtl.is_empty() {
        return Ok(None);
    }
    let env = write_bplist(&BValue::Dict(vec![
        ("U".into(), BValue::data(&uuid_bytes)),
        ("c".into(), BValue::UInt(u64::from(command))),
        ("dtl".into(), BValue::Array(dtl)),
        ("fcn".into(), BValue::UInt(1)),
        ("i".into(), BValue::UInt(msg_id)),
        ("sP".into(), BValue::str(self_handle)),
        ("ua".into(), BValue::str(&crate::ids::device_ua())),
        ("v".into(), BValue::UInt(8)),
    ]));
    Ok(Some(env))
}

/// Encode an unencrypted APNs Madrid `c = 120` decryption-error NACK outer
/// envelope (`fR = 200`, `fRM`, `fU`, `U`, `dtl`, `sP`) targeting a single
/// peer device so it evicts its stale PQ3 ratchet and re-initiates.
///
/// Returns `Ok(None)` when `peer_token` is empty, matches `self_token`, or
/// `peer_uri` / `for_uuid` is empty.
#[allow(clippy::too_many_arguments)]
pub fn build_tetra_decryption_error_envelope(
    for_uuid: &str,
    reason_message: &str,
    self_handle: &str,
    self_token: &[u8],
    peer_uri: &str,
    peer_token: &[u8],
    peer_session_token: &[u8],
    msg_id: u64,
) -> Result<Option<Vec<u8>>> {
    if peer_token.is_empty()
        || peer_token == self_token
        || peer_uri.trim().is_empty()
        || for_uuid.trim().is_empty()
    {
        return Ok(None);
    }
    let for_uuid_bytes = parse_uuid_bytes(for_uuid)?;
    let (err_uuid_bytes, _) = random_uuid();
    let target_dict = vec![
        ("sT".into(), BValue::data(peer_session_token)),
        ("t".into(), BValue::data(peer_token)),
        ("tP".into(), BValue::str(peer_uri)),
    ];
    let env = write_bplist(&BValue::Dict(vec![
        ("U".into(), BValue::data(&err_uuid_bytes)),
        ("c".into(), BValue::UInt(COMMAND_DELIVERY_ERROR)),
        ("dtl".into(), BValue::Array(vec![BValue::Dict(target_dict)])),
        ("fR".into(), BValue::UInt(FAILURE_REASON_TETRA_DECRYPTION)),
        ("fRM".into(), BValue::str(reason_message)),
        ("fU".into(), BValue::data(&for_uuid_bytes)),
        ("fcn".into(), BValue::UInt(1)),
        ("i".into(), BValue::UInt(msg_id)),
        ("sP".into(), BValue::str(self_handle)),
        ("ua".into(), BValue::str(&crate::ids::device_ua())),
        ("v".into(), BValue::UInt(8)),
    ]));
    Ok(Some(env))
}

/// Parse an `id-query` response plist into [`DeviceTarget`] entries, enforcing
/// the PQ3 no-downgrade invariant.
pub fn parse_id_query_response(plist_bytes: &[u8]) -> Result<Vec<DeviceTarget>> {
    let val: plist::Value = plist::from_bytes(plist_bytes)
        .map_err(|e| IMessageError::Plist(format!("id-query response plist: {e}")))?;
    let root = val
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("id-query response not a dict".into()))?;
    if let Some(status) = root.get("status").and_then(plist::Value::as_signed_integer) {
        if status != 0 {
            return Err(IMessageError::Ids(format!("id-query status {status}")));
        }
    }
    let Some(results) = root.get("results").and_then(plist::Value::as_dictionary) else {
        return Ok(Vec::new());
    };

    let mut targets = Vec::new();
    for (uri, entry_val) in results {
        let Some(entry) = entry_val.as_dictionary() else {
            continue;
        };
        let Some(idents) = entry.get("identities").and_then(plist::Value::as_array) else {
            continue;
        };
        for ident_val in idents {
            let Some(ident) = ident_val.as_dictionary() else {
                continue;
            };
            let Some(push_token) = ident.get("push-token").and_then(plist::Value::as_data) else {
                continue;
            };
            let session_token = ident
                .get("session-token")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .unwrap_or_default();
            let Some(cd) = ident.get("client-data").and_then(plist::Value::as_dictionary) else {
                continue;
            };
            let Some(legacy_der) = cd
                .get("public-message-identity-key")
                .and_then(plist::Value::as_data)
            else {
                continue;
            };
            let Ok(identity) = IdsPublicIdentity::decode(legacy_der) else {
                continue;
            };

            let capabilities = parse_peer_capabilities(cd);
            let linked_uris = ident
                .get("linkedURIs")
                .or_else(|| ident.get("uris"))
                .and_then(plist::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(plist::Value::as_string)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            let mut ngm_pub: Option<NgmDevicePublic> = None;
            let mut tetra_bundle: Option<TetraPrekeyBundle> = None;

            let dev_pub_blob = ident
                .get("kt-loggable-data")
                .and_then(plist::Value::as_data)
                .or_else(|| cd.get("kt-loggable-data").and_then(plist::Value::as_data))
                .or_else(|| {
                    cd.get("ngm-message-protection-public-data-registered")
                        .and_then(plist::Value::as_data)
                });

            if let (Some(prekey_blob), Some(dev_pub_blob)) = (
                cd.get("public-message-ngm-device-prekey-data-key")
                    .and_then(plist::Value::as_data),
                dev_pub_blob,
            ) {
                let Ok((dev_pub, advertised_ver)) = parse_kt_loggable_device_identity(dev_pub_blob)
                    .or_else(|_| parse_public_device_identity(dev_pub_blob))
                else {
                    if TetraPrekeyBundle::prekey_data_is_tetra(prekey_blob) {
                        // No-downgrade invariant: skip device on bad PQ3 identity.
                        continue;
                    }
                    targets.push(DeviceTarget {
                        participant: uri.clone(),
                        push_token: push_token.to_vec(),
                        session_token,
                        identity,
                        ngm: None,
                        tetra: None,
                        capabilities,
                        linked_uris,
                    });
                    continue;
                };

                if TetraPrekeyBundle::prekey_data_is_tetra(prekey_blob) {
                    match TetraPrekeyBundle::parse_prekey_data_with_version(
                        prekey_blob,
                        &dev_pub,
                        advertised_ver,
                    )
                    .or_else(|_| TetraPrekeyBundle::parse_prekey_data(prekey_blob, &dev_pub))
                    {
                        Ok(bundle) => {
                            let ver = Some(bundle.tetra_version);
                            tetra_bundle = Some(bundle);
                            if let Ok(cl) = parse_classical_prekey_data(prekey_blob, &dev_pub) {
                                ngm_pub = Some(NgmDevicePublic {
                                    device_public: dev_pub,
                                    prekey_public: cl.prekey_public,
                                    prekey_timestamp_bits: cl.timestamp_bits,
                                    prekey_signature: cl.prekey_signature,
                                    tetra_version: ver.or(advertised_ver),
                                });
                            }
                        }
                        Err(_) => {
                            // No-downgrade invariant: peer advertised PQ3 and verification failed -> skip!
                            continue;
                        }
                    }
                } else if let Ok(cl) = parse_classical_prekey_data(prekey_blob, &dev_pub) {
                    ngm_pub = Some(NgmDevicePublic {
                        device_public: dev_pub,
                        prekey_public: cl.prekey_public,
                        prekey_timestamp_bits: cl.timestamp_bits,
                        prekey_signature: cl.prekey_signature,
                        tetra_version: advertised_ver,
                    });
                }
            }

            targets.push(DeviceTarget {
                participant: uri.clone(),
                push_token: push_token.to_vec(),
                session_token,
                identity,
                ngm: ngm_pub,
                tetra: tetra_bundle,
                capabilities,
                linked_uris,
            });
        }
    }
    Ok(targets)
}

fn parse_peer_capabilities(cd: &plist::Dictionary) -> PeerCapabilities {
    let flag = |k: &str| {
        cd.get(k)
            .and_then(|v| {
                v.as_boolean()
                    .or_else(|| v.as_unsigned_integer().map(|n| n != 0))
            })
            .unwrap_or(false)
    };
    PeerCapabilities {
        ngm_version: cd
            .get("public-message-identity-ngm-version")
            .or_else(|| cd.get("ngm-version"))
            .and_then(plist::Value::as_unsigned_integer),
        ec_version: cd
            .get("public-message-identity-ec-version")
            .or_else(|| cd.get("ec-version"))
            .and_then(plist::Value::as_unsigned_integer),
        kt_version: cd
            .get("kt-version")
            .and_then(plist::Value::as_unsigned_integer),
        supports_ack_v1: flag("supports-ack-v1"),
        supports_emoji_tapbacks: flag("supports-emoji-tapbacks")
            || flag("supports-emoji-tapbacks-v1"),
        supports_typing: flag("supports-typing") || flag("supports-typing-indicator"),
        supports_certified_delivery: flag("supports-certified-delivery-version-v1")
            || flag("supports-certified-delivery-v1"),
        supports_media_v2: flag("supports-media-v2"),
        supports_balloons: flag("supports-balloons") || flag("supports-balloon-payloads"),
        supports_send_later: flag("supports-send-later") || flag("supports-send-later-v1"),
    }
}

fn parse_private_ids_control(payload: &[u8]) -> Option<ReceivedEvent> {
    let val: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let cmd = val
        .get("c")
        .or_else(|| val.get("command"))
        .and_then(serde_json::Value::as_u64)?;
    if matches!(cmd, 32 | 34 | 66) {
        Some(ReceivedEvent::RegistrationRefreshRequired { command: cmd })
    } else {
        None
    }
}

fn validate_mmcs_url(url: &str, allow_insecure_http: bool) -> Result<()> {
    crate::mmcs::validate_apple_mmcs_url(url, allow_insecure_http)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bplist_roundtrip_all_types() {
        let root = BValue::Dict(vec![
            ("b_false".into(), BValue::Bool(false)),
            ("b_true".into(), BValue::Bool(true)),
            ("u_small".into(), BValue::UInt(42)),
            ("u_big".into(), BValue::UInt(u64::MAX - 7)),
            ("i_neg".into(), BValue::Int(-123_456)),
            ("real".into(), BValue::Real(3.25)),
            ("ascii".into(), BValue::str("hello world")),
            ("unicode".into(), BValue::str("hello 🌍🔥")),
            ("data".into(), BValue::data(&[0xde, 0xad, 0xbe, 0xef])),
            ("uid".into(), BValue::Uid(7)),
            (
                "arr".into(),
                BValue::Array(vec![BValue::str("a"), BValue::UInt(1)]),
            ),
        ]);
        let bytes = write_bplist(&root);
        assert!(bytes.starts_with(b"bplist00"));
        let decoded: plist::Value = plist::from_bytes(&bytes).unwrap();
        let d = decoded.as_dictionary().unwrap();
        assert_eq!(d.get("b_false").and_then(plist::Value::as_boolean), Some(false));
        assert_eq!(d.get("b_true").and_then(plist::Value::as_boolean), Some(true));
        assert_eq!(d.get("u_small").and_then(plist::Value::as_unsigned_integer), Some(42));
        assert_eq!(
            d.get("u_big").and_then(plist::Value::as_unsigned_integer),
            Some(u64::MAX - 7)
        );
        assert_eq!(d.get("i_neg").and_then(plist::Value::as_signed_integer), Some(-123_456));
        assert_eq!(d.get("ascii").and_then(plist::Value::as_string), Some("hello world"));
        assert_eq!(d.get("unicode").and_then(plist::Value::as_string), Some("hello 🌍🔥"));
        assert_eq!(d.get("data").and_then(plist::Value::as_data), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
        assert_eq!(d.get("uid").and_then(plist::Value::as_uid).map(|u| u.get()), Some(7));
    }

    #[test]
    fn oaep_sha1_and_gzip_roundtrip_and_bounds() {
        let seed = [0x11u8; 20];
        let em = oaep_sha1_encode(b"secret key material", &seed, 160).unwrap();
        assert_eq!(em.len(), 160);
        assert_eq!(oaep_sha1_decode(&em).unwrap(), b"secret key material");
        let mut tampered = em;
        tampered[100] ^= 0x01;
        assert!(oaep_sha1_decode(&tampered).is_err());

        let gz = gzip_compress(b"madrid inner plist").unwrap();
        assert_eq!(gzip_decompress(&gz).unwrap(), b"madrid inner plist");
        assert!(gzip_decompress(b"not-gzip").is_err());
    }

    #[test]
    fn legacy_pair_identity_is_249_bytes_and_seals_opens() {
        let alice = IdsMessageIdentity::generate().unwrap();
        let bob = IdsMessageIdentity::generate().unwrap();

        let alice_der = alice.encode_public();
        assert_eq!(alice_der.len(), 249);
        // Apple's IDS PublicIdentity uses context-specific primitive tags [1] (0x81) and [2] (0x82).
        let (seq_tag, (s0, _), _) = der_read_tlv(&alice_der, 0).unwrap();
        assert_eq!(seq_tag, 0x30);
        let (tag1, _, next) = der_read_tlv(&alice_der, s0).unwrap();
        let (tag2, _, _) = der_read_tlv(&alice_der, next).unwrap();
        assert_eq!(tag1, 0x81);
        assert_eq!(tag2, 0x82);
        let alice_pub = IdsPublicIdentity::decode(&alice_der).unwrap();
        assert_eq!(alice_pub.encode(), alice_der);

        // Reload from PKCS#8 + PKCS#1 DER preserves exact public identity.
        let alice_reloaded =
            IdsMessageIdentity::from_der(alice.signing_pkcs8(), &alice.encryption_pkcs1()).unwrap();
        assert_eq!(alice_reloaded.encode_public(), alice_der);

        // Short message (< 100 bytes) and long message (> 100 bytes).
        for msg in [b"short".as_slice(), &[0x42u8; 250]] {
            let ct = pair_encrypt(&alice, &bob.public_identity(), msg).unwrap();
            let pt = pair_decrypt(&bob, &alice_pub, &ct).unwrap();
            assert_eq!(pt, msg);

            // Tampering fails ECDSA verification.
            let mut bad = ct.clone();
            bad[10] ^= 0x01;
            assert!(pair_decrypt(&bob, &alice_pub, &bad).is_err());
        }
    }

    #[test]
    fn immessage_xml_uncompressed_vs_text_gzipped() {
        let msg = IMMessage::new_text(
            "hello",
            vec!["mailto:a@example.com".into(), "mailto:b@example.com".into()],
            "mailto:b@example.com".into(),
        );
        let wire = msg.to_inner_payload().unwrap();
        assert!(wire.starts_with(&[0x1f, 0x8b]), "plain text must be gzipped");

        let att = AttachmentXml {
            name: "a.png".into(),
            mmcs_url: "https://p1-content.icloud.com/x".into(),
            mmcs_owner: "O".into(),
            signature: vec![0x81, 0x01],
            decryption_key: [0x22; 32],
            file_size: 10,
            ..Default::default()
        };
        let att_msg = IMMessage::new_attachments(
            vec![att],
            Some("pic"),
            vec!["mailto:a@example.com".into()],
            "mailto:a@example.com".into(),
        );
        let att_wire = att_msg.to_inner_payload().unwrap();
        assert!(
            att_wire.starts_with(b"bplist00"),
            "XML attachment payload must NOT be gzipped"
        );
    }

    #[test]
    fn id_query_enforces_pq3_no_downgrade_invariant() {
        let dev_legacy = IdsMessageIdentity::generate().unwrap();
        let dev_ngm = NgmIdentity::generate().unwrap();
        let mut bad_prekey = dev_ngm.build_prekey_data().unwrap();
        bad_prekey[60] ^= 0xff; // corrupt PQ3/classical prekey signature

        let mut cd = plist::Dictionary::new();
        cd.insert(
            "public-message-identity-key".into(),
            plist::Value::Data(dev_legacy.encode_public()),
        );
        cd.insert(
            "public-message-ngm-device-prekey-data-key".into(),
            plist::Value::Data(bad_prekey),
        );
        cd.insert(
            "ngm-message-protection-public-data-registered".into(),
            plist::Value::Data(dev_ngm.public_device_identity()),
        );

        let mut ident = plist::Dictionary::new();
        ident.insert("push-token".into(), plist::Value::Data(vec![0xAA; 32]));
        ident.insert("session-token".into(), plist::Value::Data(vec![1, 2, 3]));
        ident.insert("client-data".into(), plist::Value::Dictionary(cd));

        let mut uri_entry = plist::Dictionary::new();
        uri_entry.insert(
            "identities".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(ident)]),
        );
        let mut results = plist::Dictionary::new();
        results.insert(
            "mailto:peer@example.com".into(),
            plist::Value::Dictionary(uri_entry),
        );
        let mut root = plist::Dictionary::new();
        root.insert("results".into(), plist::Value::Dictionary(results));
        let mut bytes = Vec::new();
        plist::to_writer_binary(&mut bytes, &plist::Value::Dictionary(root)).unwrap();

        let parsed = parse_id_query_response(&bytes).unwrap();
        assert!(
            parsed.is_empty(),
            "device with corrupted PQ3 prekey must be skipped, never downgraded"
        );
    }

    #[test]
    fn id_query_parses_kt_loggable_data_and_valid_pq3_prekey() {
        let dev_legacy = IdsMessageIdentity::generate().unwrap();
        let dev_ngm = NgmIdentity::generate().unwrap();
        let prekey = dev_ngm.build_prekey_data().unwrap();
        let kt = dev_ngm.kt_loggable_data().unwrap();

        let mut cd = plist::Dictionary::new();
        cd.insert(
            "public-message-identity-key".into(),
            plist::Value::Data(dev_legacy.encode_public()),
        );
        cd.insert(
            "public-message-ngm-device-prekey-data-key".into(),
            plist::Value::Data(prekey),
        );

        let mut ident = plist::Dictionary::new();
        ident.insert("push-token".into(), plist::Value::Data(vec![0xBB; 32]));
        ident.insert("session-token".into(), plist::Value::Data(vec![4, 5, 6]));
        ident.insert("kt-loggable-data".into(), plist::Value::Data(kt));
        ident.insert("client-data".into(), plist::Value::Dictionary(cd));

        let mut uri_entry = plist::Dictionary::new();
        uri_entry.insert(
            "identities".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(ident)]),
        );
        let mut results = plist::Dictionary::new();
        results.insert(
            "mailto:peer@example.com".into(),
            plist::Value::Dictionary(uri_entry),
        );
        let mut root = plist::Dictionary::new();
        root.insert("results".into(), plist::Value::Dictionary(results));
        let mut bytes = Vec::new();
        plist::to_writer_binary(&mut bytes, &plist::Value::Dictionary(root)).unwrap();

        let parsed = parse_id_query_response(&bytes).unwrap();
        assert_eq!(parsed.len(), 1);
        let ngm = parsed[0].ngm.as_ref().expect("ngm identity parsed from kt-loggable-data");
        assert_eq!(ngm.device_public, dev_ngm.device_public_compact());
        assert_eq!(ngm.tetra_version, Some(crate::ngm::DEFAULT_TETRA_VERSION));
        assert!(parsed[0].tetra.is_some());
    }

    #[test]
    fn id_query_surfaces_nonzero_status_error() {
        let mut root = plist::Dictionary::new();
        root.insert("status".into(), plist::Value::Integer(6005i64.into()));
        let mut bytes = Vec::new();
        plist::to_writer_binary(&mut bytes, &plist::Value::Dictionary(root)).unwrap();
        let err = parse_id_query_response(&bytes).unwrap_err();
        assert!(err.to_string().contains("6005"), "unexpected error: {err}");
    }

    #[test]
    fn immessage_extracts_nickname_keys_bytes_base64_hex_and_nb() {
        let key_bytes = vec![0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00];

        // 1. Direct raw bytes (`nr` + `nk`)
        let mut d1 = plist::Dictionary::new();
        d1.insert("t".into(), plist::Value::String("hi".into()));
        d1.insert("nr".into(), plist::Value::String("NICK-REC-1".into()));
        d1.insert("nk".into(), plist::Value::Data(key_bytes.clone()));
        let m1 = IMMessage::from_inner_dict(&d1, "ID1", "mailto:a@example.com").unwrap();
        assert_eq!(m1.nickname_record_id.as_deref(), Some("NICK-REC-1"));
        assert_eq!(m1.nickname_record_key.as_deref(), Some(key_bytes.as_slice()));

        // 2. Base64 string (`nicknameRecordID` + `truncatedNicknameRecordKey`)
        let mut d2 = plist::Dictionary::new();
        d2.insert("nicknameRecordID".into(), plist::Value::String("NICK-REC-2".into()));
        d2.insert(
            "truncatedNicknameRecordKey".into(),
            plist::Value::String(base64::engine::general_purpose::STANDARD.encode(&key_bytes)),
        );
        let m2 = IMMessage::from_inner_dict(&d2, "ID2", "mailto:a@example.com").unwrap();
        assert_eq!(m2.nickname_record_id.as_deref(), Some("NICK-REC-2"));
        assert_eq!(m2.nickname_record_key.as_deref(), Some(key_bytes.as_slice()));

        // 3. Nested `nb` dict with hex key
        let mut nb = plist::Dictionary::new();
        nb.insert("nr".into(), plist::Value::String("NICK-REC-3".into()));
        nb.insert("nk".into(), plist::Value::String(hex::encode(&key_bytes)));
        let mut d3 = plist::Dictionary::new();
        d3.insert("nb".into(), plist::Value::Dictionary(nb));
        let m3 = IMMessage::from_inner_dict(&d3, "ID3", "mailto:a@example.com").unwrap();
        assert_eq!(m3.nickname_record_id.as_deref(), Some("NICK-REC-3"));
        assert_eq!(m3.nickname_record_key.as_deref(), Some(key_bytes.as_slice()));
    }

    #[test]
    fn decode_error_does_not_drop_burst_in_poll_messages_with_signer() {
        let alice = IdsMessageIdentity::generate().unwrap();
        let bob = IdsMessageIdentity::generate().unwrap();
        let alice_tok = vec![0xAA; 32];
        let bob_tok = vec![0xBB; 32];

        let mut messenger = Messenger::new_for_test(
            Courier::dummy_for_test(bob_tok),
            bob,
            "mailto:bob@example.com".into(),
        );
        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![1, 2, 3],
                identity: alice.public_identity(),
                ngm: None,
                tetra: None,
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );

        let madrid_hash = topic_sha1(TOPIC_MADRID);

        // 1. Malformed c=100 missing 'P' and no MMCS offload pointers (e.g., sc + sP + e)
        let missing_p_env = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&[0x11; 16])),
            ("c".into(), BValue::UInt(100)),
            ("e".into(), BValue::UInt(1_700_000_000_000)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("sc".into(), BValue::UInt(1)),
        ]));

        // 2. Malformed c=100 with corrupt Legacy Pair 'P' bytes
        let bad_crypto_env = write_bplist(&BValue::Dict(vec![
            ("E".into(), BValue::str("pair")),
            ("P".into(), BValue::data(&[0xDE, 0xAD, 0xBE, 0xEF])),
            ("U".into(), BValue::data(&[0x22; 16])),
            ("c".into(), BValue::UInt(100)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
        ]));

        // 3. Valid c=100 carrying BOTH `bid` and `x` `<FILE/>` attachment + U+FFFC in `t`
        let att = AttachmentXml {
            name: "clip.mov".into(),
            mmcs_url: "https://p42-content.icloud.com/clip".into(),
            mmcs_owner: "OWNER-42".into(),
            signature: vec![0x81, 0x01, 0x02, 0x03],
            decryption_key: [0x33; 32],
            file_size: 4096,
            uti_type: Some("com.apple.quicktime-movie".into()),
            mime_type: Some("video/quicktime".into()),
            ..Default::default()
        };
        let mut rich_msg = IMMessage::new_attachments(
            vec![att.clone()],
            Some("\u{fffc}Watch this!"),
            vec![
                "mailto:bob@example.com".into(),
                "mailto:alice@example.com".into(),
            ],
            "mailto:alice@example.com".into(),
        );
        rich_msg.balloon_bundle_id = Some("com.apple.DigitalTouchBalloonProvider".into());
        rich_msg.balloon_payload = Some(vec![0xCA, 0xFE]);
        let inner = rich_msg.to_inner_payload().unwrap();
        let sealed = pair_encrypt(&alice, &messenger.identity.public_identity(), &inner).unwrap();
        let valid_msg_env = write_bplist(&BValue::Dict(vec![
            ("D".into(), BValue::Bool(true)),
            ("E".into(), BValue::str("pair")),
            ("P".into(), BValue::data(&sealed)),
            ("U".into(), BValue::data(&[0x33; 16])),
            ("c".into(), BValue::UInt(100)),
            ("e".into(), BValue::UInt(1_700_000_000_003)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
        ]));

        // 4. Valid c=101 Delivered receipt
        let delivered_env = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&[0x44; 16])),
            ("c".into(), BValue::UInt(101)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
        ]));

        for (idx, payload) in [missing_p_env, bad_crypto_env, valid_msg_env, delivered_env]
            .into_iter()
            .enumerate()
        {
            messenger.pending_notifications.push_back(ApnsNotification {
                topic_hash: madrid_hash.clone(),
                payload,
                message_id: (idx as u32 + 1).to_be_bytes().to_vec(),
                token: vec![],
            });
        }

        let events = messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .expect("burst poll must not abort on malformed packets");
        assert_eq!(events.len(), 4, "all 4 burst notifications must be drained");

        match &events[0] {
            ReceivedEvent::DecodeError {
                command,
                outer_keys,
                error,
            } => {
                assert_eq!(*command, 100);
                assert_eq!(outer_keys, &vec!["U", "c", "e", "sP", "sc"]);
                assert!(error.contains("missing 'P'"), "unexpected error: {error}");
                assert!(error.contains("outer_keys"), "error should record wire shape: {error}");
                assert!(
                    !error.contains("alice@example.com"),
                    "DecodeError must never leak handles or secrets"
                );
            }
            other => panic!("expected DecodeError for missing P, got {other:?}"),
        }

        match &events[1] {
            ReceivedEvent::DecodeError {
                command,
                outer_keys,
                ..
            } => {
                assert_eq!(*command, 100);
                assert_eq!(outer_keys, &vec!["E", "P", "U", "c", "sP", "t"]);
            }
            other => panic!("expected DecodeError for corrupt P, got {other:?}"),
        }

        match &events[2] {
            ReceivedEvent::Message { msg, sender, .. } => {
                assert_eq!(sender, "mailto:alice@example.com");
                assert_eq!(msg.text, "Watch this!");
                assert_eq!(msg.attachments.len(), 1);
                assert_eq!(msg.attachments[0].name, "clip.mov");
                assert_eq!(
                    msg.balloon_bundle_id.as_deref(),
                    Some("com.apple.DigitalTouchBalloonProvider")
                );
                assert_eq!(msg.balloon_payload.as_deref(), Some(&[0xCA, 0xFE][..]));
            }
            other => panic!("expected valid Message after DecodeErrors, got {other:?}"),
        }

        assert!(matches!(events[3], ReceivedEvent::Delivered { .. }));
    }

    #[test]
    fn offloaded_payload_key_detection_and_loopback_fetch_path() {
        // 1. Top-level mR/mS/mO/mK (33-byte 0x00-prefixed key) + mL
        let mut key33 = vec![0x00u8];
        key33.extend_from_slice(&[0x77u8; 32]);
        let mut d1 = plist::Dictionary::new();
        d1.insert(
            "mR".into(),
            plist::Value::String("https://p10-content.icloud.com/obj".into()),
        );
        d1.insert("mS".into(), plist::Value::Data(vec![0x81, 0x10, 0x20]));
        d1.insert("mO".into(), plist::Value::String("OWNER-1".into()));
        d1.insert("mK".into(), plist::Value::Data(key33));
        d1.insert("mL".into(), plist::Value::Integer(1024u64.into()));
        let r1 = extract_offloaded_payload_ref(&d1).expect("mR/mS/mO/mK detected");
        assert_eq!(r1.mmcs_url, "https://p10-content.icloud.com/obj");
        assert_eq!(r1.mmcs_owner, "OWNER-1");
        assert_eq!(r1.signature, vec![0x81, 0x10, 0x20]);
        assert_eq!(r1.decryption_key, Some([0x77u8; 32]));
        assert_eq!(r1.file_size, 1024);

        // 2. Short keys u/s/o/k with hex strings
        let mut d2 = plist::Dictionary::new();
        d2.insert(
            "u".into(),
            plist::Value::String("https://p10-content.icloud.com/short".into()),
        );
        d2.insert("s".into(), plist::Value::String("81aabbcc".into()));
        d2.insert("o".into(), plist::Value::String("OWNER-2".into()));
        d2.insert("k".into(), plist::Value::String(hex::encode([0x44u8; 32])));
        let r2 = extract_offloaded_payload_ref(&d2).expect("u/s/o/k detected");
        assert_eq!(r2.signature, vec![0x81, 0xaa, 0xbb, 0xcc]);
        assert_eq!(r2.decryption_key, Some([0x44u8; 32]));

        // 3. Nested dict under `sc` with outer owner/key inheritance
        let mut sub = plist::Dictionary::new();
        sub.insert(
            "u".into(),
            plist::Value::String("https://p10-content.icloud.com/nested".into()),
        );
        sub.insert("s".into(), plist::Value::Data(vec![0x81, 0x99]));
        let mut d3 = plist::Dictionary::new();
        d3.insert("sc".into(), plist::Value::Dictionary(sub));
        d3.insert("mO".into(), plist::Value::String("OUTER-OWNER".into()));
        let r3 = extract_offloaded_payload_ref(&d3).expect("nested sc detected");
        assert_eq!(r3.mmcs_owner, "OUTER-OWNER");
        assert_eq!(r3.decryption_key, None);

        // 4. Status integer 's' without MMCS URL must NOT false-match
        let mut d4 = plist::Dictionary::new();
        d4.insert("c".into(), plist::Value::Integer(100u64.into()));
        d4.insert("s".into(), plist::Value::Integer(0u64.into()));
        assert!(extract_offloaded_payload_ref(&d4).is_none());

        // 5. End-to-end loopback fetch path through poll_messages_with_signer:
        //    - AES-256-CTR offloaded c=100 (with mK)
        //    - Raw offloaded c=100 (without mK)
        //    - Failed 404 offloaded c=100 -> DecodeError (does NOT drop following receipt)
        let alice = IdsMessageIdentity::generate().unwrap();
        let bob = IdsMessageIdentity::generate().unwrap();
        let alice_tok = vec![0xAA; 32];
        let bob_tok = vec![0xBB; 32];

        let mut messenger = Messenger::new_for_test(
            Courier::dummy_for_test(bob_tok),
            bob,
            "mailto:bob@example.com".into(),
        );
        messenger.set_mmcs_config(MmcsConfig {
            allow_insecure_http: true,
            ..MmcsConfig::default()
        });
        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![1, 2, 3],
                identity: alice.public_identity(),
                ngm: None,
                tetra: None,
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );

        let mmcs_key = [0x5Au8; 32];
        let msg_ctr = IMMessage::new_text(
            "oversized video payload",
            vec!["mailto:bob@example.com".into(), "mailto:alice@example.com".into()],
            "mailto:alice@example.com".into(),
        );
        let sealed_ctr = pair_encrypt(
            &alice,
            &messenger.identity.public_identity(),
            &msg_ctr.to_inner_payload().unwrap(),
        )
        .unwrap();
        let encrypted_blob = crate::mmcs::aes256_ctr_crypt(&mmcs_key, &[0u8; 16], &sealed_ctr);

        let msg_raw = IMMessage::new_text(
            "raw offloaded payload",
            vec!["mailto:bob@example.com".into(), "mailto:alice@example.com".into()],
            "mailto:alice@example.com".into(),
        );
        let sealed_raw = pair_encrypt(
            &alice,
            &messenger.identity.public_identity(),
            &msg_raw.to_inner_payload().unwrap(),
        )
        .unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let enc_for_srv = encrypted_blob.clone();
        let raw_for_srv = sealed_raw.clone();
        let srv = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            // Each download tries POST .../authorizeGet (which gets 404) then GET direct URL.
            for _ in 0..6 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body): (&str, &[u8]) = if first_line.starts_with("GET /ok ") {
                    ("200 OK", &enc_for_srv)
                } else if first_line.starts_with("GET /raw ") {
                    ("200 OK", &raw_for_srv)
                } else {
                    ("404 Not Found", b"not found")
                };
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
            }
        });

        let madrid_hash = topic_sha1(TOPIC_MADRID);
        let env_ctr = write_bplist(&BValue::Dict(vec![
            ("E".into(), BValue::str("pair")),
            ("U".into(), BValue::data(&[0x51; 16])),
            ("c".into(), BValue::UInt(100)),
            ("mA".into(), BValue::str("TEST-TOKEN")),
            ("mK".into(), BValue::data(&mmcs_key)),
            ("mO".into(), BValue::str("OWNER-OK")),
            ("mR".into(), BValue::str(&format!("http://127.0.0.1:{port}/ok"))),
            ("mS".into(), BValue::data(&[0x81, 0xAA, 0xBB])),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
        ]));
        let env_raw = write_bplist(&BValue::Dict(vec![
            ("E".into(), BValue::str("pair")),
            ("U".into(), BValue::data(&[0x52; 16])),
            ("c".into(), BValue::UInt(100)),
            ("mA".into(), BValue::str("TEST-TOKEN")),
            ("mO".into(), BValue::str("OWNER-RAW")),
            ("mR".into(), BValue::str(&format!("http://127.0.0.1:{port}/raw"))),
            ("mS".into(), BValue::data(&[0x81, 0xCC, 0xDD])),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
        ]));
        let env_404 = write_bplist(&BValue::Dict(vec![
            ("E".into(), BValue::str("pair")),
            ("U".into(), BValue::data(&[0x53; 16])),
            ("c".into(), BValue::UInt(100)),
            ("mA".into(), BValue::str("TEST-TOKEN")),
            ("mO".into(), BValue::str("OWNER-404")),
            ("mR".into(), BValue::str(&format!("http://127.0.0.1:{port}/missing"))),
            ("mS".into(), BValue::data(&[0x81, 0xEE])),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
        ]));
        let env_after = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&[0x54; 16])),
            ("c".into(), BValue::UInt(101)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
        ]));

        for (idx, payload) in [env_ctr, env_raw, env_404, env_after]
            .into_iter()
            .enumerate()
        {
            messenger.pending_notifications.push_back(ApnsNotification {
                topic_hash: madrid_hash.clone(),
                payload,
                message_id: (idx as u32 + 10).to_be_bytes().to_vec(),
                token: vec![],
            });
        }

        let events = messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .expect("offloaded burst poll succeeds");
        srv.join().unwrap();
        assert_eq!(events.len(), 4);

        match &events[0] {
            ReceivedEvent::Message { msg, .. } => {
                assert_eq!(msg.text, "oversized video payload");
            }
            other => panic!("expected decrypted AES-CTR offloaded message, got {other:?}"),
        }
        match &events[1] {
            ReceivedEvent::Message { msg, .. } => {
                assert_eq!(msg.text, "raw offloaded payload");
            }
            other => panic!("expected decrypted raw offloaded message, got {other:?}"),
        }
        match &events[2] {
            ReceivedEvent::DecodeError { command, error, .. } => {
                assert_eq!(*command, 100);
                assert!(error.contains("offloaded payload MMCS download failed"), "got: {error}");
            }
            other => panic!("expected DecodeError on 404 offload, got {other:?}"),
        }
        assert!(matches!(events[3], ReceivedEvent::Delivered { .. }));
    }

    #[test]
    fn test_unencrypted_ephemeral_c100_ignored() {
        let bob = IdsMessageIdentity::generate().unwrap();
        let mut messenger = Messenger::new_for_test(
            Courier::dummy_for_test(vec![0xBB; 32]),
            bob,
            "mailto:bob@example.com".into(),
        );
        let payload = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&[0x61; 16])),
            ("c".into(), BValue::UInt(100)),
            ("e".into(), BValue::UInt(1_700_000_000_000_000_000)),
            ("eX".into(), BValue::UInt(0)),
            ("htu".into(), BValue::Bool(true)),
            ("nr".into(), BValue::Bool(true)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&[0xAA; 32])),
            ("tP".into(), BValue::str("mailto:bob@example.com")),
            ("v".into(), BValue::UInt(27001001)),
        ]));
        let res = messenger
            .handle_madrid_payload(&payload, None)
            .expect("ephemeral c=100 should not return Protocol error");
        assert!(res.is_none(), "expected Ok(None), got {res:?}");
    }

    #[test]
    fn audio_message_inner_plist_wire_spec_and_roundtrip() {
        let mut sig = vec![0x81u8];
        sig.extend_from_slice(&[0xABu8; 20]);
        let key = [0x42u8; 32];
        let mut att = AttachmentXml::audio_message(
            "https://p42-content.icloud.com/audio-obj".into(),
            "OWNER-VOICE-1".into(),
            sig.clone(),
            key,
            18_432,
        );
        // Verify new_audio_message strips image dimensions and inline-file even if caller set them.
        att.width = Some(640);
        att.height = Some(480);
        att.is_inline = true;

        let participants = vec![
            "mailto:bob@example.com".into(),
            "mailto:alice@example.com".into(),
        ];
        let mut msg = IMMessage::new_audio_message(
            att,
            participants.clone(),
            "mailto:alice@example.com".into(),
        );
        msg.group_id = "GROUP-VOICE-1".into();
        // Subject must be omitted on the wire for audio messages.
        msg.subject = Some("should-be-omitted".into());

        let inner = msg.to_inner_payload().unwrap();
        // Must be uncompressed bplist00 because `x` XML markup is present.
        assert!(
            inner.starts_with(b"bplist00"),
            "audio message inner payload must be uncompressed bplist00"
        );

        let val: plist::Value = plist::from_bytes(&inner).unwrap();
        let dict = val.as_dictionary().expect("inner plist is dict");

        assert_eq!(
            dict.get("am").and_then(plist::Value::as_boolean),
            Some(true),
            "am must be boolean true"
        );
        assert_eq!(
            dict.get("t").and_then(plist::Value::as_string),
            Some("\u{fffc}"),
            "t must be U+FFFC Object Replacement Character"
        );
        assert_eq!(dict.get("v").and_then(plist::Value::as_string), Some("1"));
        assert_eq!(dict.get("gv").and_then(plist::Value::as_string), Some("8"));
        assert_eq!(
            dict.get("gid").and_then(plist::Value::as_string),
            Some("GROUP-VOICE-1")
        );
        assert!(
            dict.get("s").is_none(),
            "subject key 's' must be omitted for audio messages"
        );

        let x = dict
            .get("x")
            .and_then(plist::Value::as_string)
            .expect("x XML payload present");
        assert!(x.starts_with("<html><body><FILE "), "x={x}");
        assert!(x.ends_with("/></body></html>"), "x={x}");
        assert!(x.contains("name=\"Audio Message.caf\""), "x={x}");
        assert!(x.contains("mime-type=\"audio/x-caf\""), "x={x}");
        assert!(
            x.contains("uti-type=\"com.apple.coreaudio-format\""),
            "x={x}"
        );
        assert!(x.contains("datasize=\"18432\""), "x={x}");
        assert!(x.contains("file-size=\"18432\""), "x={x}");
        assert!(
            x.contains("mmcs-url=\"https://p42-content.icloud.com/audio-obj\""),
            "x={x}"
        );
        assert!(x.contains("mmcs-owner=\"OWNER-VOICE-1\""), "x={x}");
        assert!(
            x.contains(&format!("mmcs-signature-hex=\"{}\"", hex::encode_upper(&sig))),
            "x={x}"
        );
        let mut key33 = [0u8; 33];
        key33[1..].copy_from_slice(&key);
        assert!(
            x.contains(&format!("decryption-key=\"{}\"", hex::encode_upper(key33))),
            "x={x}"
        );
        assert!(!x.contains("width="), "width must be omitted: {x}");
        assert!(!x.contains("height="), "height must be omitted: {x}");
        assert!(!x.contains("inline-file="), "inline-file must be omitted: {x}");
        assert!(!x.contains('\u{fffc}'), "U+FFFC must not appear inside x XML: {x}");

        // Round-trip via IMMessage::from_inner_dict.
        let decoded = IMMessage::from_inner_dict(dict, &msg.id, "mailto:alice@example.com").unwrap();
        assert!(decoded.is_audio_message);
        assert_eq!(decoded.id, msg.id);
        assert_eq!(decoded.text, "", "U+FFFC placeholder must be stripped on decode");
        assert_eq!(decoded.group_id, "GROUP-VOICE-1");
        assert_eq!(decoded.participants, participants);
        assert_eq!(decoded.attachments.len(), 1);
        let d_att = &decoded.attachments[0];
        assert_eq!(d_att.name, AUDIO_MESSAGE_FILENAME);
        assert_eq!(d_att.mime_type.as_deref(), Some(AUDIO_MESSAGE_MIME));
        assert_eq!(d_att.uti_type.as_deref(), Some(AUDIO_MESSAGE_UTI));
        assert_eq!(d_att.file_size, 18_432);
        assert_eq!(d_att.mmcs_url, "https://p42-content.icloud.com/audio-obj");
        assert_eq!(d_att.mmcs_owner, "OWNER-VOICE-1");
        assert_eq!(d_att.signature, sig);
        assert_eq!(d_att.decryption_key, key);
        assert_eq!(d_att.width, None);
        assert_eq!(d_att.height, None);
        assert!(!d_att.is_inline);

        // Also verify fallback rendering when `xml` is None and `text` is empty on an audio message.
        let mut fallback_msg = decoded.clone();
        fallback_msg.xml = None;
        fallback_msg.text.clear();
        let fallback_inner = fallback_msg.to_inner_payload().unwrap();
        assert!(fallback_inner.starts_with(b"bplist00"));
        let fb_val: plist::Value = plist::from_bytes(&fallback_inner).unwrap();
        let fb_dict = fb_val.as_dictionary().unwrap();
        assert_eq!(fb_dict.get("am").and_then(plist::Value::as_boolean), Some(true));
        assert_eq!(fb_dict.get("t").and_then(plist::Value::as_string), Some("\u{fffc}"));
        let fb_x = fb_dict.get("x").and_then(plist::Value::as_string).unwrap();
        assert!(fb_x.ends_with("/></body></html>"), "fb_x={fb_x}");
        assert!(!fb_x.contains('\u{fffc}'));

        // Full APNs encrypted c=100 envelope round-trip through Messenger::handle_madrid_payload.
        let alice = IdsMessageIdentity::generate().unwrap();
        let bob = IdsMessageIdentity::generate().unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];
        let mut messenger = Messenger::new_for_test(
            Courier::dummy_for_test(bob_tok),
            bob,
            "mailto:bob@example.com".into(),
        );
        let sealed = pair_encrypt(&alice, &messenger.identity.public_identity(), &inner).unwrap();
        let outer = write_bplist(&BValue::Dict(vec![
            ("D".into(), BValue::Bool(true)),
            ("E".into(), BValue::str("pair")),
            ("P".into(), BValue::data(&sealed)),
            ("U".into(), BValue::data(&parse_uuid_bytes(&msg.id).unwrap())),
            ("c".into(), BValue::UInt(100)),
            ("e".into(), BValue::UInt(1_700_000_000_123)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
        ]));
        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok,
                session_token: vec![1, 2, 3],
                identity: alice.public_identity(),
                ngm: None,
                tetra: None,
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );
        messenger.pending_notifications.push_back(ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: outer,
            message_id: 1u32.to_be_bytes().to_vec(),
            token: vec![],
        });
        let events = messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert_eq!(events.len(), 1);
        match &events[0] {
            ReceivedEvent::Message { msg: rx, sender, .. } => {
                assert_eq!(sender, "mailto:alice@example.com");
                assert!(rx.is_audio_message);
                assert_eq!(rx.attachments.len(), 1);
                assert_eq!(rx.attachments[0].name, AUDIO_MESSAGE_FILENAME);
                assert_eq!(rx.attachments[0].mime_type.as_deref(), Some(AUDIO_MESSAGE_MIME));
                assert_eq!(rx.attachments[0].uti_type.as_deref(), Some(AUDIO_MESSAGE_UTI));
            }
            other => panic!("expected ReceivedEvent::Message for audio note, got {other:?}"),
        }
    }

    #[test]
    fn played_receipt_c103_envelope_encode_and_decode_roundtrip() {
        let alice = IdsMessageIdentity::generate().unwrap();
        let bob = IdsMessageIdentity::generate().unwrap();
        let alice_tok = vec![0xAA; 32];
        let bob_tok = vec![0xBB; 32];
        let bob_ipad_tok = vec![0xCC; 32];
        let (_, guid) = random_uuid();
        let uuid_bytes = parse_uuid_bytes(&guid).unwrap();

        let targets = vec![
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![0x01, 0x02],
                identity: alice.public_identity(),
                ngm: None,
                tetra: None,
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
            // Own current device (must be filtered out of dtl)
            DeviceTarget {
                participant: "mailto:bob@example.com".into(),
                push_token: bob_tok.clone(),
                session_token: vec![0x03, 0x04],
                identity: bob.public_identity(),
                ngm: None,
                tetra: None,
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
            // Own secondary device (must remain in dtl for cross-device self-sync)
            DeviceTarget {
                participant: "mailto:bob@example.com".into(),
                push_token: bob_ipad_tok.clone(),
                session_token: vec![0x05, 0x06],
                identity: bob.public_identity(),
                ngm: None,
                tetra: None,
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        ];

        // Out-of-range commands must error.
        assert!(build_receipt_envelope(100, &guid, "mailto:bob@example.com", &bob_tok, &targets, 1).is_err());
        assert!(build_receipt_envelope(105, &guid, "mailto:bob@example.com", &bob_tok, &targets, 1).is_err());

        // Self-only target list returns Ok(None).
        let self_only = &targets[1..2];
        assert!(
            build_receipt_envelope(
                RECEIPT_PLAYED,
                &guid,
                "mailto:bob@example.com",
                &bob_tok,
                self_only,
                77,
            )
            .unwrap()
            .is_none()
        );

        let env = build_receipt_envelope(
            RECEIPT_PLAYED,
            &guid,
            "mailto:bob@example.com",
            &bob_tok,
            &targets,
            4242,
        )
        .unwrap()
        .expect("c=103 envelope built");
        assert!(env.starts_with(b"bplist00"));

        let val: plist::Value = plist::from_bytes(&env).unwrap();
        let d = val.as_dictionary().expect("receipt outer dict");
        assert_eq!(d.get("c").and_then(plist::Value::as_unsigned_integer), Some(103));
        assert_eq!(d.get("U").and_then(plist::Value::as_data), Some(uuid_bytes.as_slice()));
        assert_eq!(
            d.get("sP").and_then(plist::Value::as_string),
            Some("mailto:bob@example.com")
        );
        assert_eq!(d.get("fcn").and_then(plist::Value::as_unsigned_integer), Some(1));
        assert_eq!(d.get("i").and_then(plist::Value::as_unsigned_integer), Some(4242));
        assert_eq!(d.get("v").and_then(plist::Value::as_unsigned_integer), Some(8));
        assert!(d.get("ua").and_then(plist::Value::as_string).is_some());

        let dtl = d.get("dtl").and_then(plist::Value::as_array).expect("dtl array");
        assert_eq!(dtl.len(), 2, "own current push_token must be excluded from dtl");
        assert_eq!(
            dtl[0].as_dictionary().unwrap().get("tP").and_then(plist::Value::as_string),
            Some("mailto:alice@example.com")
        );
        assert_eq!(
            dtl[0].as_dictionary().unwrap().get("t").and_then(plist::Value::as_data),
            Some(alice_tok.as_slice())
        );
        assert_eq!(
            dtl[1].as_dictionary().unwrap().get("tP").and_then(plist::Value::as_string),
            Some("mailto:bob@example.com")
        );
        assert_eq!(
            dtl[1].as_dictionary().unwrap().get("t").and_then(plist::Value::as_data),
            Some(bob_ipad_tok.as_slice())
        );

        // Decode the exact c=103 wire envelope on the receiving peer's Messenger.
        let mut alice_messenger = Messenger::new_for_test(
            Courier::dummy_for_test(alice_tok),
            alice,
            "mailto:alice@example.com".into(),
        );
        let decoded = alice_messenger
            .handle_madrid_payload(&env, None)
            .unwrap()
            .expect("c=103 decoded to ReceivedEvent::Played");
        match decoded {
            ReceivedEvent::Played {
                uuid,
                sender,
                timestamp_ns,
            } => {
                assert_eq!(uuid.as_deref(), Some(guid.as_str()));
                assert_eq!(sender.as_deref(), Some("mailto:bob@example.com"));
                assert_eq!(timestamp_ns, None);
            }
            other => panic!("expected ReceivedEvent::Played, got {other:?}"),
        }

        // Also verify poll_messages_with_signer drains a timestamped incoming c=103 Played receipt.
        let incoming_played = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&uuid_bytes)),
            ("c".into(), BValue::UInt(u64::from(RECEIPT_PLAYED))),
            ("e".into(), BValue::UInt(1_700_000_009_000)),
            ("sP".into(), BValue::str("mailto:bob@example.com")),
        ]));
        alice_messenger.pending_notifications.push_back(ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: incoming_played,
            message_id: 99u32.to_be_bytes().to_vec(),
            token: vec![],
        });
        let events = alice_messenger
            .poll_messages_with_signer(Duration::ZERO, &HashMap::new(), None)
            .unwrap();
        assert_eq!(events.len(), 1);
        match &events[0] {
            ReceivedEvent::Played {
                uuid,
                sender,
                timestamp_ns,
            } => {
                assert_eq!(uuid.as_deref(), Some(guid.as_str()));
                assert_eq!(sender.as_deref(), Some("mailto:bob@example.com"));
                assert_eq!(*timestamp_ns, Some(1_700_000_009_000));
            }
            other => panic!("expected ReceivedEvent::Played from poll, got {other:?}"),
        }
    }

    #[test]
    fn parameterized_id_query_headers_add_sub_service_only_when_needed() {
        let key = RsaPrivateKey::generate(1024).unwrap();
        let signer = IdSigningKey::Rsa {
            key: &key,
            cert_der: b"SERVICE-CERT",
        };
        let push_tok = [0x42u8; 32];

        // Primary service (topic == main_service): NO x-id-sub-service header
        let hdrs_multi: HashMap<String, String> = build_id_query_headers_for_service(
            &signer,
            b"body",
            &push_tok,
            "tel:+14155550100",
            TOPIC_FACETIME_MULTI,
            TOPIC_FACETIME_MULTI,
        )
        .into_iter()
        .collect();
        assert!(!hdrs_multi.contains_key("x-id-sub-service"));
        assert!(hdrs_multi["user-agent"]
            .starts_with("com.apple.private.alloy.facetime.multi-lookup "));

        // Sub-service (topic != main_service): MUST include x-id-sub-service: <topic>
        let hdrs_video: HashMap<String, String> = build_id_query_headers_for_service(
            &signer,
            b"body",
            &push_tok,
            "tel:+14155550100",
            TOPIC_FACETIME_VIDEO,
            crate::ids::FACETIME_ESS_SERVICE,
        )
        .into_iter()
        .collect();
        assert_eq!(
            hdrs_video.get("x-id-sub-service").map(String::as_str),
            Some(TOPIC_FACETIME_VIDEO)
        );
        assert!(hdrs_video["user-agent"].starts_with("com.apple.ess-lookup "));
    }

    #[test]
    fn quickrelay_alloc_envelope_encodes_unencrypted_c200_fields() {
        let peer_id = IdsMessageIdentity::generate().unwrap();
        let peer_target = DeviceTarget {
            participant: "mailto:peer@example.com".into(),
            push_token: vec![0xAA; 32],
            session_token: vec![0x11; 16],
            identity: peer_id.public_identity(),
            ngm: None,
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let own_target = DeviceTarget {
            participant: "mailto:self@example.com".into(),
            push_token: vec![0xBB; 32],
            session_token: vec![0x22; 16],
            identity: peer_id.public_identity(),
            ngm: None,
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let req_uuid = [0x99u8; 16];
        let group_id = "11223344-5566-4777-8888-99AABBCCDDEE";
        let env_bytes = build_quickrelay_alloc_envelope(
            &req_uuid,
            group_id,
            "mailto:self@example.com",
            &[0xBB; 32],
            &[peer_target, own_target],
            2,
        );
        let root = plist::from_bytes::<plist::Value>(&env_bytes)
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(root["c"].as_unsigned_integer(), Some(200));
        assert_eq!(root["U"].as_data(), Some(&req_uuid[..]));
        assert_eq!(root["qr"].as_unsigned_integer(), Some(0));
        assert_eq!(root["qgid"].as_string(), Some(group_id));
        assert_eq!(root["qgmc"].as_unsigned_integer(), Some(2));
        assert_eq!(root["qai"].as_string(), Some(TOPIC_FACETIME_MULTI));
        assert_eq!(root["qat"].as_unsigned_integer(), Some(3));
        assert_eq!(root["qv"].as_unsigned_integer(), Some(25));
        assert_eq!(
            root["qids"].as_data(),
            Some(parse_uuid_bytes(group_id).unwrap().as_slice())
        );
        let dtl = root["dtl"].as_array().unwrap();
        assert_eq!(dtl.len(), 1, "own device push token must be excluded");
        let entry = dtl[0].as_dictionary().unwrap();
        assert_eq!(entry["tP"].as_string(), Some("mailto:peer@example.com"));
        assert_eq!(entry["D"].as_boolean(), Some(false));
        assert!(!entry.contains_key("P"));
        assert!(!entry.contains_key("E"));
    }

    #[test]
    fn facetime_apns_dispatch_emits_join_leave_control_and_quickrelay_events() {
        use crate::facetime::{
            AvMode, ConversationMessage, ConversationMessageType, FTWireMessage, FaceTimeEvent,
            FaceTimeJoinParams, FaceTimeLink,
        };
        use prost::Message as _;

        let alice = IdsMessageIdentity::generate().unwrap();
        let bob = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        let mut messenger = Messenger::new_for_test(
            Courier::dummy_for_test(bob_tok),
            bob,
            "mailto:bob@example.com".into(),
        );
        messenger.set_ngm(bob_ngm.clone());

        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![1, 2, 3],
                identity: alice.public_identity(),
                ngm: Some(NgmDevicePublic {
                    device_public: alice_ngm.device_public_compact(),
                    prekey_public: alice_ngm.prekey_public_compact(),
                    prekey_timestamp_bits: 0,
                    prekey_signature: [0u8; 64],
                    tetra_version: None,
                }),
                tetra: None,
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );

        let group_id = "ABCDEF01-2345-4678-9ABC-DEF012345678";
        let ft_multi_hash = topic_sha1(TOPIC_FACETIME_MULTI);
        let qr_hash = topic_sha1(TOPIC_QUICKRELAY);

        // 1. Incoming c=207 FaceTime Video Ring (encrypted with pair-ec)
        let mut join_params = FaceTimeJoinParams::new(
            group_id,
            vec!["mailto:alice@example.com".into(), "mailto:bob@example.com".into()],
            AvMode::Video,
        );
        join_params.participant_id = Some(42);
        join_params.prekey = Some(vec![0x04; 65]);
        let join_inner = join_params.build_wire_message(true).encode_bplist();
        let join_sealed = seal_ec(
            &alice_ngm,
            &bob_ngm.device_public_compact(),
            &bob_ngm.prekey_public_compact(),
            &join_inner,
            1,
        )
        .unwrap();
        let join_env = write_bplist(&BValue::Dict(vec![
            ("E".into(), BValue::str("pair-ec")),
            ("P".into(), BValue::data(&join_sealed)),
            ("U".into(), BValue::data(&[0x01; 16])),
            ("c".into(), BValue::UInt(207)),
            ("is-initiator-key".into(), BValue::Bool(true)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
            ("tP".into(), BValue::str("mailto:bob@example.com")),
        ]));

        // 2. Incoming c=208 Leave/Cancel (encrypted with Legacy Pair)
        let leave_inner = FTWireMessage::leave(group_id, Some(42)).encode_bplist();
        let leave_sealed =
            pair_encrypt(&alice, &messenger.identity.public_identity(), &leave_inner).unwrap();
        let leave_env = write_bplist(&BValue::Dict(vec![
            ("E".into(), BValue::str("pair")),
            ("P".into(), BValue::data(&leave_sealed)),
            ("U".into(), BValue::data(&[0x02; 16])),
            ("c".into(), BValue::UInt(208)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
            ("tP".into(), BValue::str("mailto:bob@example.com")),
        ]));

        // 3. Incoming c=242 Control (Decline + encrypted LetMeInRequest via pair-ec)
        let link = FaceTimeLink::generate("pseud:LinkDisp1", group_id, 3600).unwrap();
        let lmi_inner_msg = ConversationMessage {
            version: 1,
            r#type: ConversationMessageType::LetMeInRequest as i32,
            nickname: Some("Alice Web".into()),
            ..Default::default()
        };
        let (enc_lmi, _joiner_sk) =
            crate::facetime::encrypt_let_me_in_request(&link.public_key, &lmi_inner_msg).unwrap();
        let ctrl_msg = crate::facetime::wrap_encrypted_control_message(
            ConversationMessageType::LetMeInRequest,
            enc_lmi,
        );
        let ctrl_sealed = seal_ec(
            &alice_ngm,
            &bob_ngm.device_public_compact(),
            &bob_ngm.prekey_public_compact(),
            &ctrl_msg.encode_to_vec(),
            2,
        )
        .unwrap();
        let ctrl_env = write_bplist(&BValue::Dict(vec![
            ("E".into(), BValue::str("pair-ec")),
            ("P".into(), BValue::data(&ctrl_sealed)),
            ("U".into(), BValue::data(&[0x03; 16])),
            ("c".into(), BValue::UInt(242)),
            ("cc".into(), BValue::UInt(13)),
            ("sP".into(), BValue::str("mailto:alice@example.com")),
            ("t".into(), BValue::data(&alice_tok)),
            ("tP".into(), BValue::str("pseud:LinkDisp1")),
        ]));

        // 4. Incoming TOPIC_QUICKRELAY allocation response
        let qr_env = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&[0x04; 16])),
            ("qids".into(), BValue::data(&parse_uuid_bytes(group_id).unwrap())),
            ("qri".into(), BValue::UInt(777)),
            ("qal".into(), BValue::Array(vec![])),
            ("qrip".into(), BValue::data(&[17, 248, 10, 20])),
            ("qrp".into(), BValue::UInt(16393)),
            ("qrst".into(), BValue::data(b"tok")),
            ("qrsk".into(), BValue::data(&[0x33; 20])),
            ("qrsi".into(), BValue::data(b"rid")),
        ]));

        for (idx, (th, payload)) in [
            (ft_multi_hash.clone(), join_env),
            (ft_multi_hash.clone(), leave_env),
            (ft_multi_hash, ctrl_env),
            (qr_hash, qr_env),
        ]
        .into_iter()
        .enumerate()
        {
            messenger.pending_notifications.push_back(ApnsNotification {
                topic_hash: th,
                payload,
                message_id: (idx as u32 + 100).to_be_bytes().to_vec(),
                token: vec![],
            });
        }

        let events = messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .expect("FaceTime burst poll succeeds");
        assert_eq!(events.len(), 4);

        match &events[0] {
            ReceivedEvent::FaceTime(FaceTimeEvent::Join {
                topic,
                wire,
                av_mode,
                is_ring,
                is_initiator,
                meta,
                ..
            }) => {
                assert_eq!(topic, TOPIC_FACETIME_MULTI);
                assert_eq!(wire.group_id, group_id);
                assert_eq!(*av_mode, AvMode::Video);
                assert!(*is_ring);
                assert!(*is_initiator);
                assert_eq!(meta.sender.as_deref(), Some("mailto:alice@example.com"));
                assert_eq!(meta.verified, Some(true));
            }
            other => panic!("expected FaceTime Join, got {other:?}"),
        }

        match &events[1] {
            ReceivedEvent::FaceTime(FaceTimeEvent::Leave { wire, meta, .. }) => {
                assert_eq!(wire.group_id, group_id);
                assert_eq!(wire.join_notification, Some(2));
                assert_eq!(meta.verified, Some(true));
            }
            other => panic!("expected FaceTime Leave, got {other:?}"),
        }

        match &events[2] {
            ReceivedEvent::FaceTime(FaceTimeEvent::Control {
                message,
                control_code,
                meta,
                ..
            }) => {
                assert_eq!(*control_code, Some(13));
                assert_eq!(meta.target_uri.as_deref(), Some("pseud:LinkDisp1"));
                assert_eq!(
                    message.enclosed_encrypted_type,
                    ConversationMessageType::LetMeInRequest as i32
                );
                let dec = link
                    .decrypt_let_me_in_request(message.encrypted_message.as_ref().unwrap())
                    .unwrap();
                assert_eq!(dec.message.nickname.as_deref(), Some("Alice Web"));
            }
            other => panic!("expected FaceTime Control LetMeInRequest, got {other:?}"),
        }

        match &events[3] {
            ReceivedEvent::FaceTime(FaceTimeEvent::QuickRelayAllocation(alloc)) => {
                assert_eq!(alloc.session_uuid, group_id);
                assert_eq!(alloc.participant_id, 777);
                assert_eq!(alloc.relay_port, 16393);
            }
            other => panic!("expected QuickRelayAllocation, got {other:?}"),
        }
    }

    #[test]
    fn reply_tg_normalization_strips_prefixes_and_uppercases() {
        assert_eq!(
            format_reply_tg("abcdef01-2345-4678-9abc-def012345678", None).as_deref(),
            Some("p:0/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("p:0/abcdef01-2345-4678-9abc-def012345678", Some(0)).as_deref(),
            Some("p:0/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("p:2/abcdef01-2345-4678-9abc-def012345678", None).as_deref(),
            Some("p:2/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("bp:abcdef01-2345-4678-9abc-def012345678", Some(1)).as_deref(),
            Some("p:1/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("r:0:abcdef01-2345-4678-9abc-def012345678", None).as_deref(),
            Some("p:0/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("r:abcdef01-2345-4678-9abc-def012345678", Some(0)).as_deref(),
            Some("p:0/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("r:0:0:39:abcdef01-2345-4678-9abc-def012345678", None).as_deref(),
            Some("p:0/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("p:0/bp:r:1/abcdef01", None).as_deref(),
            Some("p:0/ABCDEF01")
        );
        assert_eq!(
            format_reply_tg("r:2:0:39:abcdef01-2345-4678-9abc-def012345678", None).as_deref(),
            Some("p:2/ABCDEF01-2345-4678-9ABC-DEF012345678")
        );
        assert_eq!(
            format_reply_tg("ééé", None).as_deref(),
            Some("p:0/ééé")
        );
        assert_eq!(format_reply_tg("   ", None), None);

        // Verify IMMessage::to_inner_payload writes normalized `tg`.
        let mut msg = IMMessage::new_text(
            "reply body",
            vec!["mailto:peer@example.com".into()],
            "mailto:me@example.com".into(),
        );
        msg.reply_to_guid = Some("p:0/aabbccdd-1122-3344-5566-77889900aabb".into());
        msg.reply_to_part = Some(0);
        let payload = msg.to_inner_payload().unwrap();
        let inflated = gzip_decompress(&payload).unwrap();
        let dict = plist::from_bytes::<plist::Value>(&inflated)
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            dict.get("tg").and_then(plist::Value::as_string),
            Some("p:0/AABBCCDD-1122-3344-5566-77889900AABB")
        );
    }

    #[test]
    fn confirm_5032_multi_protocol_waits_for_all_envelopes_and_preserves_healthy_targets() {
        let guid = "11111111-2222-4333-8444-555555555555";
        let tetra_tok = vec![0xAA; 32];
        let ec_tok = vec![0xBB; 32];
        let envelopes = vec![
            SentEnvelope {
                req_i: 1001,
                tokens: vec![tetra_tok.clone()],
            },
            SentEnvelope {
                req_i: 1002,
                tokens: vec![ec_tok.clone()],
            },
        ];

        // Case 1: First envelope (pair-tetra) returns status=0, second (pair-ec) returns 5032.
        // Tracker must NOT early-exit on the first status=0!
        let mut tracker = Confirm5032Tracker::new(guid, &envelopes);
        assert_eq!(
            tracker.observe(Some(guid), 0, None),
            Confirm5032Action::KeepWaiting,
            "first status=0 out of 2 envelopes must keep waiting"
        );
        assert!(!tracker.needs_retry);
        assert_eq!(
            tracker.observe(Some(guid), 5032, None),
            Confirm5032Action::DoneNeedsRetry,
            "second envelope returning 5032 must trigger retry"
        );
        assert!(tracker.needs_retry);

        // When refreshed query shows only pair-ec device's session_token rotated,
        // select_5032_retry_targets must only retry the stale target (preserving healthy pair-tetra!).
        let peer_id = IdsMessageIdentity::generate().unwrap();
        let t_tetra = DeviceTarget {
            participant: "mailto:peer@example.com".into(),
            push_token: tetra_tok.clone(),
            session_token: vec![1, 1, 1],
            identity: peer_id.public_identity(),
            ngm: None,
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let t_ec_old = DeviceTarget {
            participant: "mailto:peer@example.com".into(),
            push_token: ec_tok.clone(),
            session_token: vec![2, 2, 2],
            identity: peer_id.public_identity(),
            ngm: None,
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let mut t_ec_new = t_ec_old.clone();
        t_ec_new.session_token = vec![9, 9, 9];

        let retry = select_5032_retry_targets(
            &[t_tetra.clone(), t_ec_old.clone()],
            &[t_tetra.clone(), t_ec_new.clone()],
            &tracker,
        );
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].push_token, ec_tok);

        // Case 2: Both envelopes return status=0 -> immediate AllOk once ok_count == 2.
        let mut tracker_ok = Confirm5032Tracker::new(guid, &envelopes);
        assert_eq!(
            tracker_ok.observe(Some(guid), 0, Some(1001)),
            Confirm5032Action::KeepWaiting
        );
        assert_eq!(
            tracker_ok.observe(Some(guid), 0, Some(1002)),
            Confirm5032Action::AllOk
        );
        assert!(!tracker_ok.needs_retry);

        // Case 3: req_i echoed on status=0 lets us exclude healthy tetra even if refreshed tokens match.
        let mut tracker_req_i = Confirm5032Tracker::new(guid, &envelopes);
        assert_eq!(
            tracker_req_i.observe(Some(guid), 0, Some(1001)),
            Confirm5032Action::KeepWaiting
        );
        assert_eq!(
            tracker_req_i.observe(Some(guid), 5032, Some(1002)),
            Confirm5032Action::DoneNeedsRetry
        );
        let retry_by_i = select_5032_retry_targets(
            &[t_tetra.clone(), t_ec_old.clone()],
            &[t_tetra.clone(), t_ec_old.clone()],
            &tracker_req_i,
        );
        assert_eq!(retry_by_i.len(), 1);
        assert_eq!(retry_by_i[0].push_token, ec_tok);

        // Case 4: If stale device disappeared on refresh, confirmed healthy device must NOT be resent or wiped.
        let retry_disappeared = select_5032_retry_targets(
            &[t_tetra.clone(), t_ec_old.clone()],
            &[t_tetra.clone()],
            &tracker_req_i,
        );
        assert!(
            retry_disappeared.is_empty(),
            "healthy confirmed device must not be resent when stale sibling disappears"
        );

        // Case 5: Duplicate status=0 with same req_i must NOT mask sibling's 5032,
        // and UUID-less 5032 with foreign req_i must be treated as Unrelated.
        let mut tracker_dedup = Confirm5032Tracker::new(guid, &envelopes);
        assert_eq!(
            tracker_dedup.observe(Some(guid), 0, Some(1001)),
            Confirm5032Action::KeepWaiting
        );
        assert_eq!(
            tracker_dedup.observe(Some(guid), 0, Some(1001)),
            Confirm5032Action::KeepWaiting,
            "duplicate OK for req_i=1001 must not satisfy count=2"
        );
        assert_eq!(
            tracker_dedup.observe(None, 5032, Some(9999)),
            Confirm5032Action::Unrelated,
            "UUID-less 5032 with foreign req_i must be ignored"
        );
        assert_eq!(
            tracker_dedup.observe(Some(guid), 5032, Some(1002)),
            Confirm5032Action::DoneNeedsRetry
        );
    }

    #[test]
    fn failed_send_does_not_mutate_tetra_session_state() {
        let alice = IdsMessageIdentity::generate().unwrap();
        let bob = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        // dummy_for_test uses an un-handshaked loopback socket whose peer was dropped,
        // so courier.send_message fails with an I/O / TLS error.
        let mut messenger = Messenger::new_for_test(
            Courier::dummy_for_test(alice_tok),
            alice,
            "mailto:alice@example.com".into(),
        );
        messenger.set_ngm(alice_ngm);

        let target = DeviceTarget {
            participant: "mailto:bob@example.com".into(),
            push_token: bob_tok.clone(),
            session_token: vec![1, 2, 3],
            identity: bob.public_identity(),
            ngm: None,
            tetra: Some(bob_bundle),
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let msg = IMMessage::new_text(
            "hello",
            vec!["mailto:bob@example.com".into()],
            "mailto:alice@example.com".into(),
        );

        let res = messenger.send_message_to_devices(&msg, &[target]);
        assert!(res.is_err(), "un-handshaked dummy courier send must fail");
        assert!(
            !messenger.tetra_sessions.contains_key(&bob_tok),
            "failed courier send must NOT commit or advance Tetra session state"
        );
    }

    #[test]
    fn c120_error_event_exposes_sender_and_sender_token_and_evicts_tetra_session() {
        let alice = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        let mut messenger = Messenger::new_for_test(
            Courier::dummy_for_test(alice_tok.clone()),
            alice,
            "mailto:alice@example.com".into(),
        );
        messenger.set_ngm(alice_ngm.clone());

        // Seed a Tetra session for bob_tok so we can prove c=120 evicts it.
        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: alice_tok,
            sender_id_pub: alice_ngm.device_public_compact().to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: bob_tok.clone(),
            receiver_id_pub: bob_pub.to_vec(),
        };
        let st = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
        let prekey_hash = crate::tetra::registration_hash(
            &bob_bundle.ecdh_pre,
            &bob_bundle.kem_pre,
            &bob_bundle.prekey_sig,
        )
        .unwrap();
        messenger.tetra_sessions.insert(
            bob_tok.clone(),
            TetraSessionStore::new(SessionEntry {
                prekey_hash,
                state: st,
            }),
        );

        let err_guid = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
        let env = write_bplist(&BValue::Dict(vec![
            ("c".into(), BValue::UInt(120)),
            ("fR".into(), BValue::UInt(200)),
            ("fRM".into(), BValue::str("TetraAKE-0 missingRegisteredKeysHash")),
            ("fU".into(), BValue::data(&parse_uuid_bytes(err_guid).unwrap())),
            ("sP".into(), BValue::str("mailto:bob@example.com")),
            ("t".into(), BValue::data(&bob_tok)),
        ]));
        messenger.pending_notifications.push_back(ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: env,
            message_id: vec![0, 0, 0, 1],
            token: vec![],
        });

        let events = messenger
            .poll_messages_with_signer(Duration::ZERO, &HashMap::new(), None)
            .unwrap();
        assert_eq!(events.len(), 1);
        match &events[0] {
            ReceivedEvent::Error {
                for_uuid,
                status,
                error,
                sender,
                sender_token,
            } => {
                assert_eq!(for_uuid.as_deref(), Some(err_guid));
                assert_eq!(*status, Some(200));
                assert_eq!(
                    error.as_deref(),
                    Some("TetraAKE-0 missingRegisteredKeysHash")
                );
                assert_eq!(sender.as_deref(), Some("mailto:bob@example.com"));
                assert_eq!(sender_token.as_deref(), Some(bob_tok.as_slice()));
            }
            other => panic!("expected ReceivedEvent::Error, got {other:?}"),
        }
        assert!(
            !messenger.tetra_sessions.contains_key(&bob_tok),
            "c=120 Tetra error must evict cached Tetra session for sender_token"
        );
    }

    #[test]
    fn incoming_tetra_non_initiation_desync_evicts_and_sends_rate_limited_c120_nack() {
        let alice_id = IdsMessageIdentity::generate().unwrap();
        let bob_id = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let alice_pub = alice_ngm.device_public_compact();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_bundle = crate::tetra::bundle_for(&alice_ngm, &alice_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];
        let alice_session_tok = vec![0x55; 16];

        // Alice establishes a PQ3 session with Bob and produces:
        //  - msg1 (initiation, 1568B kem_encap + used_registered_keys)
        //  - msg2 (continuation, used_registered_keys = None)
        //  - Bob replies -> Alice produces msg3 (ratchet with 1088B ML-KEM-768 kem_encap, used_registered_keys = None)
        let alice_to_bob_ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: alice_tok.clone(),
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: bob_tok.clone(),
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mut alice_state =
            TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &alice_to_bob_ids).unwrap();
        let inner1 = write_bplist(&BValue::Dict(vec![
            ("t".into(), BValue::str("msg 1 init")),
            ("r".into(), BValue::str("11111111-1111-4111-8111-111111111111")),
            ("p".into(), BValue::Array(vec![
                BValue::str("mailto:bob@example.com"),
                BValue::str("mailto:alice@example.com"),
            ])),
            ("v".into(), BValue::str("1")),
        ]));
        let out1 = alice_state
            .seal_message_with_aad(&alice_ngm, &inner1, TOPIC_MADRID.as_bytes())
            .unwrap();
        // Bob receives msg1, replies so Alice ratchets with a 1088-byte KEM-768 encap on msg2.
        let mut temp_bob = TetraSessionState::from_receiver_wire(
            &bob_ngm,
            out1.wire(),
            &alice_to_bob_ids,
            &alice_pub,
        )
        .unwrap();
        assert_eq!(
            temp_bob.open_message_with_aad(&out1, TOPIC_MADRID.as_bytes()).unwrap(),
            inner1
        );
        let reply_out = temp_bob
            .seal_message_with_aad(&bob_ngm, b"reply", TOPIC_MADRID.as_bytes())
            .unwrap();
        assert_eq!(
            alice_state.open_message_with_aad(&reply_out, TOPIC_MADRID.as_bytes()).unwrap(),
            b"reply"
        );
        let inner2 = write_bplist(&BValue::Dict(vec![
            ("t".into(), BValue::str("msg 2 continuation")),
            ("r".into(), BValue::str("22222222-2222-4222-8222-222222222222")),
            ("p".into(), BValue::Array(vec![
                BValue::str("mailto:bob@example.com"),
                BValue::str("mailto:alice@example.com"),
            ])),
            ("v".into(), BValue::str("1")),
        ]));
        let out2 = alice_state
            .seal_message_with_aad(&alice_ngm, &inner2, TOPIC_MADRID.as_bytes())
            .unwrap();
        assert!(out2.wire().used_registered_keys.is_none());
        let p2 = out2.encode_outer();

        // Bob has a fresh Messenger with NO persisted Tetra session (simulating state loss).
        let mut bob_messenger = Messenger::new_for_test(
            Courier::dummy_capturing_for_test(bob_tok.clone()),
            bob_id,
            "mailto:bob@example.com".into(),
        );
        bob_messenger.set_ngm(bob_ngm.clone());
        let alice_target = DeviceTarget {
            participant: "mailto:alice@example.com".into(),
            push_token: alice_tok.clone(),
            session_token: alice_session_tok.clone(),
            identity: alice_id.public_identity(),
            ngm: None,
            tetra: Some(alice_bundle),
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let mut known = HashMap::new();
        known.insert(alice_tok.clone(), alice_target);

        let msg2_guid = "22222222-2222-4222-8222-222222222222";
        let make_c100_notif = |guid: &str, payload: &[u8], sender_tok: &[u8]| ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: write_bplist(&BValue::Dict(vec![
                ("c".into(), BValue::UInt(100)),
                ("E".into(), BValue::str("pair-tetra")),
                ("P".into(), BValue::data(payload)),
                ("U".into(), BValue::data(&parse_uuid_bytes(guid).unwrap())),
                ("sP".into(), BValue::str("mailto:alice@example.com")),
                ("tP".into(), BValue::str("mailto:bob@example.com")),
                ("t".into(), BValue::data(sender_tok)),
            ])),
            message_id: vec![0, 0, 0, 2],
            token: vec![],
        };

        // 1. First undecryptable non-initiation packet -> DecodeError (no PII, no "kem ct length")
        //    AND exactly 1 outbound c=120 NACK targeting Alice's device.
        bob_messenger
            .pending_notifications
            .push_back(make_c100_notif(msg2_guid, &p2, &alice_tok));
        let evs1 = bob_messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert_eq!(evs1.len(), 1);
        match &evs1[0] {
            ReceivedEvent::DecodeError { command, error, .. } => {
                assert_eq!(*command, 100);
                assert!(error.contains("Tetra ratchet desync"), "unexpected error: {error}");
                assert!(!error.contains("kem ct length"), "must not leak raw slice error: {error}");
                assert!(!error.contains("alice@example.com"), "DecodeError must not leak handles");
            }
            other => panic!("expected DecodeError, got {other:?}"),
        }
        let sent1 = bob_messenger.courier.take_captured_messages();
        assert_eq!(sent1.len(), 1, "must emit exactly one c=120 NACK");
        assert_eq!(sent1[0].0, TOPIC_MADRID);
        let nack_val: plist::Value = plist::from_bytes(&sent1[0].1).unwrap();
        let nack_dict = nack_val.as_dictionary().unwrap();
        assert_eq!(nack_dict.get("c").and_then(plist::Value::as_signed_integer), Some(120));
        assert_eq!(nack_dict.get("fR").and_then(plist::Value::as_signed_integer), Some(200));
        assert!(
            nack_dict
                .get("fRM")
                .and_then(plist::Value::as_string)
                .is_some_and(|s| s.contains("Tetra"))
        );
        assert_eq!(
            nack_dict.get("fU").and_then(plist::Value::as_data).map(uuid_string).as_deref(),
            Some(msg2_guid)
        );
        assert_eq!(
            nack_dict.get("sP").and_then(plist::Value::as_string),
            Some("mailto:bob@example.com")
        );
        let dtl = nack_dict.get("dtl").and_then(plist::Value::as_array).unwrap();
        assert_eq!(dtl.len(), 1);
        let target = dtl[0].as_dictionary().unwrap();
        assert_eq!(target.get("t").and_then(plist::Value::as_data), Some(alice_tok.as_slice()));
        assert_eq!(target.get("sT").and_then(plist::Value::as_data), Some(alice_session_tok.as_slice()));
        assert_eq!(target.get("tP").and_then(plist::Value::as_string), Some("mailto:alice@example.com"));

        // 2. Duplicate UUID AND a new UUID within cooldown -> 0 additional c=120 NACKs sent.
        bob_messenger
            .pending_notifications
            .push_back(make_c100_notif(msg2_guid, &p2, &alice_tok));
        bob_messenger.pending_notifications.push_back(make_c100_notif(
            "33333333-3333-4333-8333-333333333333",
            &p2,
            &alice_tok,
        ));
        let evs2 = bob_messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert_eq!(evs2.len(), 2);
        assert!(
            bob_messenger.courier.take_captured_messages().is_empty(),
            "rate limiter must suppress duplicate UUID and per-peer cooldown bursts"
        );

        // 3. Incoming c=120 error NEVER triggers a c=120 reply (no loop!).
        let c120_in = ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: write_bplist(&BValue::Dict(vec![
                ("c".into(), BValue::UInt(120)),
                ("fR".into(), BValue::UInt(200)),
                ("fRM".into(), BValue::str("TetraAKE-0 missingRegisteredKeysHash")),
                ("fU".into(), BValue::data(&parse_uuid_bytes(msg2_guid).unwrap())),
                ("sP".into(), BValue::str("mailto:alice@example.com")),
                ("t".into(), BValue::data(&alice_tok)),
            ])),
            message_id: vec![0, 0, 0, 3],
            token: vec![],
        };
        bob_messenger.pending_notifications.push_back(c120_in);
        let evs3 = bob_messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert_eq!(evs3.len(), 1);
        assert!(matches!(evs3[0], ReceivedEvent::Error { .. }));
        assert!(
            bob_messenger.courier.take_captured_messages().is_empty(),
            "c=120 must never reply with c=120"
        );

        // 4. Self-token guard: build_tetra_decryption_error_envelope returns Ok(None) for self token.
        assert!(
            build_tetra_decryption_error_envelope(
                msg2_guid,
                "TetraAKE-0 missingRegisteredKeysHash",
                "mailto:bob@example.com",
                &bob_tok,
                "mailto:bob@example.com",
                &bob_tok,
                &[],
                42,
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn duplicate_apns_delivery_does_not_evict_healthy_tetra_session_or_send_c120() {
        let alice_id = IdsMessageIdentity::generate().unwrap();
        let bob_id = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let alice_pub = alice_ngm.device_public_compact();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_bundle = crate::tetra::bundle_for(&alice_ngm, &alice_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: alice_tok.clone(),
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: bob_tok.clone(),
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mut alice_state = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
        let make_inner = |guid: &str, text: &str| {
            write_bplist(&BValue::Dict(vec![
                ("t".into(), BValue::str(text)),
                ("r".into(), BValue::str(guid)),
                ("p".into(), BValue::Array(vec![
                    BValue::str("mailto:bob@example.com"),
                    BValue::str("mailto:alice@example.com"),
                ])),
                ("v".into(), BValue::str("1")),
            ]))
        };
        let g1 = "11111111-1111-4111-8111-111111111111";
        let g2 = "22222222-2222-4222-8222-222222222222";
        let g3 = "33333333-3333-4333-8333-333333333333";
        let out1 = alice_state
            .seal_message_with_aad(&alice_ngm, &make_inner(g1, "first"), TOPIC_MADRID.as_bytes())
            .unwrap()
            .encode_outer();
        let out2 = alice_state
            .seal_message_with_aad(&alice_ngm, &make_inner(g2, "second"), TOPIC_MADRID.as_bytes())
            .unwrap()
            .encode_outer();
        let out3 = alice_state
            .seal_message_with_aad(&alice_ngm, &make_inner(g3, "third"), TOPIC_MADRID.as_bytes())
            .unwrap()
            .encode_outer();

        let mut bob_messenger = Messenger::new_for_test(
            Courier::dummy_capturing_for_test(bob_tok.clone()),
            bob_id,
            "mailto:bob@example.com".into(),
        );
        bob_messenger.set_ngm(bob_ngm);
        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![0x44; 16],
                identity: alice_id.public_identity(),
                ngm: None,
                tetra: Some(alice_bundle),
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );
        let mk = |guid: &str, p: &[u8]| ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: write_bplist(&BValue::Dict(vec![
                ("c".into(), BValue::UInt(100)),
                ("E".into(), BValue::str("pair-tetra")),
                ("P".into(), BValue::data(p)),
                ("U".into(), BValue::data(&parse_uuid_bytes(guid).unwrap())),
                ("sP".into(), BValue::str("mailto:alice@example.com")),
                ("tP".into(), BValue::str("mailto:bob@example.com")),
                ("t".into(), BValue::data(&alice_tok)),
            ])),
            message_id: vec![0, 0, 0, 9],
            token: vec![],
        };

        // Deliver msg1 and msg2 -> both decrypt cleanly.
        bob_messenger.pending_notifications.push_back(mk(g1, &out1));
        bob_messenger.pending_notifications.push_back(mk(g2, &out2));
        let evs = bob_messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert_eq!(evs.len(), 2);
        assert!(matches!(&evs[0], ReceivedEvent::Message { msg, .. } if msg.text == "first"));
        assert!(matches!(&evs[1], ReceivedEvent::Message { msg, .. } if msg.text == "second"));

        // Redeliver msg2 (duplicate APNs packet, key already consumed):
        // must NOT evict the session and must NOT send c=120!
        bob_messenger.pending_notifications.push_back(mk(g2, &out2));
        let dup_evs = bob_messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert_eq!(dup_evs.len(), 1);
        assert!(matches!(&dup_evs[0], ReceivedEvent::DecodeError { error, .. } if error.contains("duplicate Tetra message")));
        assert!(bob_messenger.tetra_sessions.contains_key(&alice_tok));
        assert!(bob_messenger.courier.take_captured_messages().is_empty());

        // Subsequent msg3 on the same session STILL decrypts cleanly!
        bob_messenger.pending_notifications.push_back(mk(g3, &out3));
        let evs3 = bob_messenger
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert_eq!(evs3.len(), 1);
        assert!(matches!(&evs3[0], ReceivedEvent::Message { msg, .. } if msg.text == "third"));
    }

    #[test]
    fn tetra_session_dump_and_load_survives_continuation_and_kem768_ratchet() {
        let alice_id = IdsMessageIdentity::generate().unwrap();
        let bob_id = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let alice_pub = alice_ngm.device_public_compact();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_bundle = crate::tetra::bundle_for(&alice_ngm, &alice_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: alice_tok.clone(),
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: bob_tok.clone(),
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mut alice_state = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
        let mk_inner = |guid: &str, text: &str| {
            write_bplist(&BValue::Dict(vec![
                ("t".into(), BValue::str(text)),
                ("r".into(), BValue::str(guid)),
                ("p".into(), BValue::Array(vec![
                    BValue::str("mailto:bob@example.com"),
                    BValue::str("mailto:alice@example.com"),
                ])),
                ("v".into(), BValue::str("1")),
            ]))
        };
        let mk_notif = |guid: &str, p: &[u8]| ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: write_bplist(&BValue::Dict(vec![
                ("c".into(), BValue::UInt(100)),
                ("E".into(), BValue::str("pair-tetra")),
                ("P".into(), BValue::data(p)),
                ("U".into(), BValue::data(&parse_uuid_bytes(guid).unwrap())),
                ("sP".into(), BValue::str("mailto:alice@example.com")),
                ("tP".into(), BValue::str("mailto:bob@example.com")),
                ("t".into(), BValue::data(&alice_tok)),
            ])),
            message_id: vec![0, 0, 0, 1],
            token: vec![],
        };
        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![0x44; 16],
                identity: alice_id.public_identity(),
                ngm: None,
                tetra: Some(alice_bundle),
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );

        // Daemon receives msg1 (initiation), dumps sessions, and drops Messenger.
        let g1 = "11111111-1111-4111-8111-111111111111";
        let out1 = alice_state
            .seal_message_with_aad(&alice_ngm, &mk_inner(g1, "hello init"), TOPIC_MADRID.as_bytes())
            .unwrap()
            .encode_outer();
        let mut bob_daemon = Messenger::new_for_test(
            Courier::dummy_capturing_for_test(bob_tok.clone()),
            bob_id.clone(),
            "mailto:bob@example.com".into(),
        );
        bob_daemon.set_ngm(bob_ngm.clone());
        bob_daemon.pending_notifications.push_back(mk_notif(g1, &out1));
        let evs1 = bob_daemon
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert!(matches!(&evs1[0], ReceivedEvent::Message { msg, .. } if msg.text == "hello init"));
        let dumped = bob_daemon.dump_tetra_sessions().unwrap();
        drop(bob_daemon);

        // GUI loads dumped sessions and receives msg2 (continuation, no registered keys) cleanly.
        let g2 = "22222222-2222-4222-8222-222222222222";
        let out2_obj = alice_state
            .seal_message_with_aad(&alice_ngm, &mk_inner(g2, "hello cont"), TOPIC_MADRID.as_bytes())
            .unwrap();
        let out2 = out2_obj.encode_outer();
        let mut bob_gui = Messenger::new_for_test(
            Courier::dummy_capturing_for_test(bob_tok.clone()),
            bob_id.clone(),
            "mailto:bob@example.com".into(),
        );
        bob_gui.set_ngm(bob_ngm.clone());
        bob_gui.load_tetra_sessions(&dumped).unwrap();
        bob_gui.pending_notifications.push_back(mk_notif(g2, &out2));
        let evs2 = bob_gui
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert!(matches!(&evs2[0], ReceivedEvent::Message { msg, .. } if msg.text == "hello cont"));

        // Bob replies on GUI (generating ML-KEM-768 keypair), dumps state, hands off back to daemon.
        let bob_reply = bob_gui
            .tetra_sessions
            .get_mut(&alice_tok)
            .unwrap()
            .default_session_mut()
            .state
            .seal_message_with_aad(&bob_ngm, b"gui reply", TOPIC_MADRID.as_bytes())
            .unwrap();
        let dumped2 = bob_gui.dump_tetra_sessions().unwrap();
        drop(bob_gui);

        // Alice opens Bob's reply and sends msg3 with a 1088-byte ML-KEM-768 encapsulation.
        assert_eq!(
            alice_state.open_message_with_aad(&bob_reply, TOPIC_MADRID.as_bytes()).unwrap(),
            b"gui reply"
        );
        let g3 = "33333333-3333-4333-8333-333333333333";
        let out3_obj = alice_state
            .seal_message_with_aad(&alice_ngm, &mk_inner(g3, "hello kem768"), TOPIC_MADRID.as_bytes())
            .unwrap();
        assert!(out3_obj.wire().used_registered_keys.is_none());
        assert_eq!(out3_obj.wire().kem_encap.as_deref().map(<[u8]>::len), Some(1088));
        let out3 = out3_obj.encode_outer();

        // Resumed daemon loads dumped2 and decrypts the 1088-byte KEM-768 ratchet message cleanly!
        let mut bob_daemon2 = Messenger::new_for_test(
            Courier::dummy_capturing_for_test(bob_tok),
            bob_id,
            "mailto:bob@example.com".into(),
        );
        bob_daemon2.set_ngm(bob_ngm);
        bob_daemon2.load_tetra_sessions(&dumped2).unwrap();
        bob_daemon2.pending_notifications.push_back(mk_notif(g3, &out3));
        let evs3 = bob_daemon2
            .poll_messages_with_signer(Duration::ZERO, &known, None)
            .unwrap();
        assert!(matches!(&evs3[0], ReceivedEvent::Message { msg, .. } if msg.text == "hello kem768"));
        assert!(bob_daemon2.courier.take_captured_messages().is_empty());
    }

    #[test]
    fn duplicate_replay_with_nonempty_others_preserves_session_and_skips_c120() {
        let alice_id = IdsMessageIdentity::generate().unwrap();
        let bob_id = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let alice_pub = alice_ngm.device_public_compact();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_bundle = crate::tetra::bundle_for(&alice_ngm, &alice_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: alice_tok.clone(),
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: bob_tok.clone(),
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mk_inner = |guid: &str, text: &str| {
            write_bplist(&BValue::Dict(vec![
                ("t".into(), BValue::str(text)),
                ("r".into(), BValue::str(guid)),
                ("p".into(), BValue::Array(vec![
                    BValue::str("mailto:bob@example.com"),
                    BValue::str("mailto:alice@example.com"),
                ])),
                ("v".into(), BValue::str("1")),
            ]))
        };
        let mk_notif = |guid: &str, p: &[u8]| ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: write_bplist(&BValue::Dict(vec![
                ("c".into(), BValue::UInt(100)),
                ("E".into(), BValue::str("pair-tetra")),
                ("P".into(), BValue::data(p)),
                ("U".into(), BValue::data(&parse_uuid_bytes(guid).unwrap())),
                ("sP".into(), BValue::str("mailto:alice@example.com")),
                ("tP".into(), BValue::str("mailto:bob@example.com")),
                ("t".into(), BValue::data(&alice_tok)),
            ])),
            message_id: vec![0, 0, 0, 1],
            token: vec![],
        };
        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![0x44; 16],
                identity: alice_id.public_identity(),
                ngm: None,
                tetra: Some(alice_bundle),
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );

        let mut bob_messenger = Messenger::new_for_test(
            Courier::dummy_capturing_for_test(bob_tok),
            bob_id,
            "mailto:bob@example.com".into(),
        );
        bob_messenger.set_ngm(bob_ngm.clone());

        // Establish S1, then re-initiate S2 so `store.others` is non-empty!
        let mut s1 = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
        let g1 = "11111111-1111-4111-8111-111111111111";
        let s1_m1 = s1
            .seal_message_with_aad(&alice_ngm, &mk_inner(g1, "s1 init"), TOPIC_MADRID.as_bytes())
            .unwrap()
            .encode_outer();
        bob_messenger.pending_notifications.push_back(mk_notif(g1, &s1_m1));
        assert_eq!(bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap().len(), 1);

        let mut s2 = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
        let g2 = "22222222-2222-4222-8222-222222222222";
        let s2_m1 = s2
            .seal_message_with_aad(&alice_ngm, &mk_inner(g2, "s2 init"), TOPIC_MADRID.as_bytes())
            .unwrap()
            .encode_outer();
        bob_messenger.pending_notifications.push_back(mk_notif(g2, &s2_m1));
        assert_eq!(bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap().len(), 1);
        assert!(
            !bob_messenger.tetra_sessions[&alice_tok].other_sessions().is_empty(),
            "store.others must be non-empty"
        );

        // Bob replies on S2 so Alice sends a non-initiation continuation (prekey_hash = None).
        let bob_reply = bob_messenger
            .tetra_sessions
            .get_mut(&alice_tok)
            .unwrap()
            .default_session_mut()
            .state
            .seal_message_with_aad(&bob_ngm, b"ack s2", TOPIC_MADRID.as_bytes())
            .unwrap();
        assert_eq!(s2.open_message_with_aad(&bob_reply, TOPIC_MADRID.as_bytes()).unwrap(), b"ack s2");

        let g3 = "33333333-3333-4333-8333-333333333333";
        let s2_cont = s2
            .seal_message_with_aad(&alice_ngm, &mk_inner(g3, "s2 cont 1"), TOPIC_MADRID.as_bytes())
            .unwrap();
        assert!(s2_cont.wire().used_registered_keys.is_none());
        let s2_cont_bytes = s2_cont.encode_outer();

        // First delivery decrypts cleanly.
        bob_messenger.pending_notifications.push_back(mk_notif(g3, &s2_cont_bytes));
        let evs = bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap();
        assert!(matches!(&evs[0], ReceivedEvent::Message { msg, .. } if msg.text == "s2 cont 1"));

        // Redelivering the same continuation while `others` is non-empty MUST return
        // duplicate error, keep S2 intact, and emit ZERO c=120 NACKs.
        bob_messenger.pending_notifications.push_back(mk_notif(g3, &s2_cont_bytes));
        let dup = bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap();
        assert!(matches!(&dup[0], ReceivedEvent::DecodeError { error, .. } if error.contains("duplicate Tetra message")));
        assert!(bob_messenger.tetra_sessions.contains_key(&alice_tok));
        assert!(bob_messenger.courier.take_captured_messages().is_empty());

        // Next continuation on S2 STILL decrypts cleanly!
        let g4 = "44444444-4444-4444-8444-444444444444";
        let s2_cont2 = s2
            .seal_message_with_aad(&alice_ngm, &mk_inner(g4, "s2 cont 2"), TOPIC_MADRID.as_bytes())
            .unwrap()
            .encode_outer();
        bob_messenger.pending_notifications.push_back(mk_notif(g4, &s2_cont2));
        let evs4 = bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap();
        assert!(matches!(&evs4[0], ReceivedEvent::Message { msg, .. } if msg.text == "s2 cont 2"));
    }

    #[test]
    fn late_stale_session_packet_during_cooldown_does_not_evict_fresh_session() {
        let alice_id = IdsMessageIdentity::generate().unwrap();
        let bob_id = IdsMessageIdentity::generate().unwrap();
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let alice_pub = alice_ngm.device_public_compact();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_bundle = crate::tetra::bundle_for(&alice_ngm, &alice_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: alice_tok.clone(),
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"tel:+14155550199".to_vec(),
            receiver_push_token: bob_tok.clone(),
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mk_inner = |guid: &str, text: &str| {
            write_bplist(&BValue::Dict(vec![
                ("t".into(), BValue::str(text)),
                ("r".into(), BValue::str(guid)),
                ("p".into(), BValue::Array(vec![
                    BValue::str("tel:+14155550199"),
                    BValue::str("mailto:alice@example.com"),
                ])),
                ("v".into(), BValue::str("1")),
            ]))
        };
        let mk_notif = |guid: &str, p: &[u8]| ApnsNotification {
            topic_hash: topic_sha1(TOPIC_MADRID),
            payload: write_bplist(&BValue::Dict(vec![
                ("c".into(), BValue::UInt(100)),
                ("E".into(), BValue::str("pair-tetra")),
                ("P".into(), BValue::data(p)),
                ("U".into(), BValue::data(&parse_uuid_bytes(guid).unwrap())),
                ("sP".into(), BValue::str("mailto:alice@example.com")),
                ("tP".into(), BValue::str("tel:+14155550199")),
                ("t".into(), BValue::data(&alice_tok)),
            ])),
            message_id: vec![0, 0, 0, 1],
            token: vec![],
        };
        let mut known = HashMap::new();
        known.insert(
            alice_tok.clone(),
            DeviceTarget {
                participant: "mailto:alice@example.com".into(),
                push_token: alice_tok.clone(),
                session_token: vec![0x44; 16],
                identity: alice_id.public_identity(),
                ngm: None,
                tetra: Some(alice_bundle),
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            },
        );

        // Produce two non-initiation S1 packets on a session Bob no longer has.
        let mut s1 = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
        let s1_init = s1.seal_message_with_aad(&alice_ngm, b"s1-0", TOPIC_MADRID.as_bytes()).unwrap();
        let mut tmp_bob = TetraSessionState::from_receiver_wire(&bob_ngm, s1_init.wire(), &ids, &alice_pub).unwrap();
        let _ = tmp_bob.open_message_with_aad(&s1_init, TOPIC_MADRID.as_bytes()).unwrap();
        let tmp_reply = tmp_bob.seal_message_with_aad(&bob_ngm, b"r", TOPIC_MADRID.as_bytes()).unwrap();
        let _ = s1.open_message_with_aad(&tmp_reply, TOPIC_MADRID.as_bytes()).unwrap();
        let g_s1_a = "11111111-1111-4111-8111-111111111111";
        let g_s1_b = "22222222-2222-4222-8222-222222222222";
        let s1_a = s1.seal_message_with_aad(&alice_ngm, &mk_inner(g_s1_a, "old a"), TOPIC_MADRID.as_bytes()).unwrap().encode_outer();
        let s1_b = s1.seal_message_with_aad(&alice_ngm, &mk_inner(g_s1_b, "old b"), TOPIC_MADRID.as_bytes()).unwrap().encode_outer();

        // Bob's primary handle is mailto:, but Alice addressed his tel: alias!
        let mut bob_messenger = Messenger::new_for_test(
            Courier::dummy_capturing_for_test(bob_tok),
            bob_id,
            "mailto:bob@example.com".into(),
        );
        bob_messenger.set_ngm(bob_ngm.clone());

        // 1. First old S1 packet triggers c=120 NACK with sP = incoming tP alias (`tel:+14155550199`).
        bob_messenger.pending_notifications.push_back(mk_notif(g_s1_a, &s1_a));
        let _ = bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap();
        let nacks = bob_messenger.courier.take_captured_messages();
        assert_eq!(nacks.len(), 1);
        let nack_dict = plist::from_bytes::<plist::Value>(&nacks[0].1).unwrap();
        assert_eq!(
            nack_dict.as_dictionary().unwrap().get("sP").and_then(plist::Value::as_string),
            Some("tel:+14155550199"),
            "c=120 NACK must echo the addressed local alias (tP) as sP"
        );

        // 2. Peer re-initiates S2 -> Bob establishes S2 and replies so S2 enters continuation mode.
        let mut s2 = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
        let g_s2_init = "33333333-3333-4333-8333-333333333333";
        let s2_init = s2.seal_message_with_aad(&alice_ngm, &mk_inner(g_s2_init, "fresh s2"), TOPIC_MADRID.as_bytes()).unwrap().encode_outer();
        bob_messenger.pending_notifications.push_back(mk_notif(g_s2_init, &s2_init));
        let ev_init = bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap();
        assert!(matches!(&ev_init[0], ReceivedEvent::Message { msg, .. } if msg.text == "fresh s2"));

        let bob_s2_reply = bob_messenger
            .tetra_sessions
            .get_mut(&alice_tok)
            .unwrap()
            .default_session_mut()
            .state
            .seal_message_with_aad(&bob_ngm, b"s2 reply", TOPIC_MADRID.as_bytes())
            .unwrap();
        assert_eq!(s2.open_message_with_aad(&bob_s2_reply, TOPIC_MADRID.as_bytes()).unwrap(), b"s2 reply");

        // 3. Delayed old S1 packet arrives within 30s cooldown -> NACK suppressed AND S2 MUST survive!
        bob_messenger.pending_notifications.push_back(mk_notif(g_s1_b, &s1_b));
        let ev_late = bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap();
        assert!(matches!(&ev_late[0], ReceivedEvent::DecodeError { .. }));
        assert!(bob_messenger.courier.take_captured_messages().is_empty());
        assert!(bob_messenger.tetra_sessions.contains_key(&alice_tok), "late S1 packet during cooldown must not evict S2");

        // 4. Subsequent S2 continuation MUST still decrypt cleanly!
        let g_s2_cont = "44444444-4444-4444-8444-444444444444";
        let s2_cont = s2.seal_message_with_aad(&alice_ngm, &mk_inner(g_s2_cont, "s2 alive"), TOPIC_MADRID.as_bytes()).unwrap().encode_outer();
        bob_messenger.pending_notifications.push_back(mk_notif(g_s2_cont, &s2_cont));
        let ev_cont = bob_messenger.poll_messages_with_signer(Duration::ZERO, &known, None).unwrap();
        assert!(matches!(&ev_cont[0], ReceivedEvent::Message { msg, .. } if msg.text == "s2 alive"));

        // 5. Verify Debug on TetraRatchetDesync redacts peer URI and push token.
        let err = IMessageError::TetraRatchetDesync {
            reason: "test".into(),
            peer_token: vec![0xDE; 32],
            peer_uri: Some("mailto:secret@example.com".into()),
            session_token: vec![0xAD; 16],
        };
        let dbg = format!("{err:?}");
        assert!(!dbg.contains("secret@example.com"));
        assert!(!dbg.contains("222"));
    }
}
