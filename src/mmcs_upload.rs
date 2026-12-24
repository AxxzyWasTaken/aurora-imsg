//! Apple MMCS (`MMCS.framework` / `IMTransferAgent`) attachment preparation,
//! V1/V2 chunked upload, APNs `c=150`/`c=151` token exchange, and image
//! dimension parsing (PNG, JPEG, GIF, HEIC/ISOBMFF).
//!
//! # V1 Chunk & File Signatures (`MMCS_CHUNK_SIZE = 5 MiB`)
//!
//! ```text
//! ciphertext = AES-256-CTR(key = decryption_key, iv = [0u8; 16], plaintext)
//! file_sig   = 0x81 || SHA1("com.apple.XattrObjectSalt\0com.apple.DataObjectSalt\0" || ciphertext)
//! d          = SHA256(chunk)
//! chunk_sig  = 0x01 || SHA256(d)[0..20]
//! chunk_key  = 0x01 || (d[0..16] XOR d[16..32])
//! ```

use crate::apns::Courier;
use crate::error::{IMessageError, Result};
use crate::mmcs::{
    aes256_ctr_crypt, build_container_url, encrypt_v2_chunk, encrypt_v2_manifest, random_uuid_v4,
    read_bounded, validate_apple_mmcs_url, validate_path_segment, MAX_MMCS_META_BYTES,
};
use crate::mmcs_proto;
use prost::Message;
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Fixed MMCS chunk size: 5 MiB (`5 * 1024 * 1024` bytes).
pub const MMCS_CHUNK_SIZE: usize = 5 * 1024 * 1024;

/// Dual-salt 51-byte prefix hashed before ciphertext for MMCS V1 `file_sig`.
pub const FILE_SIG_SALTS: &[u8] = b"com.apple.XattrObjectSalt\0com.apple.DataObjectSalt\0";

/// APNs topic for iMessage MMCS token requests (`c=150`, `c=151`).
const TOPIC_MADRID: &str = "com.apple.madrid";

/// Default timeout waiting for an APNs courier `c=150` / `c=151` token reply.
const TOKEN_REPLY_TIMEOUT: Duration = Duration::from_secs(20);

/// HTTP header configuration for `IMTransferAgent` / MMCS requests.
#[derive(Clone, Debug)]
pub struct MmcsConfig {
    pub mme_client_info: String,
    pub user_agent: String,
    pub mini_ua: String,
    pub allow_insecure_http: bool,
}

impl Default for MmcsConfig {
    fn default() -> Self {
        let dev = crate::ids::DeviceIdentity::default_mac();
        let mini_ua = dev.user_agent();
        Self {
            mme_client_info: dev.client_info(),
            user_agent: format!("IMTransferAgent/1000 {mini_ua}"),
            mini_ua,
            allow_insecure_http: false,
        }
    }
}

/// One 5 MiB encrypted V1 chunk and its derived MMCS signature/key metadata.
#[derive(Clone, Debug)]
pub struct PreparedChunk {
    pub data: Vec<u8>,
    pub sig: Vec<u8>,
    pub key: Vec<u8>,
    pub size: u32,
}

/// V1 encrypted attachment ready for `AuthorizePut` and chunked upload.
#[derive(Clone)]
pub struct PreparedAttachment {
    pub ciphertext: Vec<u8>,
    pub file_sig: Vec<u8>,
    pub chunks: Vec<PreparedChunk>,
    pub decryption_key: [u8; 32],
    pub size: usize,
}

impl std::fmt::Debug for PreparedAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedAttachment")
            .field("size", &self.size)
            .field("chunks", &self.chunks.len())
            .field("file_sig", &hex::encode(&self.file_sig))
            .field("decryption_key", &"<redacted>")
            .finish()
    }
}

impl Drop for PreparedAttachment {
    fn drop(&mut self) {
        self.decryption_key.zeroize();
    }
}

/// One encrypted MMCS V2 chunk with its 40-byte chunk ID and 33-byte key.
#[derive(Clone)]
pub struct PreparedV2Chunk {
    pub ciphertext: Vec<u8>,
    pub chunk_id: [u8; 40],
    pub key_33: [u8; 33],
    pub plain_len: u32,
}

impl Drop for PreparedV2Chunk {
    fn drop(&mut self) {
        self.key_33.zeroize();
    }
}

/// Prepared MMCS V2 attachment with encrypted `PCSMMCS2` manifest and chunks.
#[derive(Clone)]
pub struct PreparedV2Attachment {
    pub file_sig: Vec<u8>,
    pub manifest_sig: Vec<u8>,
    pub encrypted_manifest: Vec<u8>,
    pub chunks: Vec<PreparedV2Chunk>,
    pub manifest_key: [u8; 32],
    pub size: usize,
}

impl Drop for PreparedV2Attachment {
    fn drop(&mut self) {
        self.manifest_key.zeroize();
    }
}

/// Result of a completed MMCS upload (`mmcs-url`, `mmcs-owner`, signature, and size).
#[derive(Clone, Debug)]
pub struct UploadedAttachment {
    pub url: String,
    pub object: String,
    pub signature: Vec<u8>,
    pub size: usize,
    pub receipt: Option<String>,
}

/// Compute the 21-byte MMCS V1 file signature:
/// `0x81 || SHA1("com.apple.XattrObjectSalt\0com.apple.DataObjectSalt\0" || ciphertext)`.
pub fn compute_v1_file_sig(ciphertext: &[u8]) -> [u8; 21] {
    let mut hasher = Sha1::new();
    hasher.update(FILE_SIG_SALTS);
    hasher.update(ciphertext);
    let digest = hasher.finalize();
    let mut out = [0u8; 21];
    out[0] = 0x81;
    out[1..21].copy_from_slice(&digest);
    out
}

/// Compute the 21-byte MMCS V1 chunk signature (`0x01 || SHA256(SHA256(chunk))[0..20]`)
/// and 17-byte chunk key (`0x01 || (d[0..16] XOR d[16..32])`).
pub fn compute_v1_chunk_meta(chunk: &[u8]) -> ([u8; 21], [u8; 17]) {
    let d = Sha256::digest(chunk);
    let d2 = Sha256::digest(d);

    let mut sig = [0u8; 21];
    sig[0] = 0x01;
    sig[1..21].copy_from_slice(&d2[..20]);

    let mut key = [0u8; 17];
    key[0] = 0x01;
    for i in 0..16 {
        key[1 + i] = d[i] ^ d[16 + i];
    }
    (sig, key)
}

/// Encrypt `plaintext` with AES-256-CTR (`iv = [0u8; 16]`), split into 5 MiB
/// chunks (`MMCS_CHUNK_SIZE`), and compute exact MMCS V1 file/chunk signatures and keys.
pub fn prepare_attachment(plaintext: &[u8], key: [u8; 32]) -> PreparedAttachment {
    let ciphertext = aes256_ctr_crypt(&key, &[0u8; 16], plaintext);
    let file_sig = compute_v1_file_sig(&ciphertext).to_vec();

    let mut chunks = Vec::new();
    for piece in ciphertext.chunks(MMCS_CHUNK_SIZE) {
        let (sig, ckey) = compute_v1_chunk_meta(piece);
        chunks.push(PreparedChunk {
            data: piece.to_vec(),
            sig: sig.to_vec(),
            key: ckey.to_vec(),
            size: piece.len() as u32,
        });
    }

    PreparedAttachment {
        size: ciphertext.len(),
        ciphertext,
        file_sig,
        chunks,
        decryption_key: key,
    }
}

/// Prepare a plaintext attachment for MMCS V2 upload: encrypt each 5 MiB chunk
/// under a fresh 33-byte chunk key (`0x04 || rand32`), assemble the `V2ManifestChunk`,
/// and seal the manifest with AES-SIV under `HKDF("PCSMMCS2", manifest_key)`.
pub fn prepare_attachment_v2(
    plaintext: &[u8],
    manifest_key: [u8; 32],
) -> Result<PreparedV2Attachment> {
    let mut chunks = Vec::new();
    let mut manifest_entries = Vec::new();

    for piece in plaintext.chunks(MMCS_CHUNK_SIZE) {
        let mut key_33 = [0u8; 33];
        key_33[0] = 0x04;
        rand::rngs::OsRng.fill_bytes(&mut key_33[1..33]);

        let (ct, chunk_id) = encrypt_v2_chunk(&key_33, piece)?;
        manifest_entries.push(mmcs_proto::V2ManifestChunkEntry {
            key: key_33.to_vec(),
            chunk_len: (piece.len() as u32).to_le_bytes().to_vec(),
        });
        chunks.push(PreparedV2Chunk {
            ciphertext: ct,
            chunk_id,
            key_33,
            plain_len: piece.len() as u32,
        });
    }

    let whole_checksum = Sha256::digest(plaintext).to_vec();
    let manifest = mmcs_proto::V2ManifestChunk {
        item: Some(mmcs_proto::V2ManifestItem {
            chunks: manifest_entries,
            checksum: whole_checksum,
        }),
    };
    let encrypted_manifest = encrypt_v2_manifest(&manifest_key, &manifest)?;
    let (manifest_sig_arr, _) = compute_v1_chunk_meta(&encrypted_manifest);
    let manifest_sig = manifest_sig_arr.to_vec();

    // File signature commits to the encrypted manifest and chunk IDs
    let mut sig_input = Vec::with_capacity(encrypted_manifest.len() + chunks.len() * 40);
    sig_input.extend_from_slice(&encrypted_manifest);
    for c in &chunks {
        sig_input.extend_from_slice(&c.chunk_id);
    }
    let file_sig = compute_v1_file_sig(&sig_input).to_vec();

    Ok(PreparedV2Attachment {
        file_sig,
        manifest_sig,
        encrypted_manifest,
        chunks,
        manifest_key,
        size: plaintext.len(),
    })
}

/// Build the `AuthorizePut` protobuf for a prepared V1 attachment (`protocol_flags = 81`,
/// `profile_type = "kCKProfileTypeFixed"`, `f103 = 0`).
pub fn build_authorize_put_v1(
    prepared: &PreparedAttachment,
    auth_token: &str,
) -> mmcs_proto::AuthorizePut {
    let chunks = prepared
        .chunks
        .iter()
        .map(|c| mmcs_proto::authorize_put::put_data::Chunk {
            sig: c.sig.clone(),
            // iMessage V1 attachments are already end-to-end encrypted with
            // AES-256-CTR; ChunkingLibrary::_CSRegisterChunk aborts if a
            // chunk-level encryption_key is present on an unencrypted (0x01)
            // chunk signature.
            encryption_key: None,
            size: c.size,
        })
        .collect();

    mmcs_proto::AuthorizePut {
        data: vec![mmcs_proto::authorize_put::PutData {
            sig: prepared.file_sig.clone(),
            token: Some(auth_token.to_string()),
            chunks,
            manifest_sig: None,
            manifest_desc: None,
            footer: Some(mmcs_proto::authorize_put::put_data::Footer {
                chunk_count: prepared.chunks.len() as u32,
                profile_type: "kCKProfileTypeFixed".to_string(),
                f102: None,
                f103: Some(0),
                f104: None,
            }),
        }],
        protocol_flags: 81,
    }
}

/// Build the `AuthorizePut` protobuf for a prepared V2 attachment.
pub fn build_authorize_put_v2(
    prepared: &PreparedV2Attachment,
    auth_token: &str,
) -> mmcs_proto::AuthorizePut {
    let chunks = prepared
        .chunks
        .iter()
        .map(|c| mmcs_proto::authorize_put::put_data::Chunk {
            sig: c.chunk_id.to_vec(),
            encryption_key: None,
            size: c.ciphertext.len() as u32,
        })
        .collect();

    mmcs_proto::AuthorizePut {
        data: vec![mmcs_proto::authorize_put::PutData {
            sig: prepared.file_sig.clone(),
            token: Some(auth_token.to_string()),
            chunks,
            manifest_sig: Some(prepared.manifest_sig.clone()),
            manifest_desc: Some(mmcs_proto::authorize_put::put_data::ManifestDesc {
                len: prepared.encrypted_manifest.len() as u32,
            }),
            footer: Some(mmcs_proto::authorize_put::put_data::Footer {
                chunk_count: prepared.chunks.len() as u32,
                profile_type: "kCKProfileTypeFixed".to_string(),
                f102: None,
                f103: Some(0),
                f104: None,
            }),
        }],
        protocol_flags: 81,
    }
}

// ---------------------------------------------------------------------------
// APNs Courier c=150 (Upload Token) & c=151 (Download Token)
// ---------------------------------------------------------------------------

fn encode_plist_dict(dict: &plist::Dictionary) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    plist::to_writer_binary(&mut buf, &plist::Value::Dictionary(dict.clone()))
        .map_err(|e| IMessageError::Plist(format!("MMCS courier bplist encode: {e}")))?;
    Ok(buf)
}

fn await_courier_mmcs_reply(
    courier: &mut Courier,
    expected_cmd: i64,
    req_uuid: &[u8; 16],
) -> Result<plist::Dictionary> {
    let deadline = Instant::now() + TOKEN_REPLY_TIMEOUT;
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(IMessageError::Apns(format!(
                "timed out waiting for APNs MMCS c={expected_cmd} reply"
            )));
        };
        let Some(pkt) = courier.read_packet_timeout(remaining)? else {
            return Err(IMessageError::Apns(format!(
                "APNs courier timeout waiting for MMCS c={expected_cmd} reply"
            )));
        };
        let Some(notif) = pkt.as_notification() else {
            continue;
        };
        // Immediately acknowledge every incoming 0x0A notification per APNs spec.
        let _ = courier.send_ack(&notif.message_id, 0);

        let Ok(val) = plist::from_bytes::<plist::Value>(&notif.payload) else {
            continue;
        };
        let Some(dict) = val.into_dictionary() else {
            continue;
        };
        let cmd = dict.get("c").and_then(plist::Value::as_signed_integer);
        if cmd != Some(expected_cmd) {
            continue;
        }
        if let Some(u) = dict.get("U").and_then(plist::Value::as_data) {
            if u != req_uuid {
                continue;
            }
        }
        if let Some(status) = dict.get("s").and_then(plist::Value::as_signed_integer) {
            if status != 0 {
                return Err(IMessageError::Protocol(format!(
                    "APNs MMCS c={expected_cmd} rejected with status={status}"
                )));
            }
        }
        return Ok(dict);
    }
}

/// Request an MMCS upload authorization (`mU`, `mO`, `mT`) over APNs Courier `c = 150`.
pub fn request_upload_token(
    courier: &mut Courier,
    file_sig: &[u8],
    file_len: usize,
    msg_id: i32,
) -> Result<(String, String, String)> {
    let mut uuid = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut uuid);

    let mut dict = plist::Dictionary::new();
    dict.insert("c".into(), plist::Value::Integer(150u64.into()));
    dict.insert("fL".into(), plist::Value::Integer((file_len as u64).into()));
    dict.insert("mS".into(), plist::Value::Data(file_sig.to_vec()));
    dict.insert("U".into(), plist::Value::Data(uuid.to_vec()));
    dict.insert("v".into(), plist::Value::Integer(1u64.into()));

    let payload = encode_plist_dict(&dict)?;
    courier.send_message(TOPIC_MADRID, &payload, msg_id as u32)?;

    let reply = await_courier_mmcs_reply(courier, 150, &uuid)?;
    let url = reply
        .get("mU")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Protocol("c=150 reply missing mU (mmcs-url)".into()))?
        .to_string();
    let owner = reply
        .get("mO")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Protocol("c=150 reply missing mO (mmcs-owner)".into()))?
        .to_string();
    let token = reply
        .get("mT")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Protocol("c=150 reply missing mT (mmcs-auth-token)".into()))?
        .to_string();
    Ok((url, owner, token))
}

/// Request a signed MMCS download token over APNs Courier `c = 151`
/// (`FTiMessageRequestMMCSDownloadToken`), returning `(authorized_url, auth_token)`.
pub fn request_download_token(
    courier: &mut Courier,
    mmcs_owner: &str,
    file_sig: &[u8],
    mmcs_url: &str,
    msg_id: i32,
) -> Result<(String, String)> {
    let mut uuid = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut uuid);

    let mut dict = plist::Dictionary::new();
    dict.insert("c".into(), plist::Value::Integer(151u64.into()));
    dict.insert("mO".into(), plist::Value::String(mmcs_owner.to_string()));
    dict.insert("mS".into(), plist::Value::Data(file_sig.to_vec()));
    dict.insert("mU".into(), plist::Value::String(mmcs_url.to_string()));
    dict.insert("U".into(), plist::Value::Data(uuid.to_vec()));

    let payload = encode_plist_dict(&dict)?;
    courier.send_message(TOPIC_MADRID, &payload, msg_id as u32)?;

    let reply = await_courier_mmcs_reply(courier, 151, &uuid)?;
    let auth_url = reply
        .get("mU")
        .and_then(plist::Value::as_string)
        .unwrap_or(mmcs_url)
        .to_string();
    let token = reply
        .get("mT")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Protocol("c=151 reply missing mT (download token)".into()))?
        .to_string();
    Ok((auth_url, token))
}

// ---------------------------------------------------------------------------
// HTTP AuthorizePut -> Chunk PUT -> putComplete
// ---------------------------------------------------------------------------

/// Execute an already-decoded [`mmcs_proto::AuthorizePutResponse`] (chunk PUTs +
/// complete-at-edge MD5 footer or `putComplete` confirmation).
fn execute_mmcs_put_response<'a, F>(
    agent: &ureq::Agent,
    cfg: &MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    file_sig: &[u8],
    file_size: usize,
    auth_resp: &mmcs_proto::AuthorizePutResponse,
    mut resolve_chunk: F,
) -> Result<UploadedAttachment>
where
    F: FnMut(&mmcs_proto::authorize_put_response::upload_target::ChunkIdentifier) -> Result<&'a [u8]>,
{
    validate_apple_mmcs_url(mmcs_url, cfg.allow_insecure_http)?;
    validate_path_segment(mmcs_owner, "owner")?;

    if auth_resp.targets.is_empty() {
        let receipt = auth_resp
            .current_states
            .iter()
            .find_map(|s| s.receipt.clone());
        return Ok(UploadedAttachment {
            url: mmcs_url.to_string(),
            object: mmcs_owner.to_string(),
            signature: file_sig.to_vec(),
            size: file_size,
            receipt,
        });
    }

    let base = mmcs_url.trim_end_matches('/');
    let put_complete_url = if base.ends_with(&format!("/{mmcs_owner}")) {
        format!("{base}/putComplete")
    } else {
        format!("{base}/{mmcs_owner}/putComplete")
    };
    validate_apple_mmcs_url(&put_complete_url, cfg.allow_insecure_http)?;

    let mut receipt: Option<String> = None;
    for target in &auth_resp.targets {
        let http_req = target
            .request
            .as_ref()
            .ok_or_else(|| IMessageError::Protocol("MMCS UploadTarget missing HttpRequest".into()))?;
        let target_url = build_container_url(http_req, cfg.allow_insecure_http)?;

        let mut payload = Vec::new();
        for cid in &target.chunks {
            let chunk_bytes = resolve_chunk(cid)?;
            payload.extend_from_slice(chunk_bytes);
        }

        let digest = md5_digest(&payload);
        let edge = http_req.headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("x-apple-put-complete-at-edge-version") && h.value == "2"
        });
        if edge {
            let footer = mmcs_proto::PutFooter {
                md5_sum: digest.to_vec(),
                confirm_data: auth_resp.confirm_data.clone(),
            }
            .encode_to_vec();
            payload.extend_from_slice(&(footer.len() as u32).to_be_bytes());
            payload.extend_from_slice(&footer);
        }

        let method = if http_req.method.is_empty() {
            "PUT"
        } else {
            http_req.method.as_str()
        };
        let mut req = agent
            .request(method, &target_url)
            .set("User-Agent", &cfg.user_agent)
            .set("X-Apple-Request-UUID", &random_uuid_v4());
        for h in &http_req.headers {
            if h.name.is_empty()
                || h.name.eq_ignore_ascii_case("host")
                || (edge && h.name.eq_ignore_ascii_case("content-length"))
                || h.name.contains('\r')
                || h.name.contains('\n')
                || h.value.contains('\r')
                || h.value.contains('\n')
            {
                continue;
            }
            req = req.set(&h.name, &h.value);
        }

        let put_resp = req
            .send_bytes(&payload)
            .map_err(|e| IMessageError::Network(format!("MMCS chunk PUT: {e}")))?;
        let status = put_resp.status() as u32;
        let etag = put_resp.header("ETag").map(str::to_owned);
        let edge_hdr = put_resp.header("x-apple-edge-info").map(str::to_owned);
        let _ = read_bounded(put_resp, MAX_MMCS_META_BYTES);

        if edge {
            continue;
        }

        let mut edge_info = Vec::new();
        if let Some(v) = etag {
            edge_info.push(mmcs_proto::confirm_response::request::Metric {
                n: "Etag".into(),
                v,
            });
        }
        if let Some(v) = edge_hdr {
            edge_info.push(mmcs_proto::confirm_response::request::Metric {
                n: "x-apple-edge-info".into(),
                v,
            });
        }
        let confirm_body = mmcs_proto::ConfirmResponse {
            inner: vec![mmcs_proto::confirm_response::Request {
                url: target_url,
                status,
                edge_info,
                upload_md5: Some(digest.to_vec()),
                metrics: Vec::new(),
                metrics2: Vec::new(),
                token: target.auth_part2.clone(),
                flags: 0,
            }],
            confirm_data: auth_resp.confirm_data.clone(),
        }
        .encode_to_vec();

        let put_auth = format!("{} {} {}", target.auth_part1, payload.len(), target.auth_part2);
        let comp_resp = agent
            .post(&put_complete_url)
            .set("Content-Type", "application/vnd.com.apple.me.ubchunk+protobuf")
            .set("Accept", "application/vnd.com.apple.me.ubchunk+protobuf")
            .set("X-Apple-Request-UUID", &random_uuid_v4())
            .set("X-Apple-mme-dsid", mmcs_owner)
            .set("X-Apple-mmcs-Proto-Version", "5.0")
            .set("X-Apple-mmcs-Plist-Version", "v1.0")
            .set(
                "X-Apple-mmcs-Plist-Sha256",
                "fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=",
            )
            .set("X-MMe-Client-Info", &cfg.mme_client_info)
            .set(
                "X-Apple-mmcs-DataClass",
                "com.apple.Dataclass.Messenger",
            )
            .set("X-Apple-mmcs-Auth", &put_auth)
            .set("Accept-Language", "en-us")
            .set("User-Agent", &cfg.user_agent)
            .send_bytes(&confirm_body)
            .map_err(|e| IMessageError::Network(format!("MMCS putComplete: {e}")))?;

        let comp_raw = read_bounded(comp_resp, MAX_MMCS_META_BYTES)?;
        if let Ok(pcr) = mmcs_proto::PutCompleteResponse::decode(comp_raw.as_slice()) {
            if let Some(r) = pcr
                .finished
                .into_iter()
                .next()
                .map(|f| f.receipt)
                .filter(|s| !s.is_empty())
            {
                receipt = Some(r);
            }
        }
    }

    Ok(UploadedAttachment {
        url: mmcs_url.to_string(),
        object: mmcs_owner.to_string(),
        signature: file_sig.to_vec(),
        size: file_size,
        receipt,
    })
}

fn md5_digest(data: &[u8]) -> [u8; 16] {
    const SHIFT: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for block in padded.chunks_exact(64) {
        let mut words = [0u32; 16];
        for (i, w) in words.iter_mut().enumerate() {
            *w = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let next = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(words[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(next.rotate_left(SHIFT[i]));
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, w) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn execute_mmcs_put_flow<'a, F>(
    agent: &ureq::Agent,
    cfg: &MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    file_sig: &[u8],
    file_size: usize,
    auth_token: &str,
    auth_put: &mmcs_proto::AuthorizePut,
    resolve_chunk: F,
) -> Result<UploadedAttachment>
where
    F: FnMut(&mmcs_proto::authorize_put_response::upload_target::ChunkIdentifier) -> Result<&'a [u8]>,
{
    validate_apple_mmcs_url(mmcs_url, cfg.allow_insecure_http)?;
    validate_path_segment(mmcs_owner, "owner")?;

    let base = mmcs_url.trim_end_matches('/');
    let auth_put_url = if base.ends_with(&format!("/{mmcs_owner}")) {
        format!("{base}/authorizePut")
    } else {
        format!("{base}/{mmcs_owner}/authorizePut")
    };
    validate_apple_mmcs_url(&auth_put_url, cfg.allow_insecure_http)?;

    let sig_hex = hex::encode(file_sig);
    let auth_header = format!("{sig_hex} {auth_token}");
    let body = auth_put.encode_to_vec();

    let resp = agent
        .post(&auth_put_url)
        .set("Content-Type", "application/vnd.com.apple.me.ubchunk+protobuf")
        .set("Accept", "application/vnd.com.apple.me.ubchunk+protobuf")
        .set("X-Apple-Request-UUID", &random_uuid_v4())
        .set("X-Apple-mme-dsid", mmcs_owner)
        .set("X-Apple-mmcs-Proto-Version", "5.0")
        .set("X-Apple-mmcs-Plist-Version", "v1.0")
        .set(
            "X-Apple-mmcs-Plist-Sha256",
            "fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=",
        )
        .set("X-MMe-Client-Info", &cfg.mme_client_info)
        .set(
            "X-Apple-mmcs-DataClass",
            "com.apple.Dataclass.Messenger",
        )
        .set("X-Apple-mmcs-Auth", &auth_header)
        .set("Accept-Language", "en-us")
        .set("User-Agent", &cfg.user_agent)
        .send_bytes(&body)
        .map_err(|e| IMessageError::Network(format!("MMCS authorizePut: {e}")))?;

    let raw = read_bounded(resp, MAX_MMCS_META_BYTES)?;
    let auth_resp = mmcs_proto::AuthorizePutResponse::decode(raw.as_slice())
        .map_err(|e| IMessageError::Protocol(format!("MMCS AuthorizePutResponse decode: {e}")))?;

    execute_mmcs_put_response(
        agent,
        cfg,
        mmcs_url,
        mmcs_owner,
        file_sig,
        file_size,
        &auth_resp,
        resolve_chunk,
    )
}

/// Upload a prepared V1 attachment using an already-obtained MMCS upload token
/// (`AuthorizePut` -> chunk PUTs -> `putComplete`).
pub fn upload_attachment_with_token(
    agent: &ureq::Agent,
    cfg: &MmcsConfig,
    prepared: &PreparedAttachment,
    mmcs_url: &str,
    mmcs_owner: &str,
    auth_token: &str,
) -> Result<UploadedAttachment> {
    let auth_put = build_authorize_put_v1(prepared, auth_token);
    execute_mmcs_put_flow(
        agent,
        cfg,
        mmcs_url,
        mmcs_owner,
        &prepared.file_sig,
        prepared.size,
        auth_token,
        &auth_put,
        |cid| {
            let want_sig = cid.chunk_id.as_deref().ok_or_else(|| {
                IMessageError::Protocol("MMCS V1 upload target missing chunk_id".into())
            })?;
            prepared
                .chunks
                .iter()
                .find(|c| c.sig.as_slice() == want_sig)
                .map(|c| c.data.as_slice())
                .ok_or_else(|| {
                    IMessageError::Protocol(format!(
                        "MMCS V1 upload target requested unknown chunk {}",
                        hex::encode(want_sig)
                    ))
                })
        },
    )
}

/// Authorize and upload a prepared V1 attachment via APNs Courier `c = 150`
/// (embedded MMCS 5.0 `AuthorizePut` -> chunk PUT -> complete-at-edge / `putComplete`).
pub fn upload_attachment(
    courier: &mut Courier,
    agent: &ureq::Agent,
    cfg: &MmcsConfig,
    prepared: &PreparedAttachment,
    msg_id: i32,
) -> Result<UploadedAttachment> {
    let mut auth_put = build_authorize_put_v1(prepared, "");
    for d in &mut auth_put.data {
        d.token = None;
    }
    let header_text = format!(
        "x-apple-mmcs-proto-version:5.0\nx-apple-mmcs-plist-sha256:fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=\nx-apple-mmcs-plist-version:v1.0\nx-mme-client-info:{}\n",
        cfg.mme_client_info
    );

    let mut dict = plist::Dictionary::new();
    dict.insert("c".into(), plist::Value::Integer(150u64.into()));
    dict.insert("i".into(), plist::Value::Integer((msg_id as i64).into()));
    dict.insert("v".into(), plist::Value::Integer(3u64.into()));
    dict.insert("ua".into(), plist::Value::String(cfg.mini_ua.clone()));
    dict.insert("mL".into(), plist::Value::Integer((prepared.size as u64).into()));
    dict.insert("mS".into(), plist::Value::Data(prepared.file_sig.clone()));
    dict.insert("cV".into(), plist::Value::Integer(2u64.into()));
    dict.insert("cH".into(), plist::Value::String(header_text));
    dict.insert("cB".into(), plist::Value::Data(auth_put.encode_to_vec()));

    let payload = encode_plist_dict(&dict)?;
    courier.send_message(TOPIC_MADRID, &payload, msg_id as u32)?;

    let deadline = Instant::now() + TOKEN_REPLY_TIMEOUT;
    let reply = loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(IMessageError::Apns(
                "timed out waiting for APNs MMCS c=150 reply".into(),
            ));
        };
        let Some(pkt) = courier.read_packet_timeout(remaining)? else {
            return Err(IMessageError::Apns(
                "APNs courier timeout waiting for MMCS c=150 reply".into(),
            ));
        };
        let Some(notif) = pkt.as_notification() else {
            continue;
        };
        let _ = courier.send_ack(&notif.message_id, 0);
        let Ok(val) = plist::from_bytes::<plist::Value>(&notif.payload) else {
            continue;
        };
        let Some(d) = val.into_dictionary() else {
            continue;
        };
        let cmd = d.get("c").and_then(plist::Value::as_signed_integer);
        let rid = d.get("i").and_then(plist::Value::as_signed_integer);
        if rid != Some(msg_id as i64) {
            continue;
        }
        if cmd == Some(255) {
            let status = d.get("s").and_then(plist::Value::as_signed_integer);
            return Err(IMessageError::Protocol(format!(
                "APNs MMCS c=150 rejected with c=255 status={status:?}"
            )));
        }
        if cmd != Some(150) {
            continue;
        }
        if let Some(status) = d.get("s").and_then(plist::Value::as_signed_integer) {
            if status != 0 {
                return Err(IMessageError::Protocol(format!(
                    "APNs MMCS c=150 rejected with status={status}"
                )));
            }
        }
        break d;
    };

    let domain = reply
        .get("mR")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Protocol("c=150 reply missing mR (mmcs domain)".into()))?;
    let owner = reply
        .get("mU")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Protocol("c=150 reply missing mU (mmcs owner)".into()))?;
    let cb = reply
        .get("cB")
        .and_then(plist::Value::as_data)
        .ok_or_else(|| IMessageError::Protocol("c=150 reply missing cB (AuthorizePutResponse)".into()))?;

    let mmcs_url = format!("{}/{}", domain.trim_end_matches('/'), owner);
    let auth_resp = mmcs_proto::AuthorizePutResponse::decode(cb)
        .map_err(|e| IMessageError::Protocol(format!("MMCS c=150 AuthorizePutResponse decode: {e}")))?;

    execute_mmcs_put_response(
        agent,
        cfg,
        &mmcs_url,
        owner,
        &prepared.file_sig,
        prepared.size,
        &auth_resp,
        |cid| {
            let want_sig = cid.chunk_id.as_deref().ok_or_else(|| {
                IMessageError::Protocol("MMCS V1 upload target missing chunk_id".into())
            })?;
            prepared
                .chunks
                .iter()
                .find(|c| c.sig.as_slice() == want_sig)
                .map(|c| c.data.as_slice())
                .ok_or_else(|| {
                    IMessageError::Protocol(format!(
                        "MMCS V1 upload target requested unknown chunk {}",
                        hex::encode(want_sig)
                    ))
                })
        },
    )
}

/// Upload a prepared V2 attachment using an already-obtained MMCS upload token
/// (`AuthorizePut` with manifest descriptor -> chunk & manifest PUTs -> `putComplete`).
pub fn upload_attachment_v2_with_token(
    agent: &ureq::Agent,
    cfg: &MmcsConfig,
    prepared: &PreparedV2Attachment,
    mmcs_url: &str,
    mmcs_owner: &str,
    auth_token: &str,
) -> Result<UploadedAttachment> {
    let auth_put = build_authorize_put_v2(prepared, auth_token);
    execute_mmcs_put_flow(
        agent,
        cfg,
        mmcs_url,
        mmcs_owner,
        &prepared.file_sig,
        prepared.size,
        auth_token,
        &auth_put,
        |cid| {
            if cid.manifest_index.is_some() {
                return Ok(prepared.encrypted_manifest.as_slice());
            }
            let want_id = cid.chunk_id.as_deref().ok_or_else(|| {
                IMessageError::Protocol("MMCS V2 upload target missing chunk_id".into())
            })?;
            if want_id == prepared.manifest_sig.as_slice() {
                return Ok(prepared.encrypted_manifest.as_slice());
            }
            prepared
                .chunks
                .iter()
                .find(|c| c.chunk_id.as_slice() == want_id)
                .map(|c| c.ciphertext.as_slice())
                .ok_or_else(|| {
                    IMessageError::Protocol(format!(
                        "MMCS V2 upload target requested unknown chunk {}",
                        hex::encode(want_id)
                    ))
                })
        },
    )
}

/// Prepare and upload an MMCS V2 attachment (`PCSMMCS2` manifest + encrypted chunks)
/// via APNs Courier `c = 150`, `AuthorizePut`, chunk/manifest PUTs, and `putComplete`.
pub fn upload_attachment_v2(
    courier: &mut Courier,
    agent: &ureq::Agent,
    cfg: &MmcsConfig,
    plaintext: &[u8],
    manifest_key: [u8; 32],
    msg_id: i32,
) -> Result<UploadedAttachment> {
    let prepared = prepare_attachment_v2(plaintext, manifest_key)?;
    let (mmcs_url, mmcs_owner, auth_token) =
        request_upload_token(courier, &prepared.file_sig, prepared.size, msg_id)?;
    upload_attachment_v2_with_token(agent, cfg, &prepared, &mmcs_url, &mmcs_owner, &auth_token)
}

// ---------------------------------------------------------------------------
// Image Dimension Parser (PNG, JPEG, GIF, HEIC / ISOBMFF)
// ---------------------------------------------------------------------------

/// Parse `(width, height)` pixel dimensions from PNG, JPEG, GIF, or HEIC/ISOBMFF
/// image bytes without external image crates.
pub fn parse_image_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    parse_png_dimensions(data)
        .or_else(|| parse_gif_dimensions(data))
        .or_else(|| parse_jpeg_dimensions(data))
        .or_else(|| parse_heic_dimensions(data))
}

fn parse_png_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if data.len() < 24 || &data[0..8] != PNG_SIG || &data[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(data[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(data[20..24].try_into().ok()?);
    if w > 0 && h > 0 {
        Some((w, h))
    } else {
        None
    }
}

fn parse_gif_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 10 || (&data[0..6] != b"GIF87a" && &data[0..6] != b"GIF89a") {
        return None;
    }
    let w = u16::from_le_bytes(data[6..8].try_into().ok()?) as u32;
    let h = u16::from_le_bytes(data[8..10].try_into().ok()?) as u32;
    if w > 0 && h > 0 {
        Some((w, h))
    } else {
        None
    }
}

fn parse_jpeg_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 4 || data[0] != 0xff || data[1] != 0xd8 {
        return None;
    }
    let mut pos = 2usize;
    let mut steps = 0usize;
    while pos < data.len() && steps < 1024 {
        steps += 1;
        // Skip padding 0xFF bytes before marker
        while pos < data.len() && data[pos] == 0xff {
            pos += 1;
        }
        if pos >= data.len() {
            return None;
        }
        let marker = data[pos];
        pos += 1;

        // EOI or SOS: stop scanning
        if marker == 0xd9 || marker == 0xda {
            return None;
        }
        // Standalone markers (TEM, RST0..RST7) carry no length field
        if marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        if pos + 2 > data.len() {
            return None;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos.checked_add(seg_len)? > data.len() {
            return None;
        }
        let is_sof = matches!(
            marker,
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf
        );
        if is_sof {
            if seg_len < 7 {
                return None;
            }
            let h = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as u32;
            let w = u16::from_be_bytes([data[pos + 5], data[pos + 6]]) as u32;
            return if w > 0 && h > 0 { Some((w, h)) } else { None };
        }
        pos += seg_len;
    }
    None
}

fn iter_isobmff_boxes(data: &[u8]) -> impl Iterator<Item = ([u8; 4], &[u8])> {
    let mut pos = 0usize;
    let mut count = 0usize;
    std::iter::from_fn(move || {
        if count >= 256 || pos + 8 > data.len() {
            return None;
        }
        count += 1;
        let size32 = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let box_type: [u8; 4] = data[pos + 4..pos + 8].try_into().ok()?;
        let (hdr_len, total_len) = if size32 == 1 {
            if pos + 16 > data.len() {
                return None;
            }
            let ext = u64::from_be_bytes(data[pos + 8..pos + 16].try_into().ok()?);
            let total = usize::try_from(ext).ok()?;
            (16usize, total)
        } else if size32 == 0 {
            (8usize, data.len() - pos)
        } else {
            (8usize, size32)
        };
        if total_len < hdr_len || pos.checked_add(total_len)? > data.len() {
            return None;
        }
        let payload = &data[pos + hdr_len..pos + total_len];
        pos += total_len;
        Some((box_type, payload))
    })
}

fn parse_heic_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    const HEIC_BRANDS: &[[u8; 4]] = &[
        *b"heic", *b"heix", *b"hevc", *b"hevx", *b"mif1", *b"msf1", *b"heim", *b"heis", *b"avif",
        *b"avis",
    ];
    let mut is_heif = false;
    let mut meta_payload: Option<&[u8]> = None;

    for (btype, payload) in iter_isobmff_boxes(data) {
        if &btype == b"ftyp" && payload.len() >= 4 {
            let major: [u8; 4] = payload[0..4].try_into().ok()?;
            if HEIC_BRANDS.contains(&major) {
                is_heif = true;
            } else if payload.len() >= 12 {
                // Check compatible brands list (offset 8..)
                for brand in payload[8..].chunks_exact(4) {
                    if let Ok(b4) = <[u8; 4]>::try_from(brand) {
                        if HEIC_BRANDS.contains(&b4) {
                            is_heif = true;
                            break;
                        }
                    }
                }
            }
        } else if &btype == b"meta" && payload.len() > 4 {
            // `meta` is a FullBox (4-byte version + flags followed by child boxes)
            meta_payload = Some(&payload[4..]);
        }
    }

    if !is_heif {
        return None;
    }
    let meta = meta_payload?;
    let mut dims: Option<(u32, u32)> = None;
    let mut rot_quarter_turns: u8 = 0;

    for (btype, payload) in iter_isobmff_boxes(meta) {
        if &btype != b"iprp" {
            continue;
        }
        for (stype, spayload) in iter_isobmff_boxes(payload) {
            if &stype != b"ipco" {
                continue;
            }
            for (ptype, ppayload) in iter_isobmff_boxes(spayload) {
                if &ptype == b"ispe" && ppayload.len() >= 12 {
                    // FullBox: 4 bytes version/flags + u32be width + u32be height
                    let w = u32::from_be_bytes(ppayload[4..8].try_into().ok()?);
                    let h = u32::from_be_bytes(ppayload[8..12].try_into().ok()?);
                    if w > 0 && h > 0 {
                        // Prefer the largest spatial extent (primary image over thumbnail)
                        let better = dims.map_or(true, |(cw, ch)| {
                            (w as u64) * (h as u64) > (cw as u64) * (ch as u64)
                        });
                        if better {
                            dims = Some((w, h));
                        }
                    }
                } else if &ptype == b"irot" && !ppayload.is_empty() {
                    rot_quarter_turns = ppayload[0] & 0x03;
                }
            }
        }
    }

    let (w, h) = dims?;
    if rot_quarter_turns == 1 || rot_quarter_turns == 3 {
        Some((h, w))
    } else {
        Some((w, h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_attachment_v1_crypto_and_signatures() {
        let key = [0x11u8; 32];
        let pt = b"hello iMessage MMCS V1 attachment";
        let prepared = prepare_attachment(pt, key);

        assert_eq!(prepared.size, pt.len());
        assert_eq!(prepared.chunks.len(), 1);
        assert_eq!(prepared.file_sig.len(), 21);
        assert_eq!(prepared.file_sig[0], 0x81);
        assert_eq!(prepared.chunks[0].sig.len(), 21);
        assert_eq!(prepared.chunks[0].sig[0], 0x01);
        assert_eq!(prepared.chunks[0].key.len(), 17);
        assert_eq!(prepared.chunks[0].key[0], 0x01);

        // Verify exact formula for file_sig
        let mut s1 = Sha1::new();
        s1.update(FILE_SIG_SALTS);
        s1.update(&prepared.ciphertext);
        assert_eq!(&prepared.file_sig[1..], s1.finalize().as_slice());

        // Verify exact formula for chunk_sig and chunk_key
        let d = Sha256::digest(&prepared.ciphertext);
        let d2 = Sha256::digest(d);
        assert_eq!(&prepared.chunks[0].sig[1..], &d2[..20]);
        for i in 0..16 {
            assert_eq!(prepared.chunks[0].key[1 + i], d[i] ^ d[16 + i]);
        }

        // Verify AES-256-CTR decrypt round-trip
        let recovered = crate::mmcs::decrypt_v1_attachment(&key, &prepared.ciphertext);
        assert_eq!(recovered, pt);

        // Verify AuthorizePut protobuf fields
        let ap = build_authorize_put_v1(&prepared, "tok-1");
        assert_eq!(ap.protocol_flags, 81);
        assert!(ap.data[0].chunks[0].encryption_key.is_none());
        let footer = ap.data[0].footer.as_ref().unwrap();
        assert_eq!(footer.chunk_count, 1);
        assert_eq!(footer.profile_type, "kCKProfileTypeFixed");
        assert_eq!(footer.f103, Some(0));
    }

    #[test]
    fn prepare_attachment_v2_roundtrips_with_mmcs_decrypt() {
        let manifest_key = [0x42u8; 32];
        let pt = b"MMCS V2 end-to-end prepared and decrypted payload!";
        let prepared = prepare_attachment_v2(pt, manifest_key).unwrap();
        assert_eq!(prepared.chunks.len(), 1);

        let decoded_manifest =
            crate::mmcs::decrypt_v2_manifest(&manifest_key, &prepared.encrypted_manifest).unwrap();
        let item = decoded_manifest.item.unwrap();
        assert_eq!(item.chunks.len(), 1);

        let dec_chunk = crate::mmcs::decrypt_v2_chunk(
            &item.chunks[0].key,
            &prepared.chunks[0].chunk_id,
            &prepared.chunks[0].ciphertext,
        )
        .unwrap();
        assert_eq!(dec_chunk, pt);
    }

    #[test]
    fn parse_image_dimensions_png_gif_jpeg_heic() {
        // PNG (800x600)
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&800u32.to_be_bytes());
        png.extend_from_slice(&600u32.to_be_bytes());
        assert_eq!(parse_image_dimensions(&png), Some((800, 600)));

        // GIF89a (320x240)
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&320u16.to_le_bytes());
        gif.extend_from_slice(&240u16.to_le_bytes());
        assert_eq!(parse_image_dimensions(&gif), Some((320, 240)));

        // JPEG SOF0 (1920x1080) after an APP0 segment
        let mut jpg = vec![0xff, 0xd8];
        jpg.extend_from_slice(&[0xff, 0xe0, 0x00, 0x04, 0x00, 0x00]); // APP0 len=4
        jpg.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 0x08]); // SOF0, precision=8
        jpg.extend_from_slice(&1080u16.to_be_bytes()); // height
        jpg.extend_from_slice(&1920u16.to_be_bytes()); // width
        jpg.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]);
        assert_eq!(parse_image_dimensions(&jpg), Some((1920, 1080)));

        // HEIC / ISOBMFF (4032x3024 with 90-degree irot -> 3024x4032)
        fn mk_box(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut b = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
            b.extend_from_slice(tag);
            b.extend_from_slice(payload);
            b
        }
        let mut ispe_body = vec![0u8; 4]; // fullbox version/flags
        ispe_body.extend_from_slice(&4032u32.to_be_bytes());
        ispe_body.extend_from_slice(&3024u32.to_be_bytes());
        let ispe = mk_box(b"ispe", &ispe_body);
        let irot = mk_box(b"irot", &[1u8]); // 90 deg CCW -> swap w/h
        let mut ipco_body = ispe.clone();
        ipco_body.extend_from_slice(&irot);
        let ipco = mk_box(b"ipco", &ipco_body);
        let iprp = mk_box(b"iprp", &ipco);
        let mut meta_body = vec![0u8; 4];
        meta_body.extend_from_slice(&iprp);
        let meta = mk_box(b"meta", &meta_body);
        let ftyp = mk_box(b"ftyp", b"heic\x00\x00\x00\x00mif1heic");
        let mut heic = ftyp;
        heic.extend_from_slice(&meta);
        assert_eq!(parse_image_dimensions(&heic), Some((3024, 4032)));

        // Malformed / truncated / unknown inputs return None cleanly
        assert_eq!(parse_image_dimensions(b""), None);
        assert_eq!(parse_image_dimensions(b"not an image"), None);
        assert_eq!(parse_image_dimensions(&jpg[..6]), None);
    }
}
