//! Apple MMCS (`MMCS.framework` / `IMTransferAgent`) attachment download and
//! decryption for V1 (AES-256-CTR), V2 (`PCSMMCS2` AES-SIV manifest + HMAC-authenticated
//! AES-256-CTR chunks), and CloudKit record assets (AES-KW + AES-128-CFB).
//!
//! All HTTP transfers enforce:
//! - Strict Apple MMCS domain and URL validation (no SSRF, no query/fragment/CRLF
//!   injection, HTTPS-only unless explicitly opted in for loopback tests).
//! - Redirects disabled (`redirects(0)`) with Apple TLS roots.
//! - Bounded reads (`MAX_MMCS_DOWNLOAD_BYTES` / `MAX_MMCS_META_BYTES`).
//! - Secret key zeroization on drop and mandatory MAC verification on V2 chunks.

use crate::error::{IMessageError, Result};
use crate::mmcs_proto;
use crate::pcs;
use crate::pcs_zone;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes256};
use aes_siv::siv::CmacSiv;
use aes_siv::KeyInit as SivKeyInit;
use hmac::{Hmac, Mac};
use prost::Message;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::Read as _;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Maximum attachment download size (256 MiB).
pub const MAX_MMCS_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;

/// Maximum protobuf metadata response size (16 MiB).
pub const MAX_MMCS_META_BYTES: usize = 16 * 1024 * 1024;

/// Allowed Apple domains for MMCS content and gateway hosts.
const ALLOWED_APPLE_MMCS_DOMAINS: &[&str] = &[
    "icloud-content.com",
    "icloud.com",
    "apple-cloudkit.com",
    "apple.com",
    "mzstatic.com",
    "cdn-apple.com",
    "me.com",
    "content-storage-download.googleapis.com",
];

type HmacSha256 = Hmac<Sha256>;

/// Build a `ureq::Agent` configured for MMCS transfers: Apple TLS root trust,
/// 30s connect / 60s read-write idle timeouts (so large 100+ MB videos finish
/// without hitting a hard 60s total cap), and HTTP redirects strictly disabled.
pub fn mmcs_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(60))
        .timeout_write(Duration::from_secs(60))
        .redirects(0)
        .tls_config(crate::tls::apple_tls_config())
        .build()
}

fn is_apple_cloud_s3_or_blob_host(lower: &str) -> bool {
    if let Some(prefix) = lower.strip_suffix(".blob.core.windows.net") {
        return !prefix.is_empty() && !prefix.contains('.');
    }
    let Some(rest) = lower.strip_suffix(".amazonaws.com") else {
        return false;
    };
    let labels: Vec<&str> = rest.split('.').collect();
    match labels.as_slice() {
        // <bucket>.s3.amazonaws.com
        [bucket, "s3"] => !bucket.is_empty(),
        // <bucket>.s3.<region>.amazonaws.com
        [bucket, "s3", region] => !bucket.is_empty() && !region.is_empty(),
        // <bucket>.s3.dualstack.<region>.amazonaws.com (e.g. us-std-00001.s3.dualstack.us-east-1.amazonaws.com)
        [bucket, "s3", "dualstack", region] => !bucket.is_empty() && !region.is_empty(),
        _ => false,
    }
}

/// Validate a bare hostname against strict Apple MMCS host policy.
///
/// Rejects empty hosts, IP literals, path/query/fragment/port/CRLF/backslash
/// characters (`?`, `#`, `:`, `\r`, `\n`, `\`, `/`, `@`), and any host outside
/// Apple's MMCS/iCloud domains (including Apple's GCS, AWS S3, and Azure Blob
/// MMCS chunk storage hosts).
pub fn validate_apple_mmcs_host(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        return Err(IMessageError::Protocol(format!(
            "invalid MMCS host length: {}",
            host.len()
        )));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(IMessageError::Protocol(format!(
            "malformed MMCS host: {host}"
        )));
    }
    for ch in host.chars() {
        if matches!(ch, '?' | '#' | ':' | '\r' | '\n' | '\\' | '/' | '@')
            || ch.is_control()
            || ch.is_whitespace()
            || !ch.is_ascii()
        {
            return Err(IMessageError::Protocol(format!(
                "forbidden character in MMCS host: {host:?}"
            )));
        }
        if !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '.') {
            return Err(IMessageError::Protocol(format!(
                "invalid DNS character in MMCS host: {host:?}"
            )));
        }
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(IMessageError::Protocol(format!(
            "IP literal not allowed as MMCS host: {host}"
        )));
    }
    let lower = host.to_ascii_lowercase();
    let allowed = ALLOWED_APPLE_MMCS_DOMAINS.iter().any(|suffix| {
        lower == *suffix
            || (lower.len() > suffix.len()
                && lower.ends_with(suffix)
                && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.')
    }) || is_apple_cloud_s3_or_blob_host(&lower);
    if !allowed {
        return Err(IMessageError::Protocol(format!(
            "non-Apple MMCS host rejected: {host}"
        )));
    }
    Ok(())
}

/// Validate a full MMCS URL against strict HTTPS and Apple domain policy.
///
/// Rejects CRLF, backslashes, fragments (`#`), userinfo (`@`), non-HTTPS schemes
/// (unless `allow_insecure_http` is set for loopback testing), and non-Apple hosts.
pub fn validate_apple_mmcs_url(url: &str, allow_insecure_http: bool) -> Result<()> {
    if url.is_empty() || url.len() > 8192 {
        return Err(IMessageError::Protocol("invalid MMCS URL length".into()));
    }
    if url
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\\' | '#' | '\0') || c.is_control())
    {
        return Err(IMessageError::Protocol(
            "forbidden control/delimiter character in MMCS URL".into(),
        ));
    }

    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        if !allow_insecure_http {
            return Err(IMessageError::Protocol(format!(
                "non-HTTPS MMCS URL rejected: {url}"
            )));
        }
        (false, r)
    } else {
        return Err(IMessageError::Protocol(format!(
            "unsupported scheme in MMCS URL: {url}"
        )));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(IMessageError::Protocol(format!(
            "invalid authority in MMCS URL: {authority}"
        )));
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(IMessageError::Protocol(format!(
                    "invalid port/IPv6 in MMCS authority: {authority}"
                )));
            }
            let port: u16 = p.parse().map_err(|_| {
                IMessageError::Protocol(format!("invalid port in MMCS URL: {p}"))
            })?;
            if port == 0 {
                return Err(IMessageError::Protocol("port 0 rejected in MMCS URL".into()));
            }
            (h, Some(port))
        }
        None => (authority, None),
    };

    if !is_https {
        // Insecure HTTP is strictly limited to loopback test servers even when opted in.
        if host != "127.0.0.1" && host != "localhost" {
            return Err(IMessageError::Protocol(format!(
                "insecure HTTP MMCS URL allowed only for loopback, got {host}"
            )));
        }
    } else {
        if let Some(port) = port_opt {
            if port != 443 && !allow_insecure_http {
                return Err(IMessageError::Protocol(format!(
                    "non-443 HTTPS port {port} rejected in MMCS URL"
                )));
            }
        }
        validate_apple_mmcs_host(host)?;
    }

    if !path_and_query.is_empty() && !path_and_query.starts_with('/') {
        return Err(IMessageError::Protocol(
            "MMCS URL path must start with '/'".into(),
        ));
    }
    Ok(())
}

/// Validate a path segment (such as `mmcs_owner`) against path traversal or injection.
pub(crate) fn validate_path_segment(seg: &str, label: &str) -> Result<()> {
    if seg.is_empty()
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('?')
        || seg.contains('#')
        || seg.contains("..")
        || seg.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(IMessageError::Protocol(format!(
            "invalid MMCS {label} segment"
        )));
    }
    Ok(())
}

/// Build and validate a container HTTP request URL from an `mmcs_proto::HttpRequest`.
pub fn build_container_url(
    req: &mmcs_proto::HttpRequest,
    allow_insecure_http: bool,
) -> Result<String> {
    let scheme = if req.scheme.is_empty() {
        "https"
    } else {
        req.scheme.as_str()
    };
    if scheme != "https" && !(allow_insecure_http && scheme == "http") {
        return Err(IMessageError::Protocol(format!(
            "rejected MMCS container scheme: {scheme}"
        )));
    }
    if req.path.chars().any(|c| matches!(c, '\r' | '\n' | '\\' | '#') || c.is_control()) {
        return Err(IMessageError::Protocol(
            "forbidden character in MMCS container path".into(),
        ));
    }
    let path = if req.path.is_empty() {
        "/".to_string()
    } else if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("/{}", req.path)
    };
    let port_suffix = match (scheme, req.port) {
        ("https", 0 | 443) => String::new(),
        ("http", 0 | 80) => String::new(),
        (_, p) if p <= u16::MAX as u32 => format!(":{p}"),
        (_, p) => {
            return Err(IMessageError::Protocol(format!(
                "invalid MMCS container port: {p}"
            )))
        }
    };
    let url = format!("{scheme}://{}{port_suffix}{path}", req.domain);
    validate_apple_mmcs_url(&url, allow_insecure_http)?;
    Ok(url)
}

pub(crate) fn read_bounded(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(cl) = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > max_bytes {
            return Err(IMessageError::Protocol(format!(
                "MMCS response Content-Length {cl} exceeds limit {max_bytes}"
            )));
        }
    }
    let mut buf = Vec::new();
    resp.into_reader()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| IMessageError::Network(format!("MMCS response read: {e}")))?;
    if buf.len() > max_bytes {
        return Err(IMessageError::Protocol(format!(
            "MMCS response exceeded limit of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

pub(crate) fn random_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode_upper(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ---------------------------------------------------------------------------
// V1 AES-256-CTR Crypto
// ---------------------------------------------------------------------------

/// AES-256-CTR encryption/decryption (big-endian 128-bit counter).
pub fn aes256_ctr_crypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new_from_slice(key).expect("32-byte AES-256 key");
    let mut ctr = u128::from_be_bytes(*iv);
    let mut out = Vec::with_capacity(data.len());
    let mut block = [0u8; 16];

    for chunk in data.chunks(16) {
        block = ctr.to_be_bytes();
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut block);
        cipher.encrypt_block(ga);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    block.zeroize();
    out
}

/// Decrypt an MMCS V1 iMessage attachment ciphertext using AES-256-CTR with zero IV.
pub fn decrypt_v1_attachment(decryption_key: &[u8; 32], ciphertext: &[u8]) -> Vec<u8> {
    aes256_ctr_crypt(decryption_key, &[0u8; 16], ciphertext)
}

// ---------------------------------------------------------------------------
// V2 Encrypted Chunk Manifest (`PCSMMCS2`)
// ---------------------------------------------------------------------------

/// Encrypt a [`mmcs_proto::V2ManifestChunk`] using `HKDF-SHA256(salt="PCSMMCS2", manifest_key, "", 64)`
/// and RFC 5297 AES-256-SIV with Apple's wire framing:
/// `[0x04][iv (16 B)][aes_256_siv_ct]` and SIV AAD `[iv, [0x04]]`.
pub fn encrypt_v2_manifest(
    manifest_key: &[u8],
    manifest: &mmcs_proto::V2ManifestChunk,
) -> Result<Vec<u8>> {
    if manifest_key.is_empty() {
        return Err(IMessageError::Crypto("empty V2 manifest key".into()));
    }
    let siv_key = Zeroizing::new(pcs::hkdf_sha256(Some(b"PCSMMCS2"), manifest_key, b"", 64));
    let mut cipher = CmacSiv::<aes9::Aes256>::new_from_slice(&siv_key)
        .map_err(|e| IMessageError::Crypto(format!("MMCS V2 AES-SIV key: {e}")))?;
    let encoded = manifest.encode_to_vec();
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let ver = [0x04u8];
    let headers: [&[u8]; 2] = [&iv, &ver];
    let ct = cipher
        .encrypt(&headers, &encoded)
        .map_err(|_| IMessageError::Crypto("MMCS V2 manifest AES-SIV encrypt failed".into()))?;
    let mut out = Vec::with_capacity(1 + 16 + ct.len());
    out.push(0x04);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt an encrypted MMCS V2 manifest blob (`[0x04][iv (16 B)][aes_256_siv_ct]`)
/// using `HKDF-SHA256(salt="PCSMMCS2", manifest_key, "", 64)` and RFC 5297 AES-256-SIV,
/// then decode the [`mmcs_proto::V2ManifestChunk`] protobuf.
pub fn decrypt_v2_manifest(
    manifest_key: &[u8],
    encrypted_manifest: &[u8],
) -> Result<mmcs_proto::V2ManifestChunk> {
    if manifest_key.is_empty() {
        return Err(IMessageError::Crypto("empty V2 manifest key".into()));
    }
    if encrypted_manifest.len() < 17 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 manifest too short ({} bytes)",
            encrypted_manifest.len()
        )));
    }
    let siv_key = Zeroizing::new(pcs::hkdf_sha256(Some(b"PCSMMCS2"), manifest_key, b"", 64));
    let mut cipher = CmacSiv::<aes9::Aes256>::new_from_slice(&siv_key)
        .map_err(|e| IMessageError::Crypto(format!("MMCS V2 AES-SIV key: {e}")))?;
    let headers: [&[u8]; 2] = [&encrypted_manifest[1..17], &encrypted_manifest[..1]];
    let pt = cipher
        .decrypt(&headers, &encrypted_manifest[17..])
        .map_err(|_| IMessageError::Crypto("MMCS V2 manifest AES-SIV decrypt failed".into()))?;
    mmcs_proto::V2ManifestChunk::decode(pt.as_slice())
        .map_err(|e| IMessageError::Protocol(format!("MMCS V2 manifest protobuf: {e}")))
}

/// Encrypt a single MMCS V2 chunk with its 33-byte chunk key (`0x04 || 32 B`).
///
/// Derives `(sig_hmac, iv_hmac, ctr_key) = HKDF-SHA256(None, key[1..33], "signature-key", 96)`,
/// computes `chunk_id_40b = HMAC-SHA256(sig_hmac, plaintext) || u32le(len) || 0u32le`,
/// computes `iv = HMAC-SHA256(iv_hmac, chunk_id_40b)[..16]`, and encrypts with AES-256-CTR.
///
/// Returns `(ciphertext, chunk_id_40b)`.
pub fn encrypt_v2_chunk(chunk_key_33: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 40])> {
    if chunk_key_33.len() != 33 || chunk_key_33[0] != 0x04 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 chunk key must be 33 bytes starting with 0x04, got {} bytes",
            chunk_key_33.len()
        )));
    }
    let len_u32 = u32::try_from(plaintext.len())
        .map_err(|_| IMessageError::Protocol("MMCS V2 chunk exceeds u32 length".into()))?;

    let okm = Zeroizing::new(pcs::hkdf_sha256(
        None,
        &chunk_key_33[1..33],
        b"signature-key",
        96,
    ));
    let sig_hmac = &okm[0..32];
    let iv_hmac = &okm[32..64];
    let mut ctr_key = Zeroizing::new([0u8; 32]);
    ctr_key.copy_from_slice(&okm[64..96]);

    // 40-byte chunk ID: 32-byte HMAC-SHA256(sig_hmac, SHA256(plaintext)) || u32le(len) || 0u32le
    let pt_hash = Sha256::digest(plaintext);
    let mut sig_mac =
        <HmacSha256 as Mac>::new_from_slice(sig_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    sig_mac.update(&pt_hash);
    let mac_bytes = sig_mac.finalize().into_bytes();

    let mut chunk_id = [0u8; 40];
    chunk_id[0..32].copy_from_slice(&mac_bytes);
    chunk_id[32..36].copy_from_slice(&len_u32.to_le_bytes());

    let mut iv_mac =
        <HmacSha256 as Mac>::new_from_slice(iv_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    iv_mac.update(&chunk_id);
    let iv_full = iv_mac.finalize().into_bytes();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_full[..16]);

    let ct = aes256_ctr_crypt(&ctr_key, &iv, plaintext);
    Ok((ct, chunk_id))
}

/// Decrypt and MAC-verify a single MMCS V2 chunk using its 33-byte chunk key (`0x04 || 32 B`)
/// and chunk ID / checksum.
///
/// Performs a mandatory constant-time 32-byte HMAC-SHA256 verification before returning
/// plaintext; zeroizes decrypted bytes on verification failure.
pub fn decrypt_v2_chunk(
    chunk_key_33: &[u8],
    chunk_id: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    decrypt_v2_chunk_with_len(chunk_key_33, chunk_id, ciphertext, None)
}

fn decrypt_v2_chunk_with_len(
    chunk_key_33: &[u8],
    chunk_id: &[u8],
    ciphertext: &[u8],
    orig_len: Option<u32>,
) -> Result<Vec<u8>> {
    if chunk_key_33.len() != 33 || chunk_key_33[0] != 0x04 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 chunk key must be 33 bytes starting with 0x04, got {} bytes",
            chunk_key_33.len()
        )));
    }
    let ct_len_u32 = u32::try_from(ciphertext.len())
        .map_err(|_| IMessageError::Protocol("MMCS V2 chunk exceeds u32 length".into()))?;
    let target_len = orig_len.unwrap_or(ct_len_u32);

    let mut chunk_id_40 = [0u8; 40];
    let mac_len: usize;
    match chunk_id.len() {
        40 => {
            chunk_id_40.copy_from_slice(chunk_id);
            mac_len = 32;
        }
        41 => {
            chunk_id_40.copy_from_slice(&chunk_id[1..41]);
            mac_len = 32;
        }
        33 => {
            chunk_id_40[0..32].copy_from_slice(&chunk_id[1..33]);
            chunk_id_40[32..36].copy_from_slice(&ct_len_u32.to_le_bytes());
            mac_len = 32;
        }
        32 => {
            chunk_id_40[0..32].copy_from_slice(chunk_id);
            chunk_id_40[32..36].copy_from_slice(&ct_len_u32.to_le_bytes());
            mac_len = 32;
        }
        21 => {
            // Apple PCSMMCS2 truncated 20-byte MAC prefixed with 0x04
            chunk_id_40[0..20].copy_from_slice(&chunk_id[1..21]);
            chunk_id_40[32..36].copy_from_slice(&ct_len_u32.to_le_bytes());
            mac_len = 20;
        }
        other => {
            return Err(IMessageError::Crypto(format!(
                "MMCS V2 invalid chunk ID length: {other}"
            )));
        }
    }

    let declared_len = u32::from_le_bytes([
        chunk_id_40[32],
        chunk_id_40[33],
        chunk_id_40[34],
        chunk_id_40[35],
    ]);
    if declared_len != ct_len_u32 {
        return Err(IMessageError::Crypto(format!(
            "MMCS V2 chunk length mismatch: chunk_id declares {declared_len}, got {ct_len_u32}"
        )));
    }
    if target_len as usize > MAX_MMCS_DOWNLOAD_BYTES {
        return Err(IMessageError::Protocol(format!(
            "MMCS V2 chunk target_len {target_len} exceeds cap"
        )));
    }

    let okm = Zeroizing::new(pcs::hkdf_sha256(
        None,
        &chunk_key_33[1..33],
        b"signature-key",
        96,
    ));
    let sig_hmac = &okm[0..32];
    let iv_hmac = &okm[32..64];
    let mut ctr_key = Zeroizing::new([0u8; 32]);
    ctr_key.copy_from_slice(&okm[64..96]);

    let mut iv_mac =
        <HmacSha256 as Mac>::new_from_slice(iv_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    iv_mac.update(&chunk_id_40);
    let iv_full = iv_mac.finalize().into_bytes();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_full[..16]);

    let mut plaintext = aes256_ctr_crypt(&ctr_key, &iv, ciphertext);
    plaintext.resize(target_len as usize, 0);

    // Mandatory constant-time MAC verification over SHA-256(plaintext).
    let pt_hash = Sha256::digest(&plaintext);
    let mut sig_mac =
        <HmacSha256 as Mac>::new_from_slice(sig_hmac).expect("HMAC-SHA256 accepts 32-byte key");
    sig_mac.update(&pt_hash);
    let actual_mac = sig_mac.finalize().into_bytes();
    let mut diff: u8 = 0;
    for i in 0..mac_len {
        diff |= actual_mac[i] ^ chunk_id_40[i];
    }
    if diff != 0 {
        plaintext.zeroize();
        return Err(IMessageError::Crypto(
            "MMCS V2 chunk MAC verification failed".into(),
        ));
    }

    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// CloudKit Record Asset Crypto (AES-KW + AES-128-CFB)
// ---------------------------------------------------------------------------

/// Unwrap a 24-byte `asset.protection_info` blob using `kdf_ctr_hmac(record_key, "wrapping key wrap me")`
/// via RFC 3394 AES-128 Key Unwrap to obtain the 16-byte `clearAssetKey`.
pub fn unwrap_asset_key(
    record_key: &[u8],
    asset_protection_info: &[u8],
) -> Result<Zeroizing<[u8; 16]>> {
    if asset_protection_info.len() != 24 {
        return Err(IMessageError::Crypto(format!(
            "CloudKit asset.protection_info must be 24 bytes, got {}",
            asset_protection_info.len()
        )));
    }
    let wrap_key = pcs::derive_wrapping_key(record_key);
    let unwrapped = Zeroizing::new(pcs_zone::aes_key_unwrap(
        &wrap_key[..],
        asset_protection_info,
    )?);
    if unwrapped.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "unwrapped clearAssetKey expected 16 bytes, got {}",
            unwrapped.len()
        )));
    }
    let mut clear_key = Zeroizing::new([0u8; 16]);
    clear_key.copy_from_slice(&unwrapped);
    Ok(clear_key)
}

/// Unwrap a CloudKit MMCS chunk `encryption_key` (`0x02 || 24 B` AES-KW wrapped under
/// `clear_asset_key`, raw 24 B AES-KW, or `0x01 || 16 B` clear key).
pub fn unwrap_chunk_key(
    clear_asset_key: &[u8; 16],
    chunk_encryption_key: &[u8],
) -> Result<Zeroizing<[u8; 16]>> {
    let mut out = Zeroizing::new([0u8; 16]);
    match chunk_encryption_key.len() {
        25 if chunk_encryption_key[0] == 0x02 => {
            let raw = Zeroizing::new(pcs_zone::aes_key_unwrap(
                clear_asset_key,
                &chunk_encryption_key[1..25],
            )?);
            out.copy_from_slice(&raw[..16]);
            Ok(out)
        }
        24 => {
            let raw = Zeroizing::new(pcs_zone::aes_key_unwrap(
                clear_asset_key,
                chunk_encryption_key,
            )?);
            out.copy_from_slice(&raw[..16]);
            Ok(out)
        }
        17 if chunk_encryption_key[0] == 0x01 => {
            out.copy_from_slice(&chunk_encryption_key[1..17]);
            Ok(out)
        }
        other => Err(IMessageError::Crypto(format!(
            "unsupported CloudKit chunk encryption_key format ({other} bytes)"
        ))),
    }
}

/// AES-128-CFB-128 decryption with zero IV (`IV = [0u8; 16]`) per NIST SP 800-38A §6.3.
pub fn decrypt_aes128_cfb_zero_iv(key: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(key).expect("16-byte AES-128 key");
    let mut feedback = [0u8; 16];
    let mut keystream = [0u8; 16];
    let mut out = Vec::with_capacity(ciphertext.len());

    for block in ciphertext.chunks(16) {
        keystream = feedback;
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut keystream);
        cipher.encrypt_block(ga);
        for (i, &c) in block.iter().enumerate() {
            out.push(c ^ keystream[i]);
        }
        if block.len() == 16 {
            feedback.copy_from_slice(block);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
    out
}

/// AES-128-CFB-128 encryption with zero IV (`IV = [0u8; 16]`).
pub fn encrypt_aes128_cfb_zero_iv(key: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(key).expect("16-byte AES-128 key");
    let mut feedback = [0u8; 16];
    let mut keystream = [0u8; 16];
    let mut out = Vec::with_capacity(plaintext.len());

    for block in plaintext.chunks(16) {
        keystream = feedback;
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut keystream);
        cipher.encrypt_block(ga);
        let mut ct_block = [0u8; 16];
        for (i, &p) in block.iter().enumerate() {
            let c = p ^ keystream[i];
            ct_block[i] = c;
            out.push(c);
        }
        if block.len() == 16 {
            feedback.copy_from_slice(&ct_block);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
    out
}

// ---------------------------------------------------------------------------
// MMCS HTTP Transfer Helpers (AuthorizeGet, Container Fetch, V1/V2/Record)
// ---------------------------------------------------------------------------

/// Execute `POST {mmcs_url}/{owner}/authorizeGet` and decode [`mmcs_proto::AuthorizeGetResponse`].
pub fn authorize_get(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    protocol_flags: u32,
) -> Result<mmcs_proto::AuthorizeGetResponse> {
    validate_apple_mmcs_url(mmcs_url, cfg.allow_insecure_http)?;
    validate_path_segment(mmcs_owner, "owner")?;

    let base = mmcs_url.trim_end_matches('/');
    let has_path = base
        .split_once("://")
        .map(|(_, rest)| rest.contains('/'))
        .unwrap_or(false);
    let url = if has_path {
        format!("{base}/authorizeGet")
    } else {
        format!("{base}/{mmcs_owner}/authorizeGet")
    };
    validate_apple_mmcs_url(&url, cfg.allow_insecure_http)?;

    let body = mmcs_proto::AuthorizeGet {
        data: vec![mmcs_proto::authorize_get::GetData {
            sig: signature.to_vec(),
            token: auth_token.to_string(),
        }],
        protocol_flags,
    }
    .encode_to_vec();

    let sig_hex = hex::encode(signature);
    let auth_header = format!("{sig_hex} {auth_token}");

    let resp = agent
        .post(&url)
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
        .map_err(|e| IMessageError::Network(format!("MMCS authorizeGet: {e}")))?;

    let raw = read_bounded(resp, MAX_MMCS_META_BYTES)?;
    let parsed = mmcs_proto::AuthorizeGetResponse::decode(raw.as_slice())
        .map_err(|e| IMessageError::Protocol(format!("MMCS AuthorizeGetResponse decode: {e}")))?;
    if let Some(err) = &parsed.error {
        let reason = err
            .detail
            .as_ref()
            .map(|d| d.reason.as_str())
            .unwrap_or("unknown");
        return Err(IMessageError::Protocol(format!(
            "MMCS authorizeGet error: {reason}"
        )));
    }
    Ok(parsed)
}

fn fetch_container_bytes(
    agent: &ureq::Agent,
    container: &mmcs_proto::Container,
    user_agent: Option<&str>,
    allow_insecure_http: bool,
) -> Result<Vec<u8>> {
    let http_req = container
        .request
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("MMCS container missing HttpRequest".into()))?;
    let url = build_container_url(http_req, allow_insecure_http)?;
    let method = if http_req.method.is_empty() {
        "GET"
    } else {
        http_req.method.as_str()
    };
    let mut req = agent.request(method, &url);
    if let Some(ua) = user_agent {
        req = req.set("User-Agent", ua);
    }
    for h in &http_req.headers {
        if !h.name.is_empty()
            && !h.name.contains('\r')
            && !h.name.contains('\n')
            && !h.value.contains('\r')
            && !h.value.contains('\n')
        {
            req = req.set(&h.name, &h.value);
        }
    }
    if !container.auth_part1.is_empty() || !container.auth_part2.is_empty() {
        let auth = if container.auth_part2.is_empty() {
            container.auth_part1.clone()
        } else {
            format!("{} {}", container.auth_part1, container.auth_part2)
        };
        req = req.set("X-Apple-mmcs-Auth", &auth);
    }
    let resp = req
        .call()
        .map_err(|e| IMessageError::Network(format!("MMCS container GET: {e}")))?;
    read_bounded(resp, MAX_MMCS_DOWNLOAD_BYTES)
}

fn slice_container_chunk<'a>(
    container_bytes: &'a [u8],
    chunk: &mmcs_proto::container::ChunkWrapper,
) -> Result<&'a [u8]> {
    let (offset, size) = if let Some(enc) = &chunk.encryption {
        (enc.offset as usize, enc.size as usize)
    } else if let Some(meta) = &chunk.meta {
        (
            usize::try_from(meta.offset)
                .map_err(|_| IMessageError::Protocol("MMCS chunk offset overflow".into()))?,
            usize::try_from(meta.size)
                .map_err(|_| IMessageError::Protocol("MMCS chunk size overflow".into()))?,
        )
    } else {
        return Err(IMessageError::Protocol(
            "MMCS chunk wrapper missing metadata".into(),
        ));
    };
    let end = offset
        .checked_add(size)
        .ok_or_else(|| IMessageError::Protocol("MMCS chunk slice overflow".into()))?;
    if end > container_bytes.len() {
        return Err(IMessageError::Protocol(format!(
            "MMCS chunk slice {offset}..{end} out of bounds (container {} bytes)",
            container_bytes.len()
        )));
    }
    Ok(&container_bytes[offset..end])
}

/// Download raw bytes from a direct pre-authorized MMCS V1 URL without decrypting.
pub fn download_raw_v1_direct(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
) -> Result<Vec<u8>> {
    validate_apple_mmcs_url(url, cfg.allow_insecure_http)?;
    let sig_hex = hex::encode_upper(signature);
    let auth_header = format!("{sig_hex} {mmcs_owner} {auth_token}");
    let resp = agent
        .get(url)
        .set("X-Apple-Request-UUID", &random_uuid_v4())
        .set("X-Apple-mmcs-Proto-Version", "4.0")
        .set("X-MMe-Client-Info", &cfg.mme_client_info)
        .set(
            "X-Apple-mmcs-DataClass",
            "com.apple.Dataclass.Messenger",
        )
        .set("X-Apple-mmcs-Auth", &auth_header)
        .set("User-Agent", &cfg.user_agent)
        .call()
        .map_err(|e| IMessageError::Network(format!("MMCS V1 direct GET: {e}")))?;
    read_bounded(resp, MAX_MMCS_DOWNLOAD_BYTES)
}

/// Download a direct pre-authorized MMCS V1 URL and decrypt with AES-256-CTR (zero IV).
pub fn download_v1_direct(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    decryption_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let ciphertext = download_raw_v1_direct(agent, cfg, url, mmcs_owner, signature, auth_token)?;
    Ok(decrypt_v1_attachment(decryption_key, &ciphertext))
}

/// Download and assemble raw MMCS V1 bytes from an already-decoded
/// [`mmcs_proto::AuthorizeGetResponse`] without applying AES-256-CTR decryption.
pub fn download_raw_attachment_from_response(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
) -> Result<Vec<u8>> {
    let body = auth_resp
        .body
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("MMCS AuthorizeGetResponse missing body".into()))?;
    let refs = body
        .references
        .first()
        .ok_or_else(|| IMessageError::Protocol("MMCS AuthorizeGetResponse has no references".into()))?;

    let mut container_cache: Vec<Option<Vec<u8>>> = vec![None; body.containers.len()];
    let mut assembled = Vec::new();
    for cref in &refs.chunk_references {
        let cidx = cref.container_index as usize;
        let kidx = cref.chunk_index as usize;
        let container = body.containers.get(cidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS container_index {cidx} out of range"))
        })?;
        if container_cache[cidx].is_none() {
            container_cache[cidx] = Some(fetch_container_bytes(
                agent,
                container,
                Some(&cfg.user_agent),
                cfg.allow_insecure_http,
            )?);
        }
        let chunk_wrapper = container.chunks.get(kidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS chunk_index {kidx} out of range"))
        })?;
        let raw_chunk = slice_container_chunk(container_cache[cidx].as_ref().unwrap(), chunk_wrapper)?;
        if assembled.len().saturating_add(raw_chunk.len()) > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(IMessageError::Protocol(
                "MMCS V1 assembled attachment exceeds size limit".into(),
            ));
        }
        assembled.extend_from_slice(raw_chunk);
    }

    Ok(assembled)
}

/// Download and decrypt a V1 MMCS attachment from an already-decoded
/// [`mmcs_proto::AuthorizeGetResponse`].
pub fn download_attachment_from_response(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    decryption_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let ciphertext = download_raw_attachment_from_response(agent, cfg, auth_resp)?;
    Ok(decrypt_v1_attachment(decryption_key, &ciphertext))
}

/// Download and assemble raw iMessage V1 MMCS bytes (`AuthorizeGet` + chunk assembly,
/// falling back to direct GET) without applying AES-256-CTR decryption.
pub fn download_raw_attachment(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
) -> Result<Vec<u8>> {
    validate_apple_mmcs_url(mmcs_url, cfg.allow_insecure_http)?;
    let auth_resp = match authorize_get(agent, cfg, mmcs_url, mmcs_owner, signature, auth_token, 81)
    {
        Ok(r) => r,
        Err(_) => {
            return download_raw_v1_direct(
                agent, cfg, mmcs_url, mmcs_owner, signature, auth_token,
            );
        }
    };
    download_raw_attachment_from_response(agent, cfg, &auth_resp)
}

/// Download and decrypt an iMessage V1 MMCS attachment (`AuthorizeGet` + chunk assembly
/// + AES-256-CTR with zero IV; falls back to direct GET when `mmcs_url` is a pre-authorized
/// object URL).
pub fn download_attachment(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    signature: &[u8],
    auth_token: &str,
    decryption_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let ciphertext = download_raw_attachment(agent, cfg, mmcs_url, mmcs_owner, signature, auth_token)?;
    Ok(decrypt_v1_attachment(decryption_key, &ciphertext))
}

/// Download and decrypt an MMCS V2 attachment using its encrypted chunk manifest
/// (`PCSMMCS2` AES-SIV + per-chunk `signature-key` HKDF + 40-byte chunk-ID HMAC IV
/// + mandatory MAC verification).
pub fn download_asset_v2(
    agent: &ureq::Agent,
    cfg: &crate::mmcs_upload::MmcsConfig,
    mmcs_url: &str,
    mmcs_owner: &str,
    file_signature: &[u8],
    auth_token: &str,
    manifest_key: &[u8],
) -> Result<Vec<u8>> {
    let auth_resp =
        authorize_get(agent, cfg, mmcs_url, mmcs_owner, file_signature, auth_token, 81)?;
    decrypt_v2_from_response(
        agent,
        manifest_key,
        &auth_resp,
        Some(file_signature),
        Some(&cfg.user_agent),
        cfg.allow_insecure_http,
    )
}

/// Decrypt an MMCS V2 (`PCSMMCS2`) attachment from an already-fetched [`mmcs_proto::AuthorizeGetResponse`].
pub fn decrypt_v2_from_response(
    agent: &ureq::Agent,
    manifest_key: &[u8],
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    file_signature: Option<&[u8]>,
    user_agent: Option<&str>,
    allow_insecure_http: bool,
) -> Result<Vec<u8>> {
    let body = auth_resp
        .body
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("MMCS V2 AuthorizeGetResponse missing body".into()))?;
    let refs = file_signature
        .and_then(|sig| body.references.iter().find(|r| r.file_checksum == sig))
        .or_else(|| body.references.first())
        .ok_or_else(|| IMessageError::Protocol("MMCS V2 response missing chunk references".into()))?;

    let mut container_cache: Vec<Option<Vec<u8>>> = vec![None; body.containers.len()];

    let mut load_chunk = |cidx: usize,
                          kidx: usize|
     -> Result<(Vec<u8>, mmcs_proto::container::ChunkWrapper)> {
        let container = body.containers.get(cidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS V2 container_index {cidx} out of range"))
        })?;
        if container_cache[cidx].is_none() {
            container_cache[cidx] = Some(fetch_container_bytes(
                agent,
                container,
                user_agent,
                allow_insecure_http,
            )?);
        }
        let wrapper = container.chunks.get(kidx).ok_or_else(|| {
            IMessageError::Protocol(format!("MMCS V2 chunk_index {kidx} out of range"))
        })?;
        let bytes = slice_container_chunk(container_cache[cidx].as_ref().unwrap(), wrapper)?;
        Ok((bytes.to_vec(), wrapper.clone()))
    };

    // 1. Fetch and decrypt V2 manifest chunk.
    let manifest_ref = refs.manifest_reference.as_ref().ok_or_else(|| {
        IMessageError::Protocol("MMCS V2 response missing manifest_reference".into())
    })?;
    let (enc_manifest, _) = load_chunk(
        manifest_ref.container_index as usize,
        manifest_ref.chunk_index as usize,
    )?;
    let manifest_chunk = decrypt_v2_manifest(manifest_key, &enc_manifest)?;
    let manifest_item = manifest_chunk
        .item
        .ok_or_else(|| IMessageError::Protocol("MMCS V2 manifest missing item".into()))?;

    if manifest_item.chunks.len() != refs.chunk_references.len() {
        return Err(IMessageError::Protocol(format!(
            "MMCS V2 manifest chunk count {} != reference count {}",
            manifest_item.chunks.len(),
            refs.chunk_references.len()
        )));
    }

    // 2. Fetch, decrypt, and MAC-verify every chunk.
    let mut plaintext = Vec::new();
    for (entry, cref) in manifest_item.chunks.iter().zip(refs.chunk_references.iter()) {
        let (ct_chunk, wrapper) = load_chunk(cref.container_index as usize, cref.chunk_index as usize)?;
        let chunk_id = wrapper
            .meta
            .as_ref()
            .map(|m| m.checksum.as_slice())
            .unwrap_or(&[]);
        let orig_len = if entry.chunk_len.len() >= 4 {
            Some(u32::from_le_bytes(entry.chunk_len[..4].try_into().unwrap()))
        } else {
            None
        };
        let pt_chunk = decrypt_v2_chunk_with_len(&entry.key, chunk_id, &ct_chunk, orig_len)?;
        if plaintext.len().saturating_add(pt_chunk.len()) > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(IMessageError::Protocol(
                "MMCS V2 assembled attachment exceeds size limit".into(),
            ));
        }
        plaintext.extend_from_slice(&pt_chunk);
    }

    Ok(plaintext)
}

/// Decrypt a CloudKit record's asset from an already-fetched [`mmcs_proto::AuthorizeGetResponse`]
/// and `asset.protection_info` using `record_key` -> `clearAssetKey` -> chunk key -> AES-128-CFB.
pub fn decrypt_record_asset_containers(
    agent: &ureq::Agent,
    record_key: &[u8],
    asset_protection_info: &[u8],
    auth_resp: &mmcs_proto::AuthorizeGetResponse,
    allow_insecure_http: bool,
) -> Result<Vec<u8>> {
    let clear_asset_key = unwrap_asset_key(record_key, asset_protection_info)?;
    let body = auth_resp
        .body
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("CloudKit asset response missing body".into()))?;
    let refs = body
        .references
        .first()
        .ok_or_else(|| IMessageError::Protocol("CloudKit asset response missing references".into()))?;

    let mut container_cache: Vec<Option<Vec<u8>>> = vec![None; body.containers.len()];
    let mut out = Vec::new();
    for cref in &refs.chunk_references {
        let cidx = cref.container_index as usize;
        let kidx = cref.chunk_index as usize;
        let container = body.containers.get(cidx).ok_or_else(|| {
            IMessageError::Protocol(format!("CloudKit asset container_index {cidx} out of range"))
        })?;
        if container_cache[cidx].is_none() {
            container_cache[cidx] = Some(fetch_container_bytes(
                agent,
                container,
                None,
                allow_insecure_http,
            )?);
        }
        let wrapper = container.chunks.get(kidx).ok_or_else(|| {
            IMessageError::Protocol(format!("CloudKit asset chunk_index {kidx} out of range"))
        })?;
        let ct_chunk = slice_container_chunk(container_cache[cidx].as_ref().unwrap(), wrapper)?;
        let enc_key_bytes = wrapper
            .meta
            .as_ref()
            .and_then(|m| m.encryption_key.as_deref())
            .ok_or_else(|| {
                IMessageError::Crypto("CloudKit asset chunk missing encryption_key".into())
            })?;
        let chunk_key = unwrap_chunk_key(&clear_asset_key, enc_key_bytes)?;
        let pt_chunk = decrypt_aes128_cfb_zero_iv(&chunk_key, ct_chunk);
        if out.len().saturating_add(pt_chunk.len()) > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(IMessageError::Protocol(
                "CloudKit record asset exceeds download size limit".into(),
            ));
        }
        out.extend_from_slice(&pt_chunk);
    }
    Ok(out)
}

/// Preferred CloudKit attachment asset field order when `field_name` is `None`.
/// Ensures Live Photo records containing both `avid` (`.mov`) and `lqa` (photo)
/// select `lqa` rather than `avid`.
const PREFERRED_ASSET_FIELDS: &[&str] = &["lqa", "a", "enc", "asset"];

fn select_record_asset<'a>(
    record: &'a crate::cloudkit_proto::Record,
    field_name: Option<&str>,
) -> Option<(String, &'a crate::cloudkit_proto::Asset)> {
    let mut candidates: Vec<(String, &'a crate::cloudkit_proto::Asset)> = Vec::new();
    for field in &record.record_field {
        let fname = field
            .identifier
            .as_ref()
            .and_then(|id| id.name.as_deref())
            .unwrap_or("");
        if let Some(target) = field_name {
            if fname != target {
                continue;
            }
        }
        let Some(val) = &field.value else { continue };
        if let Some(asset) = &val.asset_value {
            candidates.push((fname.to_string(), asset));
        } else if let Some(pkg) = &val.package_value {
            if let Some(asset) = pkg.sections.first().or(pkg.manifest.as_ref()) {
                candidates.push((fname.to_string(), asset));
            }
        }
    }
    if field_name.is_some() {
        return candidates.into_iter().next();
    }
    for &preferred in PREFERRED_ASSET_FIELDS {
        if let Some(found) = candidates.iter().find(|(name, _)| name == preferred) {
            return Some(found.clone());
        }
    }
    candidates.into_iter().next()
}

/// Fetch a CloudKit record with downloadable asset metadata, unwrap its
/// `asset.protection_info` under `record_key`, download its MMCS chunks, and
/// return `(field_name, decrypted_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn download_record_asset(
    agent: &ureq::Agent,
    ck: &crate::cloudkit::CloudKitClient,
    anisette: &mut dyn crate::anisette::AnisetteProvider,
    record_key: &[u8],
    zone_name: &str,
    owner_id: &str,
    record_name: &str,
    field_name: Option<&str>,
) -> Result<(String, Vec<u8>)> {
    let (record, bundled) =
        ck.fetch_record_with_assets(anisette, zone_name, owner_id, record_name, true)?;

    let (actual_field, asset) = select_record_asset(&record, field_name).ok_or_else(|| {
        IMessageError::CloudKit(format!(
            "record {record_name} in zone {zone_name} has no matching asset field"
        ))
    })?;

    // Inline unencrypted or pre-fetched data if present
    if let Some(inline) = asset.data.as_deref().filter(|d| !d.is_empty()) {
        return Ok((actual_field, inline.to_vec()));
    }

    let asset_pi = asset
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.as_deref());

    // Locate bundled AuthorizeGetResponse (preferred) or inline `download_request`.
    let bundled_auth_resp: Option<mmcs_proto::AuthorizeGetResponse> = asset
        .bundled_request_id
        .as_deref()
        .and_then(|bid| {
            bundled
                .iter()
                .find(|r| r.asset_id.as_deref() == Some(bid))
                .and_then(|r| r.body.as_deref())
                .and_then(|b| mmcs_proto::AuthorizeGetResponse::decode(b).ok())
        })
        .or_else(|| {
            asset
                .download_request
                .as_deref()
                .filter(|d| !d.is_empty())
                .and_then(|d| mmcs_proto::AuthorizeGetResponse::decode(d).ok())
        })
        .filter(|r| r.body.is_some());

    let auth_resp = if let Some(resp) = bundled_auth_resp {
        Some(resp)
    } else if let Some(base_url) = asset
        .download_base_url
        .as_deref()
        .or(asset.content_base_url.as_deref())
    {
        validate_apple_mmcs_url(base_url, false)?;
        let sig = asset.signature.as_deref().unwrap_or(&[]);
        let owner = asset.owner.as_deref().unwrap_or(owner_id);
        let token = asset.download_token.as_deref().unwrap_or("");
        if asset_pi.is_some() {
            let cfg = crate::mmcs_upload::MmcsConfig {
                mme_client_info: "<MacBookPro18,1> <macOS;15.0;24A335> <com.apple.cloudkit.CloudKitDaemon/2100 (com.apple.cloudd/2100)>".into(),
                user_agent: "CloudKitDaemon/2100".into(),
                mini_ua: "CloudKitDaemon/2100".into(),
                allow_insecure_http: false,
            };
            Some(authorize_get(agent, &cfg, base_url, owner, sig, token, 81)?)
        } else {
            let mut req = agent.get(base_url);
            if !token.is_empty() && !sig.is_empty() {
                let auth = format!("{} {}", hex::encode(sig), token);
                req = req.set("X-Apple-mmcs-Auth", &auth);
            }
            let resp = req
                .call()
                .map_err(|e| IMessageError::Network(format!("CloudKit asset GET: {e}")))?;
            let bytes = read_bounded(resp, MAX_MMCS_DOWNLOAD_BYTES)?;
            return Ok((actual_field, bytes));
        }
    } else {
        None
    };

    let auth_resp = auth_resp.ok_or_else(|| {
        IMessageError::CloudKit(format!(
            "record {record_name} asset {actual_field} has no bundled response or download URL"
        ))
    })?;

    let pi = asset_pi.ok_or_else(|| {
        IMessageError::CloudKit(format!(
            "record {record_name} asset {actual_field} missing protection_info"
        ))
    })?;

    let has_v2_manifest = auth_resp
        .body
        .as_ref()
        .and_then(|b| {
            let sig = asset.signature.as_deref();
            sig.and_then(|s| b.references.iter().find(|r| r.file_checksum == s))
                .or_else(|| b.references.first())
        })
        .is_some_and(|r| r.manifest_reference.is_some());

    if pi.len() == 24 && !has_v2_manifest {
        let pt = decrypt_record_asset_containers(agent, record_key, pi, &auth_resp, false)?;
        return Ok((actual_field, pt));
    }

    // Unwrap 32-byte PCSMMCS2 manifest key (raw 32 B, or 62 B PCS v3 with CKDWrappingContext AAD).
    let clear_key = if pi.len() == 32 {
        Zeroizing::new(pi.to_vec())
    } else {
        let fsig = asset
            .signature
            .as_deref()
            .ok_or_else(|| IMessageError::CloudKit("asset missing signature for AAD".into()))?;
        let rsig = asset.reference_signature.as_deref().ok_or_else(|| {
            IMessageError::CloudKit("asset missing reference_signature for AAD".into())
        })?;
        Zeroizing::new(pcs::unwrap_asset_key(
            record_key,
            zone_name,
            record_name,
            &actual_field,
            fsig,
            rsig,
            pi,
        )?)
    };

    if has_v2_manifest {
        let pt = decrypt_v2_from_response(
            agent,
            &clear_key,
            &auth_resp,
            asset.signature.as_deref(),
            Some("CloudKitDaemon/2100"),
            false,
        )?;
        return Ok((actual_field, pt));
    }

    if clear_key.len() == 16 {
        let mut ck16 = Zeroizing::new([0u8; 16]);
        ck16.copy_from_slice(&clear_key);
        let body = auth_resp
            .body
            .as_ref()
            .ok_or_else(|| IMessageError::Protocol("CloudKit asset response missing body".into()))?;
        let refs = asset
            .signature
            .as_deref()
            .and_then(|s| body.references.iter().find(|r| r.file_checksum == s))
            .or_else(|| body.references.first())
            .ok_or_else(|| IMessageError::Protocol("CloudKit asset response missing references".into()))?;
        let mut container_cache: Vec<Option<Vec<u8>>> = vec![None; body.containers.len()];
        let mut out = Vec::new();
        for cref in &refs.chunk_references {
            let cidx = cref.container_index as usize;
            let kidx = cref.chunk_index as usize;
            let container = body.containers.get(cidx).ok_or_else(|| {
                IMessageError::Protocol(format!("CloudKit asset container_index {cidx} out of range"))
            })?;
            if container_cache[cidx].is_none() {
                container_cache[cidx] = Some(fetch_container_bytes(agent, container, None, false)?);
            }
            let wrapper = container.chunks.get(kidx).ok_or_else(|| {
                IMessageError::Protocol(format!("CloudKit asset chunk_index {kidx} out of range"))
            })?;
            let ct_chunk = slice_container_chunk(container_cache[cidx].as_ref().unwrap(), wrapper)?;
            let enc_key_bytes = wrapper
                .meta
                .as_ref()
                .and_then(|m| m.encryption_key.as_deref())
                .ok_or_else(|| {
                    IMessageError::Crypto("CloudKit asset chunk missing encryption_key".into())
                })?;
            let chunk_key = unwrap_chunk_key(&ck16, enc_key_bytes)?;
            out.extend_from_slice(&decrypt_aes128_cfb_zero_iv(&chunk_key, ct_chunk));
        }
        return Ok((actual_field, out));
    }

    Err(IMessageError::Crypto(format!(
        "unsupported CloudKit asset key length {} without V2 manifest",
        clear_key.len()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_url_validation_rejects_ssrf_and_injections() {
        // Valid Apple MMCS hosts & URLs
        assert!(validate_apple_mmcs_host("p42-content.icloud.com").is_ok());
        assert!(validate_apple_mmcs_host("cvws.icloud-content.com").is_ok());
        assert!(validate_apple_mmcs_host("gateway.icloud.com").is_ok());
        assert!(validate_apple_mmcs_host("p1-assets.apple-cloudkit.com").is_ok());
        assert!(validate_apple_mmcs_url("https://p42-content.icloud.com/12345/authorizeGet", false).is_ok());

        // Host injection / SSRF vectors must be rejected
        for bad_host in [
            "",
            "evil.com",
            "icloud.com.evil.com",
            "evilicloud.com",
            "127.0.0.1",
            "169.254.169.254",
            "p42-content.icloud.com:443",
            "p42-content.icloud.com?foo=1",
            "p42-content.icloud.com#frag",
            "p42-content.icloud.com\r\nX-Inject: 1",
            "p42-content.icloud.com\\evil",
            "user@p42-content.icloud.com",
            ".icloud.com",
            "p42..icloud.com",
        ] {
            assert!(
                validate_apple_mmcs_host(bad_host).is_err(),
                "host should be rejected: {bad_host:?}"
            );
        }

        // URL vectors must be rejected
        for bad_url in [
            "http://p42-content.icloud.com/path",
            "https://evil.com/path",
            "https://169.254.169.254/latest/meta-data",
            "https://p42-content.icloud.com:8443/path",
            "https://p42-content.icloud.com/path#frag",
            "https://p42-content.icloud.com/path\r\nEvil: 1",
            "https://p42-content.icloud.com\\@evil.com/path",
            "https://user@p42-content.icloud.com/path",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_apple_mmcs_url(bad_url, false).is_err(),
                "url should be rejected: {bad_url:?}"
            );
        }

        // Loopback HTTP allowed ONLY when allow_insecure_http is true
        assert!(validate_apple_mmcs_url("http://127.0.0.1:18080/test", false).is_err());
        assert!(validate_apple_mmcs_url("http://127.0.0.1:18080/test", true).is_ok());
        assert!(validate_apple_mmcs_url("http://evil.com/test", true).is_err());
    }

    #[test]
    fn aes256_ctr_nist_sp800_38a_vector() {
        // NIST SP 800-38A Appendix F.5.5 CTR-AES256.Encrypt
        let key: [u8; 32] = hex::decode(
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let iv: [u8; 16] = hex::decode("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
            .unwrap()
            .try_into()
            .unwrap();
        let pt = hex::decode(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        )
        .unwrap();
        let expected_ct = hex::decode(
            "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5\
             2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
        )
        .unwrap();

        let ct = aes256_ctr_crypt(&key, &iv, &pt);
        assert_eq!(ct, expected_ct);
        let dec = aes256_ctr_crypt(&key, &iv, &ct);
        assert_eq!(dec, pt);
    }

    #[test]
    fn aes128_cfb_nist_sp800_38a_zero_iv_and_roundtrip() {
        let key = [0x2bu8; 16];
        let pt = b"CloudKit record asset chunk payload spanning multiple 16-byte AES blocks!";
        let ct = encrypt_aes128_cfb_zero_iv(&key, pt);
        assert_ne!(ct, pt);
        let dec = decrypt_aes128_cfb_zero_iv(&key, &ct);
        assert_eq!(dec, pt);
    }

    #[test]
    fn v2_manifest_and_chunk_crypto_roundtrip_and_mac_enforcement() {
        let manifest_key = [0x5au8; 32];
        let mut chunk_key = [0u8; 33];
        chunk_key[0] = 0x04;
        chunk_key[1..33].copy_from_slice(&[0x91u8; 32]);

        let chunk_pt = b"MMCS V2 encrypted chunk payload with full HMAC authentication";
        let (chunk_ct, chunk_id) = encrypt_v2_chunk(&chunk_key, chunk_pt).unwrap();
        assert_ne!(chunk_ct, chunk_pt);
        assert_eq!(
            u32::from_le_bytes(chunk_id[32..36].try_into().unwrap()) as usize,
            chunk_pt.len()
        );

        let manifest = mmcs_proto::V2ManifestChunk {
            item: Some(mmcs_proto::V2ManifestItem {
                chunks: vec![mmcs_proto::V2ManifestChunkEntry {
                    key: chunk_key.to_vec(),
                    chunk_len: (chunk_pt.len() as u32).to_le_bytes().to_vec(),
                }],
                checksum: Sha256::digest(chunk_pt).to_vec(),
            }),
        };
        let enc_manifest = encrypt_v2_manifest(&manifest_key, &manifest).unwrap();
        let dec_manifest = decrypt_v2_manifest(&manifest_key, &enc_manifest).unwrap();
        assert_eq!(dec_manifest, manifest);

        // Wrong manifest key must fail
        assert!(decrypt_v2_manifest(&[0x5bu8; 32], &enc_manifest).is_err());

        // Chunk decryption succeeds with valid chunk_id
        let dec_pt = decrypt_v2_chunk(&chunk_key, &chunk_id, &chunk_ct).unwrap();
        assert_eq!(dec_pt, chunk_pt);

        // Tampered ciphertext MUST fail mandatory full MAC verification
        let mut bad_ct = chunk_ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(decrypt_v2_chunk(&chunk_key, &chunk_id, &bad_ct).is_err());

        // Tampered MAC byte in chunk_id MUST fail
        let mut bad_id = chunk_id;
        bad_id[15] ^= 0x80;
        assert!(decrypt_v2_chunk(&chunk_key, &bad_id, &chunk_ct).is_err());

        // Wrong chunk key prefix fails
        let mut bad_key = chunk_key;
        bad_key[0] = 0x03;
        assert!(decrypt_v2_chunk(&bad_key, &chunk_id, &chunk_ct).is_err());

        // Apple PCSMMCS2 21-byte truncated (0x04 || 20B) and 33-byte (0x84 || 32B) chunk IDs
        let mut id21 = vec![0x04u8];
        id21.extend_from_slice(&chunk_id[0..20]);
        let mut id33 = vec![0x84u8];
        id33.extend_from_slice(&chunk_id[0..32]);
        assert_eq!(decrypt_v2_chunk(&chunk_key, &id33, &chunk_ct).unwrap(), chunk_pt);
        // 21-byte ID changes iv input (bytes 20..32 zeroed), so encrypt with 21B-compatible id40:
        let okm = pcs::hkdf_sha256(None, &chunk_key[1..33], b"signature-key", 96);
        let pt_hash = Sha256::digest(chunk_pt);
        let mut sm = <HmacSha256 as Mac>::new_from_slice(&okm[0..32]).unwrap();
        sm.update(&pt_hash);
        let full_mac = sm.finalize().into_bytes();
        let mut id21_wire = vec![0x04u8];
        id21_wire.extend_from_slice(&full_mac[..20]);
        let mut id40_trunc = [0u8; 40];
        id40_trunc[..20].copy_from_slice(&full_mac[..20]);
        id40_trunc[32..36].copy_from_slice(&(chunk_pt.len() as u32).to_le_bytes());
        let mut im = <HmacSha256 as Mac>::new_from_slice(&okm[32..64]).unwrap();
        im.update(&id40_trunc);
        let iv: [u8; 16] = im.finalize().into_bytes()[..16].try_into().unwrap();
        let ctr_key: [u8; 32] = okm[64..96].try_into().unwrap();
        let ct21 = aes256_ctr_crypt(&ctr_key, &iv, chunk_pt);
        assert_eq!(decrypt_v2_chunk(&chunk_key, &id21_wire, &ct21).unwrap(), chunk_pt);
        assert!(validate_apple_mmcs_host("gcs-us-00003.content-storage-download.googleapis.com").is_ok());
        assert!(validate_apple_mmcs_host("us-std-00001.s3.dualstack.us-east-1.amazonaws.com").is_ok());
        assert!(validate_apple_mmcs_host("us-std-00001.s3.us-east-1.amazonaws.com").is_ok());
        assert!(validate_apple_mmcs_host("applebucket.blob.core.windows.net").is_ok());
        assert!(validate_apple_mmcs_host("evil.amazonaws.com").is_err());
        assert!(validate_apple_mmcs_host("s3.dualstack.us-east-1.amazonaws.com").is_err());
    }

    #[test]
    fn cloudkit_record_asset_key_chain_roundtrip() {
        let record_key = [0x44u8; 16];
        let clear_asset_key = [0x77u8; 16];
        let chunk_key = [0x88u8; 16];

        // Wrap clearAssetKey under record_key via kdf_ctr_hmac("wrapping key wrap me") + AES-KW
        let wrap_key = pcs::derive_wrapping_key(&record_key);
        let asset_pi = pcs_zone::aes_key_wrap(&wrap_key[..], &clear_asset_key).unwrap();
        assert_eq!(asset_pi.len(), 24);

        // Wrap chunk_key under clearAssetKey with 0x02 prefix
        let mut wrapped_chunk_key = vec![0x02u8];
        wrapped_chunk_key
            .extend_from_slice(&pcs_zone::aes_key_wrap(&clear_asset_key, &chunk_key).unwrap());
        assert_eq!(wrapped_chunk_key.len(), 25);

        let pt = b"iCloud Messages CloudKit attachment binary content";
        let ct = encrypt_aes128_cfb_zero_iv(&chunk_key, pt);

        // Unwrap chain and decrypt
        let recovered_asset_key = unwrap_asset_key(&record_key, &asset_pi).unwrap();
        assert_eq!(&recovered_asset_key[..], &clear_asset_key);
        let recovered_chunk_key = unwrap_chunk_key(&recovered_asset_key, &wrapped_chunk_key).unwrap();
        assert_eq!(&recovered_chunk_key[..], &chunk_key);
        let dec = decrypt_aes128_cfb_zero_iv(&recovered_chunk_key, &ct);
        assert_eq!(dec, pt);
    }

    #[test]
    fn select_record_asset_prefers_lqa_over_avid() {
        use crate::cloudkit_proto as ckdp;
        let mk_field = |name: &str, data: &[u8]| ckdp::record::Field {
            identifier: Some(ckdp::record::field::Identifier {
                name: Some(name.to_string()),
            }),
            value: Some(ckdp::record::field::Value {
                asset_value: Some(ckdp::Asset {
                    data: Some(data.to_vec()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let rec = ckdp::Record {
            record_field: vec![
                mk_field("avid", b"mov-bytes"),
                mk_field("a", b"alt-bytes"),
                mk_field("lqa", b"jpeg-bytes"),
            ],
            ..Default::default()
        };
        let (fname, asset) = select_record_asset(&rec, None).unwrap();
        assert_eq!(fname, "lqa");
        assert_eq!(asset.data.as_deref(), Some(&b"jpeg-bytes"[..]));

        // Explicit field_name still wins when requested
        let (fname_explicit, _) = select_record_asset(&rec, Some("avid")).unwrap();
        assert_eq!(fname_explicit, "avid");

        // Falls back to `a` when `lqa` is absent
        let rec2 = ckdp::Record {
            record_field: vec![mk_field("avid", b"mov"), mk_field("a", b"photo")],
            ..Default::default()
        };
        let (fname2, _) = select_record_asset(&rec2, None).unwrap();
        assert_eq!(fname2, "a");
    }
}
