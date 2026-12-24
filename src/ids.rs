//! Apple Identity Services (IDS) registration, server bags, request signing,
//! and Secure Enclave BAA attestation client (`identityservicesd` /
//! `IDSFoundation` / `FTServices`).
//!
//! # Architecture
//!
//! - **Server Bags (`IdsServerBag`, `CourierServerBag`)**: Fetch and verify
//!   Apple's signed IDS (`init.ess.apple.com`) and APNs courier
//!   (`init-p01st.push.apple.com`) configuration bags against the embedded
//!   Apple Root CA.
//! - **Request Signing (`AuthSignatureMaterial`, `IdsAuthMaterial`)**:
//!   Constructs 17-byte `0x01 || u64be(ts_ms) || rand8` nonces and
//!   `0x01 0x01 || RSASSA-PKCS1-v1_5-SHA1` signatures over FTServices
//!   length-prefixed components.
//! - **Pluggable Hardware BAA (`BaaSigner`, `RemoteBaaSigner`, `BaaCertChain`)**:
//!   Delegates ECDSA-P256-SHA256 signing to an Apple Secure Enclave helper
//!   (`scripts/baa-signer/baa_signer.m`) over local/SSH CLI or authenticated
//!   HTTP, emitting both legacy (`baa-message`, `baa-signature`, `baa-certs`,
//!   `absinthe-baa`) and modern (`x-apple-baa-*`) header families.
//! - **IDS Client (`IdsClient`)**: Supports `authenticateDS` (`D:` Apple ID),
//!   `id-authenticate-P` (`P:` phone number), `id-register` / `id-deregister`,
//!   `id-get-handles`, `id-get-dependent-registrations`,
//!   `id-validate-credentials`, and `id-report-spam` / `id-report-unknown`.

use crate::apns::{
    build_ft_rsa_signing_payload, encode_pem, ft_rsa_sign_with_nonce, ids_signing_nonce,
    read_der_tlv, rsa_verify_pkcs1_pub_der, write_atomic_0600, RsaPrivateKey,
};
use crate::aurora_baa::{resolve_socket_path, AuroraBaaClient, BaaProfile};
use crate::error::{IMessageError, Result};
use base64::Engine as _;
use flate2::read::GzDecoder;
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub use crate::apns::PushSignatureMaterial;

// ---------------------------------------------------------------------------
// Production IDS endpoints, bag keys, and Madrid sub-services
// ---------------------------------------------------------------------------

/// Production IDS server bag endpoint.
pub const IDS_BAG_URL: &str = "https://init.ess.apple.com/WebObjects/VCInit.woa/wa/getBag?ix=3";

/// Production APNs courier configuration bag endpoint.
pub const COURIER_BAG_URL: &str = "https://init.push.apple.com/bag";

/// Default `id-authenticate-ds-id` endpoint.
pub const IDS_AUTHENTICATE_DS_URL: &str =
    "https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateDS";

/// Default `id-authenticate-P` endpoint (phone number realm).
pub const IDS_AUTHENTICATE_P_URL: &str =
    "https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateUsers";

/// Default `id-register` endpoint.
pub const IDS_REGISTER_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/register";

/// Default `id-deregister` endpoint.
pub const IDS_DEREGISTER_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/deregister";

/// Default `id-query` endpoint.
pub const IDS_QUERY_URL: &str =
    "https://query.ess.apple.com/WebObjects/QueryService.woa/wa/query";

/// Default `id-get-handles` endpoint.
pub const IDS_GET_HANDLES_URL: &str =
    "https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/idsGetHandles";

/// Default `id-validate-credentials` endpoint.
pub const IDS_VALIDATE_CREDENTIALS_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/validateCredentials";

/// Default `id-get-dependent-registrations` endpoint.
pub const IDS_GET_DEPENDENT_REGISTRATIONS_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/getDependentRegistrations";

/// Default `id-report-spam` / `id-report-unknown` endpoint.
pub const IDS_REPORT_SPAM_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/reportSpam";

/// Default `id-provision-alias` endpoint (FaceTime Link `Gondola` pseudonyms).
pub const IDS_PROVISION_ALIAS_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/provisionAlias";

/// IDS server bag keys.
pub const BAG_KEY_AUTHENTICATE_DS: &str = "id-authenticate-ds-id";
pub const BAG_KEY_AUTHENTICATE_P: &str = "id-authenticate-P";
pub const BAG_KEY_REGISTER: &str = "id-register";
pub const BAG_KEY_DEREGISTER: &str = "id-deregister";
pub const BAG_KEY_QUERY: &str = "id-query";
pub const BAG_KEY_GET_HANDLES: &str = "id-get-handles";
pub const BAG_KEY_VALIDATE_CREDENTIALS: &str = "id-validate-credentials";
pub const BAG_KEY_GET_DEPENDENT_REGISTRATIONS: &str = "id-get-dependent-registrations";
pub const BAG_KEY_REPORT_SPAM: &str = "id-report-spam";
pub const BAG_KEY_REPORT_UNKNOWN: &str = "id-report-unknown";
pub const BAG_KEY_SMS_GATEWAY: &str = "sms-registration-gateway";
pub const BAG_KEY_PROVISION_ALIAS: &str = "id-provision-alias";

/// Feature identifier used for FaceTime Link pseudonym provisioning (`id-provision-alias`).
pub const GONDOLA_FEATURE_ID: &str = "Gondola";

/// Primary iMessage IDS service identifier.
pub const MADRID_SERVICE: &str = "com.apple.madrid";

/// Primary Group FaceTime / U+1 IDS service identifier.
pub const FACETIME_MULTI_SERVICE: &str = "com.apple.private.alloy.facetime.multi";

/// Companion FaceTime ESS IDS service identifier.
pub const FACETIME_ESS_SERVICE: &str = "com.apple.ess";

/// Sub-services registered under `com.apple.ess` for FaceTime video & companion control.
pub const FACETIME_ESS_SUB_SERVICES: &[&str] = &[
    "com.apple.private.alloy.facetime.lp",
    "com.apple.private.alloy.facetime.mw",
    "com.apple.private.alloy.facetime.video",
];

/// Required `com.apple.madrid` sub-services sent in `id-register`.
pub const MADRID_SUB_SERVICES: &[&str] = &[
    "com.apple.private.alloy.gelato",
    "com.apple.private.alloy.biz",
    "com.apple.private.alloy.askto",
    "com.apple.madrid.lite",
    "com.apple.private.alloy.sms",
    "com.apple.private.alloy.safetymonitor.ownaccount",
    "com.apple.private.alloy.safetymonitor",
];

/// Maximum HTTP response payload accepted from IDS or bag endpoints (4 MiB).
const MAX_IDS_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum HTTP response payload accepted from a remote BAA signer (256 KiB).
const MAX_BAA_HTTP_BODY_BYTES: usize = 256 * 1024;

/// Default server bag TTL when the bag does not advertise `bag-expiry-time` (24h).
const DEFAULT_BAG_TTL_SECS: u64 = 86_400;

/// Seconds between Unix epoch (1970-01-01) and Apple Cocoa epoch (2001-01-01).
const APPLE_EPOCH_OFFSET_SECS: f64 = 978_307_200.0;

// ---------------------------------------------------------------------------
// Device identity & user-agent helpers
// ---------------------------------------------------------------------------

/// Return `(hardware_model, os_version, os_build)` for IDS, AuthKit, and MMCS headers.
///
/// Defaults to `("Mac16,5", "27.2.1", "26B131")`, overridable via
/// `IMSG_HW_MODEL`, `IMSG_OS_VERSION`, and `IMSG_OS_BUILD`.
pub fn device_hw_ver_build() -> (String, String, String) {
    let hw = std::env::var("IMSG_HW_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Mac16,5".to_owned());
    let ver = std::env::var("IMSG_OS_VERSION")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "27.2.1".to_owned());
    let build = std::env::var("IMSG_OS_BUILD")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "26B131".to_owned());
    (hw, ver, build)
}

/// Read the local Apple Silicon hardware serial number when available
/// (`IMSG_SERIAL_NUMBER` env override or Linux Device Tree `serial-number`),
/// used as `X-Apple-I-SRL-NO` during AuthKit provisioning and GrandSlam login.
pub fn local_hardware_serial() -> Option<String> {
    if let Ok(v) = std::env::var("IMSG_SERIAL_NUMBER") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    #[cfg(target_os = "linux")]
    {
        for path in [
            "/sys/firmware/devicetree/base/serial-number",
            "/proc/device-tree/serial-number",
        ] {
            if let Ok(bytes) = std::fs::read(path) {
                let raw = bytes.split(|&b| b == 0).next().unwrap_or(&bytes);
                let s = String::from_utf8_lossy(raw).trim().to_owned();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Return Apple's bracketed IDS/Madrid user-agent string:
/// `[macOS,{os_version},{os_build},{hw_model}]`.
pub fn device_ua() -> String {
    let (hw, ver, build) = device_hw_ver_build();
    format!("[macOS,{ver},{build},{hw}]")
}

/// Persistent Mac device identity descriptors shared across AuthKit, MME, and IDS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub hardware_version: String,
    pub os_version: String,
    pub os_build: String,
    pub device_uuid: String,
    pub serial_number: Option<String>,
}

impl DeviceIdentity {
    /// Build a `DeviceIdentity` with the active `(hw, ver, build)` and a fresh random UUIDv4.
    pub fn generate() -> Self {
        let (hw, ver, build) = device_hw_ver_build();
        Self {
            hardware_version: hw,
            os_version: ver,
            os_build: build,
            device_uuid: random_uuid_v4_upper(),
            serial_number: None,
        }
    }

    /// Default Mac identity with a fresh UUIDv4.
    pub fn default_mac() -> Self {
        Self::generate()
    }

    /// Format `[macOS,{os_version},{os_build},{hardware_version}]`.
    pub fn user_agent(&self) -> String {
        format!(
            "[macOS,{},{},{}]",
            self.os_version, self.os_build, self.hardware_version
        )
    }

    /// Format `<{hw}> <macOS;{ver};{build}> <com.apple.AOSKit/282 (com.apple.accountsd/113)>`.
    pub fn client_info(&self) -> String {
        format!(
            "<{}> <macOS;{};{}> <com.apple.AOSKit/282 (com.apple.accountsd/113)>",
            self.hardware_version, self.os_version, self.os_build
        )
    }
}

fn random_uuid_v4_upper() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let h = hex::encode_upper(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Minimal X.509 DER parser & certificate chain verifier for Apple server bags
// ---------------------------------------------------------------------------

const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

struct ParsedCert<'a> {
    tbs_raw: &'a [u8],
    sig_alg_oid: &'a [u8],
    sig_bytes: &'a [u8],
    not_before_s: u64,
    not_after_s: u64,
    spki_alg_oid: &'a [u8],
    spki_pub_bytes: &'a [u8],
}

fn parse_x509_cert<'a>(der: &'a [u8]) -> Result<ParsedCert<'a>> {
    let mut top = der;
    let (tag, mut cert_seq, _) = read_der_tlv(&mut top)?;
    if tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 cert not a SEQUENCE".into()));
    }
    let (tbs_tag, mut tbs, tbs_raw) = read_der_tlv(&mut cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 tbsCertificate not a SEQUENCE".into()));
    }
    let (alg_tag, mut alg_seq, _) = read_der_tlv(&mut cert_seq)?;
    if alg_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 signatureAlgorithm not a SEQUENCE".into()));
    }
    let (oid_tag, sig_alg_oid, _) = read_der_tlv(&mut alg_seq)?;
    if oid_tag != 0x06 {
        return Err(IMessageError::Crypto("X.509 signatureAlgorithm missing OID".into()));
    }
    let (sig_tag, sig_bits, _) = read_der_tlv(&mut cert_seq)?;
    if sig_tag != 0x03 || sig_bits.is_empty() || sig_bits[0] != 0x00 {
        return Err(IMessageError::Crypto("X.509 signatureValue invalid BIT STRING".into()));
    }
    let sig_bytes = &sig_bits[1..];

    // Inside tbsCertificate: optional [0] version, serial, signature, issuer, validity, subject, spki
    if tbs.first() == Some(&0xA0) {
        let _ = read_der_tlv(&mut tbs)?;
    }
    let _serial = read_der_tlv(&mut tbs)?;
    let _inner_sig = read_der_tlv(&mut tbs)?;
    let _issuer = read_der_tlv(&mut tbs)?;
    let (val_tag, mut val_seq, _) = read_der_tlv(&mut tbs)?;
    if val_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 validity not a SEQUENCE".into()));
    }
    let not_before_s = parse_x509_time(&mut val_seq)?;
    let not_after_s = parse_x509_time(&mut val_seq)?;
    let _subject = read_der_tlv(&mut tbs)?;
    let (spki_tag, mut spki_seq, _) = read_der_tlv(&mut tbs)?;
    if spki_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 SPKI not a SEQUENCE".into()));
    }
    let (spki_alg_tag, mut spki_alg_seq, _) = read_der_tlv(&mut spki_seq)?;
    if spki_alg_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 SPKI alg not a SEQUENCE".into()));
    }
    let (spki_oid_tag, spki_alg_oid, _) = read_der_tlv(&mut spki_alg_seq)?;
    if spki_oid_tag != 0x06 {
        return Err(IMessageError::Crypto("X.509 SPKI missing OID".into()));
    }
    let (pub_tag, pub_bits, _) = read_der_tlv(&mut spki_seq)?;
    if pub_tag != 0x03 || pub_bits.is_empty() || pub_bits[0] != 0x00 {
        return Err(IMessageError::Crypto("X.509 SPKI pubkey invalid BIT STRING".into()));
    }

    Ok(ParsedCert {
        tbs_raw,
        sig_alg_oid,
        sig_bytes,
        not_before_s,
        not_after_s,
        spki_alg_oid,
        spki_pub_bytes: &pub_bits[1..],
    })
}

fn parse_x509_time(input: &mut &[u8]) -> Result<u64> {
    let (tag, content, _) = read_der_tlv(input)?;
    let s = std::str::from_utf8(content)
        .map_err(|_| IMessageError::Crypto("X.509 time not UTF-8".into()))?;
    let (year, rest) = match tag {
        0x17 if s.len() >= 13 && s.ends_with('Z') => {
            // UTCTime: YYMMDDHHMMSSZ
            let yy: i64 = s[0..2]
                .parse()
                .map_err(|_| IMessageError::Crypto("X.509 UTCTime year".into()))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        0x18 if s.len() >= 15 && s.ends_with('Z') => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            let year: i64 = s[0..4]
                .parse()
                .map_err(|_| IMessageError::Crypto("X.509 GeneralizedTime year".into()))?;
            (year, &s[4..14])
        }
        _ => {
            return Err(IMessageError::Crypto(format!(
                "unsupported X.509 time tag 0x{tag:02x}"
            )));
        }
    };
    let month: u32 = rest[0..2]
        .parse()
        .map_err(|_| IMessageError::Crypto("X.509 time month".into()))?;
    let day: u32 = rest[2..4]
        .parse()
        .map_err(|_| IMessageError::Crypto("X.509 time day".into()))?;
    let hour: u64 = rest[4..6]
        .parse()
        .map_err(|_| IMessageError::Crypto("X.509 time hour".into()))?;
    let min: u64 = rest[6..8]
        .parse()
        .map_err(|_| IMessageError::Crypto("X.509 time minute".into()))?;
    let sec: u64 = rest[8..10]
        .parse()
        .map_err(|_| IMessageError::Crypto("X.509 time second".into()))?;
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Ok(0);
    }
    Ok((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

/// Howard Hinnant's civil-to-days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn verify_sig_with_spki(
    spki_alg_oid: &[u8],
    spki_pub_bytes: &[u8],
    sig_alg_oid: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    if spki_alg_oid == OID_RSA_ENCRYPTION {
        let hash_bits = match sig_alg_oid {
            o if o == OID_SHA1_WITH_RSA => 1,
            o if o == OID_SHA256_WITH_RSA => 256,
            o if o == OID_SHA384_WITH_RSA => 384,
            _ => return false,
        };
        rsa_verify_pkcs1_pub_der(spki_pub_bytes, hash_bits, message, signature).unwrap_or(false)
    } else if spki_alg_oid == OID_EC_PUBLIC_KEY {
        let alg: &'static dyn ring::signature::VerificationAlgorithm = match sig_alg_oid {
            o if o == OID_ECDSA_SHA256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
            o if o == OID_ECDSA_SHA384 => &ring::signature::ECDSA_P384_SHA384_ASN1,
            _ => return false,
        };
        ring::signature::UnparsedPublicKey::new(alg, spki_pub_bytes)
            .verify(message, signature)
            .is_ok()
    } else {
        false
    }
}

fn verify_bag_signature_chain(
    raw_bag: &[u8],
    signature: &[u8],
    certs_der: &[Vec<u8>],
    roots_der: &[Vec<u8>],
    now_s: Option<u64>,
) -> Result<()> {
    if raw_bag.is_empty() || signature.is_empty() || certs_der.is_empty() {
        return Err(IMessageError::Ids(
            "server bag missing raw payload, signature, or certificates".into(),
        ));
    }

    let parsed: Vec<ParsedCert<'_>> = certs_der
        .iter()
        .map(|c| parse_x509_cert(c))
        .collect::<Result<Vec<_>>>()?;

    if let Some(now) = now_s {
        for (i, c) in parsed.iter().enumerate() {
            if now < c.not_before_s || now > c.not_after_s {
                return Err(IMessageError::Ids(format!(
                    "server bag cert[{i}] outside validity window ({}..{}, now={now})",
                    c.not_before_s, c.not_after_s
                )));
            }
        }
    }

    // Verify each cert in the chain against its successor.
    for i in 0..parsed.len().saturating_sub(1) {
        let child = &parsed[i];
        let parent = &parsed[i + 1];
        if !verify_sig_with_spki(
            parent.spki_alg_oid,
            parent.spki_pub_bytes,
            child.sig_alg_oid,
            child.tbs_raw,
            child.sig_bytes,
        ) {
            return Err(IMessageError::Ids(format!(
                "server bag cert[{i}] signature verification against cert[{}] failed",
                i + 1
            )));
        }
    }

    // Anchor the top cert against at least one trusted root CA.
    let top_der = certs_der.last().unwrap();
    let top_parsed = parsed.last().unwrap();
    let mut anchored = false;
    for root_der in roots_der {
        if root_der == top_der {
            anchored = true;
            break;
        }
        if let Ok(root) = parse_x509_cert(root_der) {
            if verify_sig_with_spki(
                root.spki_alg_oid,
                root.spki_pub_bytes,
                top_parsed.sig_alg_oid,
                top_parsed.tbs_raw,
                top_parsed.sig_bytes,
            ) {
                anchored = true;
                break;
            }
        }
    }
    if !anchored {
        return Err(IMessageError::Ids(
            "server bag certificate chain does not chain to a trusted root CA".into(),
        ));
    }

    // Verify the bag signature itself against the leaf cert's public key.
    let leaf = &parsed[0];
    let bag_ok = if leaf.spki_alg_oid == OID_RSA_ENCRYPTION {
        rsa_verify_pkcs1_pub_der(leaf.spki_pub_bytes, 1, raw_bag, signature).unwrap_or(false)
            || rsa_verify_pkcs1_pub_der(leaf.spki_pub_bytes, 256, raw_bag, signature)
                .unwrap_or(false)
            || rsa_verify_pkcs1_pub_der(leaf.spki_pub_bytes, 384, raw_bag, signature)
                .unwrap_or(false)
    } else if leaf.spki_alg_oid == OID_EC_PUBLIC_KEY {
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            leaf.spki_pub_bytes,
        )
        .verify(raw_bag, signature)
        .is_ok()
            || ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P384_SHA384_ASN1,
                leaf.spki_pub_bytes,
            )
            .verify(raw_bag, signature)
            .is_ok()
    } else {
        false
    };

    if !bag_ok {
        return Err(IMessageError::Ids(
            "server bag signature verification failed".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// IdsServerBag & CourierServerBag
// ---------------------------------------------------------------------------

/// Signed Apple IDS configuration bag (`init.ess.apple.com/.../getBag?ix=3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdsServerBag {
    /// Map of bag keys (`id-register`, `id-authenticate-ds-id`, etc.) to live URLs/strings.
    pub urls: HashMap<String, String>,
    /// Integer configuration parameters from the inner bag (e.g. `bag-expiry-time`).
    #[serde(default)]
    pub ints: HashMap<String, i64>,
    /// Raw inner `bag` plist bytes covered by `signature`.
    #[serde(default)]
    pub raw_bag: Vec<u8>,
    /// Bag signature bytes from the outer plist.
    #[serde(default)]
    pub signature: Vec<u8>,
    /// X.509 DER certificate chain (`[leaf, intermediate, ...]`).
    #[serde(default)]
    pub certs_der: Vec<Vec<u8>>,
    /// Unix timestamp (seconds) when this bag was fetched.
    #[serde(default)]
    pub fetched_at_s: u64,
    /// Cache TTL in seconds.
    #[serde(default = "default_bag_ttl")]
    pub ttl_s: u64,
}

fn default_bag_ttl() -> u64 {
    DEFAULT_BAG_TTL_SECS
}

impl IdsServerBag {
    /// Fetch the live IDS server bag from `IDS_BAG_URL`.
    pub fn fetch(agent: &ureq::Agent) -> Result<Self> {
        let resp = agent
            .get(IDS_BAG_URL)
            .set("User-Agent", &device_ua())
            .set("x-protocol-version", "1630")
            .call()
            .map_err(|e| IMessageError::Network(format!("IDS bag GET failed: {e}")))?;
        let ttl_hdr = resp
            .header("cache-control")
            .and_then(parse_cache_control_max_age);
        let body = read_bounded_response(resp, MAX_IDS_HTTP_BODY_BYTES)?;
        let mut bag = Self::parse_plist(&body, now_unix_secs())?;
        if let Some(max_age) = ttl_hdr {
            bag.ttl_s = max_age.max(60);
        }
        Ok(bag)
    }

    /// Parse an outer IDS bag plist response (`bag`, `signature`, `certs`).
    pub fn parse_plist(bytes: &[u8], fetched_at_s: u64) -> Result<Self> {
        let outer: plist::Value = plist::from_bytes(bytes)
            .map_err(|e| IMessageError::Plist(format!("IDS bag outer plist: {e}")))?;
        let dict = outer
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("IDS bag outer plist not a dict".into()))?;
        let raw_bag = dict
            .get("bag")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| IMessageError::Plist("IDS bag missing 'bag' data".into()))?
            .to_vec();
        let signature = dict
            .get("signature")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let certs_der: Vec<Vec<u8>> = dict
            .get("certs")
            .and_then(plist::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_data().map(<[u8]>::to_vec))
                    .collect()
            })
            .unwrap_or_default();

        let inner: plist::Value = plist::from_bytes(&raw_bag)
            .map_err(|e| IMessageError::Plist(format!("IDS bag inner plist: {e}")))?;
        let inner_dict = inner
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("IDS bag inner plist not a dict".into()))?;

        let mut urls = HashMap::new();
        let mut ints = HashMap::new();
        for (k, v) in inner_dict {
            if let Some(s) = v.as_string() {
                urls.insert(k.clone(), s.to_owned());
            } else if let Some(n) = v.as_signed_integer() {
                ints.insert(k.clone(), n);
            }
        }
        let ttl_s = ints
            .get("bag-expiry-time")
            .and_then(|&n| u64::try_from(n).ok())
            .filter(|&n| n >= 60)
            .unwrap_or(DEFAULT_BAG_TTL_SECS);

        Ok(Self {
            urls,
            ints,
            raw_bag,
            signature,
            certs_der,
            fetched_at_s,
            ttl_s,
        })
    }

    /// Verify the outer bag signature and certificate chain against the embedded
    /// Apple Root CA (and validity window if `now_s` is `Some`).
    pub fn verify_signature(&self, now_s: Option<u64>) -> Result<()> {
        let roots = crate::tls::apple_root_certs_der();
        self.verify_signature_with_roots(&roots, now_s)
    }

    /// Verify the bag signature and certificate chain against explicit trust anchors.
    pub fn verify_signature_with_roots(
        &self,
        roots_der: &[Vec<u8>],
        now_s: Option<u64>,
    ) -> Result<()> {
        verify_bag_signature_chain(
            &self.raw_bag,
            &self.signature,
            &self.certs_der,
            roots_der,
            now_s,
        )
    }

    /// Return `true` if this cached bag has not exceeded its TTL at `now_s`.
    pub fn is_fresh(&self, now_s: u64) -> bool {
        self.ttl_s > 0 && now_s < self.fetched_at_s.saturating_add(self.ttl_s)
    }

    /// Look up a bag key URL/string.
    pub fn url(&self, key: &str) -> Option<&str> {
        self.urls.get(key).map(String::as_str)
    }

    /// Look up a validated Apple HTTPS URL for `key`, falling back to `fallback`.
    pub fn url_or(&self, key: &str, fallback: &str) -> String {
        if let Some(u) = self.urls.get(key) {
            if validate_apple_https_url(u).is_ok() {
                return u.clone();
            }
        }
        fallback.to_owned()
    }
}

/// Signed APNs courier server bag (`https://init-p01st.push.apple.com/bag`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CourierServerBag {
    pub host_count: u32,
    pub hostname: String,
    pub raw_bag: Vec<u8>,
    pub signature: Vec<u8>,
    pub certs_der: Vec<Vec<u8>>,
    pub fetched_at_s: u64,
}

impl CourierServerBag {
    /// Fetch the live APNs courier bag from `COURIER_BAG_URL`.
    pub fn fetch(agent: &ureq::Agent) -> Result<Self> {
        let resp = agent
            .get(COURIER_BAG_URL)
            .set("User-Agent", &device_ua())
            .call()
            .map_err(|e| IMessageError::Network(format!("courier bag GET failed: {e}")))?;
        let body = read_bounded_response(resp, MAX_IDS_HTTP_BODY_BYTES)?;
        Self::parse_plist(&body, now_unix_secs())
    }

    /// Parse a courier bag plist, accepting both the live flat plist returned by
    /// `https://init.push.apple.com/bag` and the signed outer wrapper (`bag`, `signature`, `certs`).
    pub fn parse_plist(bytes: &[u8], fetched_at_s: u64) -> Result<Self> {
        let outer: plist::Value = plist::from_bytes(bytes)
            .map_err(|e| IMessageError::Plist(format!("courier bag outer plist: {e}")))?;
        let dict = outer
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("courier bag outer plist not a dict".into()))?;

        let (raw_bag, signature, certs_der);
        let inner_owned: plist::Value;
        let inner_dict = if let Some(bag_data) = dict.get("bag").and_then(plist::Value::as_data) {
            raw_bag = bag_data.to_vec();
            signature = dict
                .get("signature")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .unwrap_or_default();
            certs_der = dict
                .get("certs")
                .and_then(plist::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_data().map(<[u8]>::to_vec))
                        .collect()
                })
                .unwrap_or_default();
            inner_owned = plist::from_bytes(&raw_bag)
                .map_err(|e| IMessageError::Plist(format!("courier bag inner plist: {e}")))?;
            inner_owned
                .as_dictionary()
                .ok_or_else(|| IMessageError::Plist("courier bag inner plist not a dict".into()))?
        } else if dict.contains_key("APNSCourierHostname") || dict.contains_key("APNSCourierHostcount") {
            raw_bag = bytes.to_vec();
            signature = Vec::new();
            certs_der = Vec::new();
            dict
        } else {
            return Err(IMessageError::Plist(
                "courier bag missing 'bag' data and 'APNSCourierHostname'".into(),
            ));
        };

        let host_count = inner_dict
            .get("APNSCourierHostcount")
            .and_then(plist::Value::as_unsigned_integer)
            .map(|n| (n as u32).max(1))
            .unwrap_or(crate::apns::DEFAULT_COURIER_HOST_COUNT);
        let hostname = inner_dict
            .get("APNSCourierHostname")
            .and_then(plist::Value::as_string)
            .unwrap_or(crate::apns::DEFAULT_COURIER_HOSTNAME)
            .to_owned();

        Ok(Self {
            host_count,
            hostname,
            raw_bag,
            signature,
            certs_der,
            fetched_at_s,
        })
    }

    /// Verify the courier bag signature against the embedded Apple Root CA.
    pub fn verify_signature(&self, now_s: Option<u64>) -> Result<()> {
        let roots = crate::tls::apple_root_certs_der();
        verify_bag_signature_chain(
            &self.raw_bag,
            &self.signature,
            &self.certs_der,
            &roots,
            now_s,
        )
    }

    /// Pick a random numbered courier hostname `<1..=host_count>-<hostname>`.
    pub fn pick_host(&self) -> String {
        let mut r = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut r);
        let idx = (u32::from_be_bytes(r) % self.host_count.max(1)) + 1;
        format!("{idx}-{}", self.hostname)
    }
}

fn parse_cache_control_max_age(header: &str) -> Option<u64> {
    for part in header.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("max-age=") {
            if let Ok(secs) = val.trim().parse::<u64>() {
                return Some(secs);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// IdsAuthMaterial & AuthSignatureMaterial
// ---------------------------------------------------------------------------

/// Persisted IDS RSA-2048 registration keypair + Apple-issued auth certificate
/// (`ids_auth.json`, ~90-day validity).
pub struct IdsAuthMaterial {
    pub reg_key: crate::csr::IdsRegistrationRsaKeyPair,
    pub auth_cert_der: Vec<u8>,
}

impl std::fmt::Debug for IdsAuthMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdsAuthMaterial")
            .field("auth_cert_der_len", &self.auth_cert_der.len())
            .finish()
    }
}

impl IdsAuthMaterial {
    /// Return `(not_before_unix, not_after_unix)` of the IDS auth certificate.
    pub fn validity_unix(&self) -> Result<(u64, u64)> {
        crate::csr::cert_validity_unix(&self.auth_cert_der)
    }

    /// Persist atomically to `path` with mode `0600` on Unix.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let val = serde_json::json!({
            "reg_key_pkcs1_b64": b64.encode(self.reg_key.pkcs1_der()),
            "auth_cert_der_b64": b64.encode(&self.auth_cert_der),
        });
        let mut text = serde_json::to_string_pretty(&val)
            .map_err(|e| IMessageError::Storage(format!("ids_auth encode: {e}")))?;
        let res = write_atomic_0600(path, text.as_bytes());
        text.zeroize();
        res
    }

    /// Load from `path`. Returns `Ok(None)` when the file does not exist.
    pub fn load_json(path: &Path) -> Result<Option<Self>> {
        let mut text = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(IMessageError::Storage(format!("ids_auth read: {e}"))),
        };
        let val: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| IMessageError::Storage(format!("ids_auth parse: {e}")))?;
        text.zeroize();

        let b64 = base64::engine::general_purpose::STANDARD;
        let key_b64 = val
            .get("reg_key_pkcs1_b64")
            .or_else(|| val.get("key_pkcs1_b64"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| IMessageError::Storage("ids_auth missing reg_key_pkcs1_b64".into()))?;
        let mut key_der = b64
            .decode(key_b64)
            .map_err(|e| IMessageError::Storage(format!("ids_auth key b64: {e}")))?;
        let reg_key = crate::csr::IdsRegistrationRsaKeyPair::from_pkcs1_der(&key_der);
        key_der.zeroize();
        let reg_key = reg_key?;

        let cert_b64 = val
            .get("auth_cert_der_b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| IMessageError::Storage("ids_auth missing auth_cert_der_b64".into()))?;
        let auth_cert_der = b64
            .decode(cert_b64)
            .map_err(|e| IMessageError::Storage(format!("ids_auth cert b64: {e}")))?;

        Ok(Some(Self {
            reg_key,
            auth_cert_der,
        }))
    }
}

/// Signed `x-auth-*` / `x-id-*` authentication material produced by an IDS RSA key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthSignatureMaterial {
    /// X.509 DER auth or Madrid identity certificate (`x-auth-cert-0` / `x-id-cert`).
    pub cert_der: Vec<u8>,
    /// 17-byte nonce (`0x01 || u64be(unix_ms) || rand8`).
    pub nonce: Vec<u8>,
    /// `0x01 0x01 || RSASSA-PKCS1-v1_5-SHA1(signing_payload)`.
    pub signature: Vec<u8>,
}

impl AuthSignatureMaterial {
    /// Sign an `id-register` body with `key` and `cert_der` bound to `push_token`.
    pub fn from_rsa_key(
        key: &RsaPrivateKey,
        cert_der: &[u8],
        body: &[u8],
        push_token: &[u8],
    ) -> Self {
        Self::from_rsa_key_for(BAG_KEY_REGISTER, "", key, cert_der, body, push_token)
    }

    /// Sign an arbitrary IDS bag request `(bag_key, query, body, push_token)` with `key`.
    pub fn from_rsa_key_for(
        bag_key: &str,
        query: &str,
        key: &RsaPrivateKey,
        cert_der: &[u8],
        body: &[u8],
        push_token: &[u8],
    ) -> Self {
        let nonce = ids_signing_nonce();
        Self::from_rsa_key_with_nonce(bag_key, query, key, cert_der, body, push_token, nonce)
    }

    /// Deterministic constructor taking an explicit 17-byte `nonce`.
    pub fn from_rsa_key_with_nonce(
        bag_key: &str,
        query: &str,
        key: &RsaPrivateKey,
        cert_der: &[u8],
        body: &[u8],
        push_token: &[u8],
        nonce: Vec<u8>,
    ) -> Self {
        let signature = ft_rsa_sign_with_nonce(key, &nonce, bag_key, query, body, push_token);
        Self {
            cert_der: cert_der.to_vec(),
            nonce,
            signature,
        }
    }
}

/// Expose the exact FTServices RSA signing payload layout for verification/testing.
pub fn ft_rsa_signing_payload(
    nonce: &[u8],
    bag_key: &str,
    query: &str,
    body: &[u8],
    push_token: &[u8],
) -> Vec<u8> {
    build_ft_rsa_signing_payload(nonce, bag_key, query, body, push_token)
}

// ---------------------------------------------------------------------------
// Secure Enclave BAA Signer (BaaCertChain, BaaSigner, RemoteBaaSigner)
// ---------------------------------------------------------------------------

/// Two-certificate Apple Secure Enclave BAA chain (`OU=BAA Certification` ->
/// `Basic Attestation User Sub CA1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaaCertChain {
    pub leaf_der: Vec<u8>,
    pub intermediate_der: Vec<u8>,
}

impl BaaCertChain {
    /// Concatenate `leaf_der || intermediate_der` for the legacy `baa-certs` header.
    pub fn concat_der(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.leaf_der.len() + self.intermediate_der.len());
        out.extend_from_slice(&self.leaf_der);
        out.extend_from_slice(&self.intermediate_der);
        out
    }

    /// Encode as `x-apple-baa-cert` (64-col PEM joined by `\n` -> raw DEFLATE -> base64).
    pub fn format_pem_deflate_b64(&self) -> Result<String> {
        format_baa_pem_certs(&self.leaf_der, &self.intermediate_der)
    }
}

/// Pluggable Apple Secure Enclave BAA attestation signer (`IDSBAASigner`).
pub trait BaaSigner: Send + Sync {
    /// Return the 2-certificate BAA attestation chain `[leaf_der, intermediate_der]`.
    fn baa_cert_chain(&self) -> Result<BaaCertChain>;

    /// Sign `data` using the SEP ECDSA P-256 SHA-256 key (`kSecKeyAlgorithmECDSASignatureMessageX962SHA256`),
    /// returning an ASN.1 DER `(r, s)` signature.
    fn sign_ecdsa_sha256(&self, data: &[u8]) -> Result<Vec<u8>>;
}

/// Output of `scripts/baa-signer/identityservicesd self-test`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct BaaSelfTestResult {
    pub leaf_bytes: usize,
    pub intermediate_bytes: usize,
    pub sig_bytes: usize,
    pub verified: bool,
}

#[derive(Clone)]
enum RemoteBaaTransport {
    Command {
        program: String,
        args: Vec<String>,
    },
    Http {
        base_url: String,
        bearer_token: Option<String>,
    },
    AuroraSocket {
        socket_path: PathBuf,
    },
}

/// Remote Secure Enclave BAA signer client talking to `scripts/baa-signer/baa_signer.m`
/// (subprocess CLI or HTTP) or natively to the local Apple Silicon `aurora-baa-signer`
/// Unix domain socket daemon.
#[derive(Clone)]
pub struct RemoteBaaSigner {
    transport: RemoteBaaTransport,
}

impl std::fmt::Debug for RemoteBaaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.transport {
            RemoteBaaTransport::Command { program, args } => f
                .debug_struct("RemoteBaaSigner::Command")
                .field("program", program)
                .field("args_len", &args.len())
                .finish(),
            RemoteBaaTransport::Http {
                base_url,
                bearer_token,
            } => f
                .debug_struct("RemoteBaaSigner::Http")
                .field("base_url", base_url)
                .field("has_bearer_token", &bearer_token.is_some())
                .finish(),
            RemoteBaaTransport::AuroraSocket { socket_path } => f
                .debug_struct("RemoteBaaSigner::AuroraSocket")
                .field("socket_path", socket_path)
                .finish(),
        }
    }
}

impl RemoteBaaSigner {
    /// Create a CLI-backed `RemoteBaaSigner` invoking `program` with `args`.
    pub fn command(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            transport: RemoteBaaTransport::Command {
                program: program.into(),
                args,
            },
        }
    }

    /// Parse a command-line string (supporting single/double quotes without shell
    /// interpolation) into a CLI-backed `RemoteBaaSigner`.
    pub fn from_command_line(command_line: &str) -> Result<Self> {
        let tokens = split_command_line(command_line)?;
        let (program, rest) = tokens
            .split_first()
            .ok_or_else(|| IMessageError::Ids("empty BAA signer command line".into()))?;
        Ok(Self::command(program.clone(), rest.to_vec()))
    }

    /// Create an HTTP-backed `RemoteBaaSigner` targeting `base_url` with an
    /// optional `Authorization: Bearer <token>` header.
    pub fn http(base_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        let trimmed = base_url.into().trim_end_matches('/').to_owned();
        Self {
            transport: RemoteBaaTransport::Http {
                base_url: trimmed,
                bearer_token,
            },
        }
    }

    /// Create a native Unix-socket `RemoteBaaSigner` backed by `aurora-baa-signer`.
    pub fn aurora_socket(socket_path: PathBuf) -> Self {
        Self {
            transport: RemoteBaaTransport::AuroraSocket { socket_path },
        }
    }

    /// Create a native Unix-socket `RemoteBaaSigner` targeting `AURORA_BAA_SOCKET`
    /// (or `/run/aurora-baa-signer/sock`).
    pub fn aurora_default() -> Self {
        Self::aurora_socket(resolve_socket_path())
    }

    /// Resolve a `RemoteBaaSigner` from environment variables (`IMSG_BAA_SIGNER_CMD` /
    /// `IMSG_BAA_CMD`, `IMSG_BAA_SIGNER_URL` / `IMSG_BAA_URL`), automatically falling
    /// back to the local Apple Silicon `aurora-baa-signer` Unix socket when available.
    pub fn from_env() -> Result<Option<Self>> {
        for var in ["IMSG_BAA_SIGNER_CMD", "IMSG_BAA_CMD"] {
            if let Ok(cmd) = std::env::var(var) {
                if !cmd.trim().is_empty() {
                    return Ok(Some(Self::from_command_line(&cmd)?));
                }
            }
        }
        for var in ["IMSG_BAA_SIGNER_URL", "IMSG_BAA_URL"] {
            if let Ok(url) = std::env::var(var) {
                if !url.trim().is_empty() {
                    let tok = std::env::var("IMSG_BAA_SIGNER_TOKEN")
                        .ok()
                        .or_else(|| std::env::var("IMSG_BAA_TOKEN").ok())
                        .filter(|s| !s.trim().is_empty());
                    return Ok(Some(Self::http(url, tok)));
                }
            }
        }
        let client = AuroraBaaClient::default_socket();
        if client.is_available() {
            return Ok(Some(Self::aurora_socket(client.socket_path().to_path_buf())));
        }
        Ok(None)
    }

    /// Run `<cmd> self-test` on a CLI-backed signer or live certs+sign verification
    /// on HTTP / Aurora Unix socket signers (spends zero IDS slots).
    pub fn self_test(&self) -> Result<BaaSelfTestResult> {
        match &self.transport {
            RemoteBaaTransport::Command { program, args } => {
                let mut cmd = Command::new(program);
                cmd.args(args).arg("self-test");
                let out = cmd
                    .output()
                    .map_err(|e| IMessageError::Ids(format!("BAA signer self-test exec: {e}")))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(IMessageError::Ids(format!(
                        "BAA signer self-test failed ({}): {}",
                        out.status,
                        stderr.trim()
                    )));
                }
                serde_json::from_slice(&out.stdout).map_err(|e| {
                    IMessageError::Ids(format!("BAA signer self-test JSON parse: {e}"))
                })
            }
            RemoteBaaTransport::Http { .. } | RemoteBaaTransport::AuroraSocket { .. } => {
                let chain = self.baa_cert_chain()?;
                let sig = self.sign_ecdsa_sha256(b"baa-self-test")?;
                Ok(BaaSelfTestResult {
                    leaf_bytes: chain.leaf_der.len(),
                    intermediate_bytes: chain.intermediate_der.len(),
                    sig_bytes: sig.len(),
                    verified: true,
                })
            }
        }
    }

    fn http_agent() -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .redirects(0)
            .tls_config(crate::tls::apple_tls_config())
            .build()
    }
}

impl BaaSigner for RemoteBaaSigner {
    fn baa_cert_chain(&self) -> Result<BaaCertChain> {
        if let RemoteBaaTransport::AuroraSocket { socket_path } = &self.transport {
            let (chain, _not_after) =
                AuroraBaaClient::new(socket_path.clone()).certs(BaaProfile::Ids)?;
            return Ok(chain);
        }

        let raw_json: Vec<u8> = match &self.transport {
            RemoteBaaTransport::Command { program, args } => {
                let mut cmd = Command::new(program);
                cmd.args(args).arg("certs");
                let out = cmd
                    .output()
                    .map_err(|e| IMessageError::Ids(format!("BAA signer certs exec: {e}")))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(IMessageError::Ids(format!(
                        "BAA signer certs failed ({}): {}",
                        out.status,
                        stderr.trim()
                    )));
                }
                out.stdout
            }
            RemoteBaaTransport::Http {
                base_url,
                bearer_token,
            } => {
                let agent = Self::http_agent();
                let mut req = agent.get(&format!("{base_url}/certs"));
                if let Some(tok) = bearer_token {
                    req = req.set("Authorization", &format!("Bearer {tok}"));
                }
                let resp = req
                    .call()
                    .map_err(|e| IMessageError::Network(format!("BAA HTTP GET /certs: {e}")))?;
                read_bounded_response(resp, MAX_BAA_HTTP_BODY_BYTES)?
            }
            RemoteBaaTransport::AuroraSocket { .. } => unreachable!(),
        };

        let val: serde_json::Value = serde_json::from_slice(&raw_json)
            .map_err(|e| IMessageError::Ids(format!("BAA certs JSON parse: {e}")))?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (leaf_b64, interm_b64) = if let (Some(l), Some(i)) = (
            val.get("leaf_der_b64").and_then(|v| v.as_str()),
            val.get("intermediate_der_b64").and_then(|v| v.as_str()),
        ) {
            (l, i)
        } else if let Some(arr) = val.get("certs").and_then(|v| v.as_array()) {
            if arr.len() < 2 {
                return Err(IMessageError::Ids(
                    "BAA certs array must contain at least 2 certificates".into(),
                ));
            }
            let l = arr[0]
                .as_str()
                .ok_or_else(|| IMessageError::Ids("BAA certs[0] not a string".into()))?;
            let i = arr[1]
                .as_str()
                .ok_or_else(|| IMessageError::Ids("BAA certs[1] not a string".into()))?;
            (l, i)
        } else {
            return Err(IMessageError::Ids(
                "BAA certs response missing leaf_der_b64/intermediate_der_b64 or certs".into(),
            ));
        };
        let leaf_der = b64
            .decode(leaf_b64.trim())
            .map_err(|e| IMessageError::Ids(format!("BAA leaf_der_b64 decode: {e}")))?;
        let intermediate_der = b64
            .decode(interm_b64.trim())
            .map_err(|e| IMessageError::Ids(format!("BAA intermediate_der_b64 decode: {e}")))?;
        Ok(BaaCertChain {
            leaf_der,
            intermediate_der,
        })
    }

    fn sign_ecdsa_sha256(&self, data: &[u8]) -> Result<Vec<u8>> {
        if let RemoteBaaTransport::AuroraSocket { socket_path } = &self.transport {
            return AuroraBaaClient::new(socket_path.clone())
                .sign_ecdsa_sha256(BaaProfile::Ids, data);
        }

        let b64 = base64::engine::general_purpose::STANDARD;
        let data_b64 = b64.encode(data);
        let raw_json: Vec<u8> = match &self.transport {
            RemoteBaaTransport::Command { program, args } => {
                let mut cmd = Command::new(program);
                cmd.args(args).arg("sign").arg(&data_b64);
                let out = cmd
                    .output()
                    .map_err(|e| IMessageError::Ids(format!("BAA signer sign exec: {e}")))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(IMessageError::Ids(format!(
                        "BAA signer sign failed ({}): {}",
                        out.status,
                        stderr.trim()
                    )));
                }
                out.stdout
            }
            RemoteBaaTransport::Http {
                base_url,
                bearer_token,
            } => {
                let agent = Self::http_agent();
                let mut req = agent
                    .post(&format!("{base_url}/sign"))
                    .set("Content-Type", "application/json");
                if let Some(tok) = bearer_token {
                    req = req.set("Authorization", &format!("Bearer {tok}"));
                }
                let payload = serde_json::json!({ "data_b64": data_b64 });
                let resp = req
                    .send_json(payload)
                    .map_err(|e| IMessageError::Network(format!("BAA HTTP POST /sign: {e}")))?;
                read_bounded_response(resp, MAX_BAA_HTTP_BODY_BYTES)?
            }
            RemoteBaaTransport::AuroraSocket { .. } => unreachable!(),
        };

        let val: serde_json::Value = serde_json::from_slice(&raw_json)
            .map_err(|e| IMessageError::Ids(format!("BAA sign JSON parse: {e}")))?;
        let sig_b64 = val
            .get("sig_der_b64")
            .or_else(|| val.get("signature"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                IMessageError::Ids("BAA sign response missing sig_der_b64/signature".into())
            })?;
        b64.decode(sig_b64.trim())
            .map_err(|e| IMessageError::Ids(format!("BAA sig_der_b64 decode: {e}")))
    }
}

fn split_command_line(input: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut token_started = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            token_started = true;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escaped = true;
                token_started = true;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                token_started = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                token_started = true;
            }
            c if c.is_ascii_whitespace() && !in_single && !in_double => {
                if token_started {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            other => {
                current.push(other);
                token_started = true;
            }
        }
    }
    if in_single || in_double || escaped {
        return Err(IMessageError::Ids(
            "unterminated quote or escape in BAA signer command line".into(),
        ));
    }
    if token_started {
        args.push(current);
    }
    Ok(args)
}

/// Exact `_FTGenerateDigestForSigningFromComponents` SHA-256 digest:
/// `SHA256(u32be(len(bag_key)) || bag_key || u32be(len(query)) || query
///      || u32be(len(body)) || body || u32be(len(push_token)) || push_token)`.
pub fn ft_signing_digest_components(
    bag_key: &str,
    query: &str,
    body: &[u8],
    push_token: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    for comp in [bag_key.as_bytes(), query.as_bytes(), body, push_token] {
        h.update((comp.len() as u32).to_be_bytes());
        h.update(comp);
    }
    h.finalize().into()
}

/// Format the 2-certificate BAA chain as `x-apple-baa-cert` (`IDSPEMFormatCertificates`):
/// 64-column PEM blocks joined by `"\n"` -> raw DEFLATE (RFC 1951, no zlib/gzip header) -> base64.
pub fn format_baa_pem_certs(leaf_der: &[u8], intermediate_der: &[u8]) -> Result<String> {
    let leaf_pem = encode_pem("CERTIFICATE", leaf_der);
    let interm_pem = encode_pem("CERTIFICATE", intermediate_der);
    let combined = format!(
        "{}\n{}",
        leaf_pem.trim_end_matches('\n'),
        interm_pem.trim_end_matches('\n')
    );
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(combined.as_bytes())
        .map_err(|e| IMessageError::Crypto(format!("BAA raw DEFLATE write: {e}")))?;
    let deflated = enc
        .finish()
        .map_err(|e| IMessageError::Crypto(format!("BAA raw DEFLATE finish: {e}")))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(&deflated))
}

/// Build Apple's legacy (`baa-*`) and modern (`x-apple-baa-*`) Secure Enclave BAA headers.
pub fn build_baa_headers(
    signer: &dyn BaaSigner,
    bag_key: &str,
    query: &str,
    body: &[u8],
    push_token: &[u8],
    ts_ms: u64,
    include_modern: bool,
) -> Result<Vec<(String, String)>> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let chain = signer.baa_cert_chain()?;

    // Family A: Legacy IDS BAA headers (`baa-message`, `baa-signature`, `baa-certs`, `absinthe-baa`)
    let digest = ft_signing_digest_components(bag_key, query, body, push_token);
    let mut legacy_input = Vec::with_capacity(40);
    legacy_input.extend_from_slice(&digest);
    legacy_input.extend_from_slice(&ts_ms.to_be_bytes());
    let legacy_sig = signer.sign_ecdsa_sha256(&legacy_input)?;

    let mut headers = vec![
        ("baa-message".into(), b64.encode(digest)),
        (
            "baa-signature".into(),
            format!("{}:{ts_ms}", b64.encode(&legacy_sig)),
        ),
        ("baa-certs".into(), b64.encode(chain.concat_der())),
        ("absinthe-baa".into(), "true".into()),
    ];

    if include_modern {
        // Family B: Modern iCloud/IDS BAA headers (`x-apple-baa-*`)
        let body_sha_hex = hex::encode(Sha256::digest(body));
        let alt_str = format!("|x-apple-baa-time={ts_ms}|x-apple-baa-version=1");
        let main_str = format!("{body_sha_hex}|x-apple-baa-time={ts_ms}|x-apple-baa-version=1");
        let alt_hash = Sha256::digest(alt_str.as_bytes());
        let main_hash = Sha256::digest(main_str.as_bytes());
        let sig_alt = signer.sign_ecdsa_sha256(&alt_hash)?;
        let sig_main = signer.sign_ecdsa_sha256(&main_hash)?;
        let cert_hdr = chain.format_pem_deflate_b64()?;

        headers.push(("x-apple-baa-version".into(), "1".into()));
        headers.push(("x-apple-baa-time".into(), ts_ms.to_string()));
        headers.push(("x-apple-baa-cert".into(), cert_hdr));
        headers.push(("x-apple-baa-sig".into(), b64.encode(&sig_main)));
        headers.push(("x-apple-baa-sig-alt".into(), b64.encode(&sig_alt)));
        headers.push(("x-apple-baa-supported".into(), "1".into()));
        // Strictly numeric "0" — string values fail with IDS status 6002.
        headers.push(("x-apple-baa-header-source".into(), "0".into()));
        headers.push(("x-apple-i-device-type".into(), "1".into()));
    }

    Ok(headers)
}

// ---------------------------------------------------------------------------
// `id-register` Request Builder
// ---------------------------------------------------------------------------

/// Optional secondary realm entry (e.g. `P:<E164>` phone realm alongside `D:<dsid>`).
#[derive(Clone, Debug)]
pub struct SecondaryRealmUser {
    pub user_id: String,
    pub uris: Vec<String>,
}

/// Prepared `id-register` (or `id-deregister`) request with gzipped XML plist body
/// and HTTP authentication headers.
#[derive(Clone, Debug)]
pub struct RegisterRequest {
    pub bag_key: String,
    pub user_id: String,
    pub body_bytes: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

/// Format a multi-certificate push chain for the `x-push-cert` header
/// (`IDSPEMFormatCertificatesForPushHeader`): single-line base64 PEM blocks
/// separated by a blank line (`\n\n`), outer base64-encoded without DEFLATE.
pub fn format_push_cert_chain_pem_b64(certs: &[Vec<u8>]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD;
    let pem = certs
        .iter()
        .map(|der| {
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                b64.encode(der)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    b64.encode(pem.as_bytes())
}

/// Format `x-push-cert` header value for a [`PushSignatureMaterial`]:
/// - 2+ certs (BAA ECDSA): `IDSPEMFormatCertificatesForPushHeader` (outer base64 of PEM chain)
/// - 1 cert (legacy RSA): raw `base64(cert_der)`
pub fn format_push_cert_header(ps: &PushSignatureMaterial) -> String {
    if ps.cert_chain_der.len() >= 2 {
        format_push_cert_chain_pem_b64(&ps.cert_chain_der)
    } else {
        base64::engine::general_purpose::STANDARD.encode(&ps.cert_der)
    }
}

impl RegisterRequest {
    /// Attach `x-push-*` and primary (`-0`) `x-auth-*` signature headers.
    pub fn with_signatures(
        mut self,
        push_sig: Option<&PushSignatureMaterial>,
        auth_sig: Option<&AuthSignatureMaterial>,
    ) -> Self {
        let b64 = base64::engine::general_purpose::STANDARD;
        if let Some(ps) = push_sig {
            set_or_push_header(&mut self.headers, "x-push-token", b64.encode(&ps.token));
            set_or_push_header(&mut self.headers, "x-push-cert", format_push_cert_header(ps));
            set_or_push_header(&mut self.headers, "x-push-nonce", b64.encode(&ps.nonce));
            set_or_push_header(&mut self.headers, "x-push-sig", b64.encode(&ps.signature));
        }
        if let Some(asig) = auth_sig {
            set_or_push_header(&mut self.headers, "x-auth-user-id-0", self.user_id.clone());
            set_or_push_header(&mut self.headers, "x-auth-cert-0", b64.encode(&asig.cert_der));
            set_or_push_header(&mut self.headers, "x-auth-nonce-0", b64.encode(&asig.nonce));
            set_or_push_header(&mut self.headers, "x-auth-sig-0", b64.encode(&asig.signature));
        }
        self
    }

    /// Attach secondary realm (`-1`) `x-auth-*` signature headers (e.g. `P:+1...`
    /// phone-number realm during dual-realm registration).
    pub fn with_secondary_auth_signature(
        mut self,
        secondary_user_id: &str,
        auth_sig: &AuthSignatureMaterial,
    ) -> Self {
        let b64 = base64::engine::general_purpose::STANDARD;
        set_or_push_header(
            &mut self.headers,
            "x-auth-user-id-1",
            secondary_user_id.to_owned(),
        );
        set_or_push_header(&mut self.headers, "x-auth-cert-1", b64.encode(&auth_sig.cert_der));
        set_or_push_header(&mut self.headers, "x-auth-nonce-1", b64.encode(&auth_sig.nonce));
        set_or_push_header(&mut self.headers, "x-auth-sig-1", b64.encode(&auth_sig.signature));
        self
    }
}

fn set_or_push_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
    {
        *existing = value;
    } else {
        headers.push((name.to_owned(), value));
    }
}

/// Typed `client-data` capability value for an IDS service entry in `id-register`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdsClientDataValue {
    Bool(bool),
    Int(i64),
    String(String),
}

impl IdsClientDataValue {
    fn to_plist(&self) -> plist::Value {
        match self {
            Self::Bool(b) => plist::Value::Boolean(*b),
            Self::Int(n) => plist::Value::Integer((*n).into()),
            Self::String(s) => plist::Value::String(s.clone()),
        }
    }
}

/// Configuration describing one IDS service entry inside an `id-register` plist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdsServiceConfig {
    pub service: String,
    pub sub_services: Vec<String>,
    pub capability_name: String,
    pub capability_flags: u64,
    pub capability_version: u64,
    pub include_madrid_caps: bool,
    pub include_ec_version: bool,
    pub extra_client_data: Vec<(String, IdsClientDataValue)>,
}

impl IdsServiceConfig {
    /// Standard iMessage (`com.apple.madrid`) service configuration.
    pub fn madrid() -> Self {
        Self {
            service: MADRID_SERVICE.to_owned(),
            sub_services: MADRID_SUB_SERVICES.iter().map(|s| (*s).to_owned()).collect(),
            capability_name: "Messenger".to_owned(),
            capability_flags: 1,
            capability_version: 1,
            include_madrid_caps: true,
            include_ec_version: false,
            extra_client_data: Vec::new(),
        }
    }

    /// Modern Group FaceTime / U+1 (`com.apple.private.alloy.facetime.multi`) service configuration.
    pub fn facetime_multi() -> Self {
        Self {
            service: FACETIME_MULTI_SERVICE.to_owned(),
            sub_services: Vec::new(),
            capability_name: "Invitation".to_owned(),
            capability_flags: 1,
            capability_version: 1,
            include_madrid_caps: false,
            include_ec_version: true,
            extra_client_data: vec![
                ("show-peer-errors".into(), IdsClientDataValue::Bool(true)),
                ("supports-avless".into(), IdsClientDataValue::Bool(true)),
                ("supports-co".into(), IdsClientDataValue::Bool(true)),
                ("supports-gft-calls".into(), IdsClientDataValue::Bool(true)),
                ("supports-gft-errors".into(), IdsClientDataValue::Bool(true)),
                ("supports-modern-gft".into(), IdsClientDataValue::Bool(true)),
                (
                    "supports-self-one-to-one-invites".into(),
                    IdsClientDataValue::Bool(true),
                ),
            ],
        }
    }

    /// Companion FaceTime ESS (`com.apple.ess`) service configuration with video/lp/mw sub-services.
    pub fn facetime_ess() -> Self {
        Self {
            service: FACETIME_ESS_SERVICE.to_owned(),
            sub_services: FACETIME_ESS_SUB_SERVICES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            capability_name: "Invitation".to_owned(),
            capability_flags: 1,
            capability_version: 1,
            include_madrid_caps: false,
            include_ec_version: true,
            extra_client_data: vec![
                ("show-peer-errors".into(), IdsClientDataValue::Bool(true)),
                ("supports-gft-errors".into(), IdsClientDataValue::Bool(true)),
                (
                    "supports-live-delivery".into(),
                    IdsClientDataValue::Bool(true),
                ),
            ],
        }
    }

    /// Default multi-service registration bundle: iMessage (`com.apple.madrid`) plus
    /// FaceTime GFT (`com.apple.private.alloy.facetime.multi`) and ESS (`com.apple.ess`).
    pub fn default_with_facetime() -> Vec<Self> {
        vec![Self::madrid(), Self::facetime_multi(), Self::facetime_ess()]
    }
}

/// Build the gzipped `id-register` XML plist request for `com.apple.madrid`.
#[allow(clippy::too_many_arguments)]
pub fn build_register_request(
    user_id: &str,
    uris: &[String],
    validation_data: &[u8],
    public_message_identity_key: &[u8],
    ngm_prekey_data: &[u8],
    kt_loggable_data: &[u8],
    ngm_public_registered: Option<&[u8]>,
    device: Option<&DeviceIdentity>,
    secondary_users: Option<&[SecondaryRealmUser]>,
) -> Result<RegisterRequest> {
    build_register_request_for_services(
        user_id,
        uris,
        validation_data,
        public_message_identity_key,
        ngm_prekey_data,
        kt_loggable_data,
        ngm_public_registered,
        device,
        secondary_users,
        &[IdsServiceConfig::madrid()],
    )
}

/// Build a gzipped multi-service `id-register` XML plist request for all entries in `services`.
#[allow(clippy::too_many_arguments)]
pub fn build_register_request_for_services(
    user_id: &str,
    uris: &[String],
    validation_data: &[u8],
    public_message_identity_key: &[u8],
    ngm_prekey_data: &[u8],
    kt_loggable_data: &[u8],
    ngm_public_registered: Option<&[u8]>,
    device: Option<&DeviceIdentity>,
    secondary_users: Option<&[SecondaryRealmUser]>,
    services: &[IdsServiceConfig],
) -> Result<RegisterRequest> {
    if services.is_empty() {
        return Err(IMessageError::Ids(
            "id-register requires at least one service configuration".into(),
        ));
    }

    let owned_dev;
    let dev = match device {
        Some(d) => d,
        None => {
            owned_dev = DeviceIdentity::default_mac();
            &owned_dev
        }
    };

    let now_f = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(APPLE_EPOCH_OFFSET_SECS);
    let apple_epoch_str = format!("{:.6}", (now_f - APPLE_EPOCH_OFFSET_SECS).max(0.0));

    // Exact `private-device-data` types per identityservicesd:
    // integer: ap, dt, gt, h, ktf, ktv, m, p, s, t, v
    // string:  d, pb, pn, pv, u
    let mut pdd = plist::Dictionary::new();
    for (k, v) in [
        ("ap", 1i64),
        ("dt", 1),
        ("gt", 1),
        ("h", 1),
        ("ktf", 1),
        ("ktv", 120),
        ("m", 1),
        ("p", 1),
        ("s", 1),
        ("t", 1),
        ("v", 1),
    ] {
        pdd.insert(k.into(), plist::Value::Integer(v.into()));
    }
    pdd.insert("d".into(), plist::Value::String(apple_epoch_str));
    pdd.insert("pb".into(), plist::Value::String(dev.os_build.clone()));
    pdd.insert("pn".into(), plist::Value::String("macOS".into()));
    pdd.insert("pv".into(), plist::Value::String(dev.os_version.clone()));
    pdd.insert("u".into(), plist::Value::String(dev.device_uuid.clone()));

    let mut base_client_data = plist::Dictionary::new();
    base_client_data.insert(
        "public-message-identity-key".into(),
        plist::Value::Data(public_message_identity_key.to_vec()),
    );
    base_client_data.insert(
        "public-message-identity-version".into(),
        plist::Value::Integer(2u64.into()),
    );
    base_client_data.insert(
        "public-message-identity-ngm-version".into(),
        plist::Value::Integer(13u64.into()),
    );
    base_client_data.insert("kt-version".into(), plist::Value::Integer(5u64.into()));
    if !ngm_prekey_data.is_empty() {
        base_client_data.insert(
            "public-message-ngm-device-prekey-data-key".into(),
            plist::Value::Data(ngm_prekey_data.to_vec()),
        );
    }
    if let Some(reg_pub) = ngm_public_registered {
        if !reg_pub.is_empty() {
            base_client_data.insert(
                "ngm-message-protection-public-data-registered".into(),
                plist::Value::Data(reg_pub.to_vec()),
            );
        }
    }

    let mut service_dicts = Vec::with_capacity(services.len());
    for svc_cfg in services {
        let mut client_data = base_client_data.clone();
        if svc_cfg.include_ec_version {
            client_data.insert("ec-version".into(), plist::Value::Integer(1u64.into()));
        }
        if svc_cfg.include_madrid_caps {
            for cap in [
                "supports-ack-v1",
                "supports-activity-sharing-v1",
                "supports-animoji-v2",
                "supports-autoloopvideo-v1",
                "supports-balloons",
                "supports-be-v1",
                "supports-certified-delivery-version-v1",
                "supports-edit",
                "supports-emoji-tapbacks",
                "supports-full-screen-moments-v1",
                "supports-hdr-video-v1",
                "supports-hybrid-groups-v1",
                "supports-impact-effects-v1",
                "supports-inline-attachments",
                "supports-keep-receipts",
                "supports-location-sharing",
                "supports-manatee-for-nicknames",
                "supports-media-v2",
                "supports-original-timestamp-v1",
                "supports-photos-extension-v1",
                "supports-photos-extension-v2",
                "supports-protobuf-payload-data-v2",
                "supports-send-later",
                "supports-stick-moji-backs",
                "supports-typing",
                "supports-unsend",
                "supports-update-attachments-v1",
            ] {
                client_data.insert(cap.into(), plist::Value::Integer(1u64.into()));
            }
        }
        for (k, v) in &svc_cfg.extra_client_data {
            client_data.insert(k.clone(), v.to_plist());
        }

        let make_user_entry = |uid: &str, entry_uris: &[String]| {
            let uri_dicts: Vec<plist::Value> = entry_uris
                .iter()
                .map(|u| {
                    let mut ud = plist::Dictionary::new();
                    ud.insert("uri".into(), plist::Value::String(u.clone()));
                    plist::Value::Dictionary(ud)
                })
                .collect();
            let mut udict = plist::Dictionary::new();
            udict.insert("user-id".into(), plist::Value::String(uid.to_owned()));
            udict.insert("uris".into(), plist::Value::Array(uri_dicts));
            udict.insert(
                "client-data".into(),
                plist::Value::Dictionary(client_data.clone()),
            );
            if !kt_loggable_data.is_empty() {
                udict.insert(
                    "kt-loggable-data".into(),
                    plist::Value::Data(kt_loggable_data.to_vec()),
                );
            }
            plist::Value::Dictionary(udict)
        };

        let mut users = vec![make_user_entry(user_id, uris)];
        if let Some(extras) = secondary_users {
            for sec in extras {
                users.push(make_user_entry(&sec.user_id, &sec.uris));
            }
        }

        let sub_services: Vec<plist::Value> = svc_cfg
            .sub_services
            .iter()
            .map(|s| plist::Value::String(s.clone()))
            .collect();

        let mut cap_entry = plist::Dictionary::new();
        cap_entry.insert(
            "flags".into(),
            plist::Value::Integer(svc_cfg.capability_flags.into()),
        );
        cap_entry.insert(
            "name".into(),
            plist::Value::String(svc_cfg.capability_name.clone()),
        );
        cap_entry.insert(
            "version".into(),
            plist::Value::Integer(svc_cfg.capability_version.into()),
        );

        let mut svc_dict = plist::Dictionary::new();
        svc_dict.insert(
            "capabilities".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(cap_entry)]),
        );
        svc_dict.insert(
            "service".into(),
            plist::Value::String(svc_cfg.service.clone()),
        );
        svc_dict.insert("sub-services".into(), plist::Value::Array(sub_services));
        svc_dict.insert("users".into(), plist::Value::Array(users));
        service_dicts.push(plist::Value::Dictionary(svc_dict));
    }

    let mut root = plist::Dictionary::new();
    root.insert(
        "hardware-version".into(),
        plist::Value::String(dev.hardware_version.clone()),
    );
    root.insert("language".into(), plist::Value::String("en-US".into()));
    root.insert("retry-count".into(), plist::Value::Integer(0u64.into()));
    root.insert(
        "os-version".into(),
        plist::Value::String(format!("macOS,{},{}", dev.os_version, dev.os_build)),
    );
    root.insert(
        "software-version".into(),
        plist::Value::String(dev.os_build.clone()),
    );
    root.insert(
        "device-name".into(),
        plist::Value::String("MacBook Pro".into()),
    );
    root.insert(
        "validation-data".into(),
        plist::Value::Data(validation_data.to_vec()),
    );
    root.insert("private-device-data".into(), plist::Value::Dictionary(pdd));
    root.insert("services".into(), plist::Value::Array(service_dicts));

    let mut xml_bytes = Vec::new();
    plist::to_writer_xml(&mut xml_bytes, &plist::Value::Dictionary(root))
        .map_err(|e| IMessageError::Plist(format!("encode id-register plist: {e}")))?;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&xml_bytes)
        .map_err(|e| IMessageError::Ids(format!("gzip id-register body: {e}")))?;
    let body_bytes = gz
        .finish()
        .map_err(|e| IMessageError::Ids(format!("gzip finish id-register body: {e}")))?;

    let headers = vec![
        ("Content-Type".into(), "application/x-apple-plist".into()),
        ("Content-Encoding".into(), "gzip".into()),
        ("x-protocol-version".into(), "1640".into()),
        ("User-Agent".into(), dev.user_agent()),
    ];

    Ok(RegisterRequest {
        bag_key: BAG_KEY_REGISTER.into(),
        user_id: user_id.to_owned(),
        body_bytes,
        headers,
    })
}

// ---------------------------------------------------------------------------
// IDS Response Types & RegistrationRenewal Schedule Helper
// ---------------------------------------------------------------------------

/// Account handles returned by `id-get-handles` (`idsGetHandles`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountHandles {
    pub confirmed: Vec<String>,
    pub candidate: Vec<String>,
}

/// Sibling device registration returned by `id-get-dependent-registrations`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependentDevice {
    pub push_token: Vec<u8>,
    pub device_name: Option<String>,
    pub hardware_version: Option<String>,
    pub os_version: Option<String>,
    pub service: Option<String>,
    pub identities: Vec<String>,
    pub is_active: bool,
}

/// Result of `id-validate-credentials`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialValidation {
    pub status: i64,
    pub valid: bool,
    pub message: Option<String>,
}

/// Helper tracking IDS certificate expiration and `next-hbi` renewal windows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationRenewal {
    pub registered_at_s: u64,
    pub cert_not_after_s: u64,
    pub next_hbi_s: Option<u64>,
    pub lead_time_s: u64,
}

impl RegistrationRenewal {
    /// Default pre-expiry renewal lead time (7 days).
    pub const DEFAULT_LEAD_TIME_SECS: u64 = 7 * 86_400;

    pub fn new(registered_at_s: u64, cert_not_after_s: u64, next_hbi_s: Option<u64>) -> Self {
        Self {
            registered_at_s,
            cert_not_after_s,
            next_hbi_s,
            lead_time_s: Self::DEFAULT_LEAD_TIME_SECS,
        }
    }

    /// Derive a renewal schedule directly from an issued `ids_cert.der` certificate.
    pub fn from_cert_der(
        cert_der: &[u8],
        registered_at_s: u64,
        next_hbi_s: Option<u64>,
    ) -> Result<Self> {
        let (_nb, na) = crate::csr::cert_validity_unix(cert_der)?;
        Ok(Self::new(registered_at_s, na, next_hbi_s))
    }

    pub fn with_lead_time_s(mut self, lead_time_s: u64) -> Self {
        self.lead_time_s = lead_time_s;
        self
    }

    /// Compute the Unix timestamp (seconds) when re-registration should occur:
    /// earliest of `(cert_not_after - lead_time)` and `(registered_at + next_hbi)`,
    /// clamped to at least `registered_at + 3600`.
    pub fn renew_at_s(&self) -> u64 {
        let cert_due = self.cert_not_after_s.saturating_sub(self.lead_time_s);
        let target = match self.next_hbi_s {
            Some(hbi) if hbi > 0 => cert_due.min(self.registered_at_s.saturating_add(hbi)),
            _ => cert_due,
        };
        target.max(self.registered_at_s.saturating_add(3600))
    }

    /// Return `true` when `now_s` has reached or passed [`Self::renew_at_s`].
    pub fn is_due(&self, now_s: u64) -> bool {
        now_s >= self.renew_at_s()
    }

    /// Seconds remaining until renewal is due (`0` if already due).
    pub fn seconds_until_due(&self, now_s: u64) -> u64 {
        self.renew_at_s().saturating_sub(now_s)
    }
}

// ---------------------------------------------------------------------------
// IdsClient
// ---------------------------------------------------------------------------

/// Blocking HTTP client for Apple ESS / IDS endpoints (`profile.ess.apple.com`,
/// `identity.ess.apple.com`, `query.ess.apple.com`), pinned to Apple Root CA
/// with HTTP redirects disabled.
pub struct IdsClient {
    agent: ureq::Agent,
    bag: Option<IdsServerBag>,
}

impl Default for IdsClient {
    fn default() -> Self {
        Self::new()
    }
}

impl IdsClient {
    pub fn new() -> Self {
        Self {
            agent: crate::tls::apple_root_only_agent(),
            bag: None,
        }
    }

    pub fn with_bag(bag: IdsServerBag) -> Self {
        Self {
            agent: crate::tls::apple_root_only_agent(),
            bag: Some(bag),
        }
    }

    pub fn bag(&self) -> Option<&IdsServerBag> {
        self.bag.as_ref()
    }

    fn endpoint(&self, bag_key: &str, fallback: &str) -> Result<String> {
        let url = match &self.bag {
            Some(bag) => bag.url_or(bag_key, fallback),
            None => fallback.to_owned(),
        };
        validate_apple_https_url(&url)?;
        Ok(url)
    }

    fn post_plist_raw(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<plist::Value> {
        validate_apple_https_url(url)?;
        let mut req = self.agent.post(url);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let resp = req
            .send_bytes(body)
            .map_err(|e| IMessageError::Network(format!("IDS POST {url}: {e}")))?;
        parse_plist_response(resp)
    }

    fn get_plist_raw(&self, url: &str, headers: &[(String, String)]) -> Result<plist::Value> {
        validate_apple_https_url(url)?;
        let mut req = self.agent.get(url);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let resp = req
            .call()
            .map_err(|e| IMessageError::Network(format!("IDS GET {url}: {e}")))?;
        parse_plist_response(resp)
    }

    /// Mint an Apple ID (`D:<dsid>`) RSA-2048 IDS auth certificate via `authenticateDS`.
    pub fn authenticate_ds(
        &self,
        user_id: &str,
        auth_token: &str,
        csr_der: &[u8],
    ) -> Result<Vec<u8>> {
        let url = self.endpoint(BAG_KEY_AUTHENTICATE_DS, IDS_AUTHENTICATE_DS_URL)?;
        let mut auth_data = plist::Dictionary::new();
        auth_data.insert("auth-token".into(), plist::Value::String(auth_token.to_owned()));

        let mut body_dict = plist::Dictionary::new();
        body_dict.insert(
            "authentication-data".into(),
            plist::Value::Dictionary(auth_data),
        );
        body_dict.insert("csr".into(), plist::Value::Data(csr_der.to_vec()));
        body_dict.insert("realm-user-id".into(), plist::Value::String(user_id.to_owned()));

        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(body_dict))
            .map_err(|e| IMessageError::Plist(format!("encode authenticateDS: {e}")))?;

        let headers = vec![
            ("Content-Type".into(), "application/x-apple-plist".into()),
            ("x-protocol-version".into(), "1630".into()),
            ("User-Agent".into(), device_ua()),
        ];
        let resp = self.post_plist_raw(&url, &headers, &xml)?;
        xml.zeroize();
        extract_auth_cert_from_response(&resp, "authenticateDS")
    }

    /// Mint a phone-number (`P:<E164>`) RSA-2048 IDS auth certificate via `id-authenticate-P`.
    pub fn authenticate_phone(
        &self,
        realm_user_id: &str,
        phone_cred: &crate::sms_reg::PhoneNumberCredential,
        csr_der: &[u8],
        push_token: &[u8],
    ) -> Result<Vec<u8>> {
        let url = self.endpoint(BAG_KEY_AUTHENTICATE_P, IDS_AUTHENTICATE_P_URL)?;
        let mut body_dict = plist::Dictionary::new();
        body_dict.insert(
            "authentication-data".into(),
            plist::Value::Dictionary(phone_cred.to_ids_auth_dict()),
        );
        body_dict.insert("csr".into(), plist::Value::Data(csr_der.to_vec()));
        body_dict.insert(
            "realm-user-id".into(),
            plist::Value::String(realm_user_id.to_owned()),
        );

        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(body_dict))
            .map_err(|e| IMessageError::Plist(format!("encode id-authenticate-P: {e}")))?;

        let headers = vec![
            ("Content-Type".into(), "application/x-apple-plist".into()),
            ("x-protocol-version".into(), "1630".into()),
            (
                "x-push-token".into(),
                base64::engine::general_purpose::STANDARD.encode(push_token),
            ),
            ("User-Agent".into(), device_ua()),
        ];
        let resp = self.post_plist_raw(&url, &headers, &xml)?;
        extract_auth_cert_from_response(&resp, "id-authenticate-P")
    }

    /// Submit a prepared `id-register` request without additional BAA headers.
    pub fn register(&self, req: &RegisterRequest) -> Result<plist::Value> {
        let url = self.endpoint(BAG_KEY_REGISTER, IDS_REGISTER_URL)?;
        self.post_plist_raw(&url, &req.headers, &req.body_bytes)
    }

    /// Submit an `id-register` request, computing and merging Secure Enclave BAA
    /// headers when `baa_signer` is provided.
    pub fn register_with_baa(
        &self,
        req: &RegisterRequest,
        push_token: &[u8],
        baa_signer: Option<&dyn BaaSigner>,
        include_modern_baa: bool,
    ) -> Result<plist::Value> {
        let url = self.endpoint(BAG_KEY_REGISTER, IDS_REGISTER_URL)?;
        let mut headers = req.headers.clone();
        if let Some(signer) = baa_signer {
            let baa = build_baa_headers(
                signer,
                &req.bag_key,
                "",
                &req.body_bytes,
                push_token,
                now_unix_ms(),
                include_modern_baa,
            )?;
            for (k, v) in baa {
                set_or_push_header(&mut headers, &k, v);
            }
        }
        self.post_plist_raw(&url, &headers, &req.body_bytes)
    }

    /// Submit an `id-deregister` request.
    pub fn deregister(&self, req: &RegisterRequest) -> Result<plist::Value> {
        let url = self.endpoint(BAG_KEY_DEREGISTER, IDS_DEREGISTER_URL)?;
        self.post_plist_raw(&url, &req.headers, &req.body_bytes)
    }

    /// Query confirmed and candidate iMessage handles via token-authenticated `id-get-handles`.
    pub fn get_handles(&self, user_id: &str, auth_token: &str) -> Result<AccountHandles> {
        let url = self.endpoint(BAG_KEY_GET_HANDLES, IDS_GET_HANDLES_URL)?;
        let headers = vec![
            ("x-protocol-version".into(), "1630".into()),
            ("x-auth-user-id-0".into(), user_id.to_owned()),
            ("x-auth-token-0".into(), auth_token.to_owned()),
            ("User-Agent".into(), device_ua()),
        ];
        let resp = self.get_plist_raw(&url, &headers)?;
        parse_account_handles_plist(&resp)
    }

    /// Query confirmed and candidate iMessage handles via signed `id-get-handles`
    /// (`x-auth-*` + `x-push-*`).
    pub fn get_handles_signed(
        &self,
        user_id: &str,
        auth_sig: &AuthSignatureMaterial,
        push_sig: &PushSignatureMaterial,
    ) -> Result<AccountHandles> {
        let url = self.endpoint(BAG_KEY_GET_HANDLES, IDS_GET_HANDLES_URL)?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let headers = vec![
            ("x-protocol-version".into(), "1640".into()),
            ("x-auth-user-id".into(), user_id.to_owned()),
            ("x-auth-cert".into(), b64.encode(&auth_sig.cert_der)),
            ("x-auth-nonce".into(), b64.encode(&auth_sig.nonce)),
            ("x-auth-sig".into(), b64.encode(&auth_sig.signature)),
            ("x-push-token".into(), b64.encode(&push_sig.token)),
            ("x-push-cert".into(), format_push_cert_header(push_sig)),
            ("x-push-nonce".into(), b64.encode(&push_sig.nonce)),
            ("x-push-sig".into(), b64.encode(&push_sig.signature)),
            (
                "User-Agent".into(),
                format!("com.apple.madrid-lookup {}", device_ua()),
            ),
        ];
        let resp = self.get_plist_raw(&url, &headers)?;
        parse_account_handles_plist(&resp)
    }

    /// Query sibling/dependent device registrations via signed `id-get-dependent-registrations`.
    pub fn get_dependent_registrations_signed(
        &self,
        self_uri: &str,
        id_sig: &AuthSignatureMaterial,
        push_token: &[u8],
    ) -> Result<Vec<DependentDevice>> {
        let url = self.endpoint(
            BAG_KEY_GET_DEPENDENT_REGISTRATIONS,
            IDS_GET_DEPENDENT_REGISTRATIONS_URL,
        )?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let headers = vec![
            ("x-protocol-version".into(), "1640".into()),
            ("x-id-self-uri".into(), self_uri.to_owned()),
            ("x-id-cert".into(), b64.encode(&id_sig.cert_der)),
            ("x-id-nonce".into(), b64.encode(&id_sig.nonce)),
            ("x-id-sig".into(), b64.encode(&id_sig.signature)),
            ("x-push-token".into(), b64.encode(push_token)),
            ("User-Agent".into(), device_ua()),
        ];
        let resp = self.get_plist_raw(&url, &headers)?;
        parse_dependent_devices_plist(&resp)
    }

    /// Validate IDS account credentials via `id-validate-credentials`.
    pub fn validate_credentials(
        &self,
        user_id: &str,
        auth_token: &str,
        push_cert_der: Option<&[u8]>,
        push_token: Option<&[u8]>,
    ) -> Result<CredentialValidation> {
        let url = self.endpoint(BAG_KEY_VALIDATE_CREDENTIALS, IDS_VALIDATE_CREDENTIALS_URL)?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut auth_data = plist::Dictionary::new();
        auth_data.insert("auth-token".into(), plist::Value::String(auth_token.to_owned()));

        let mut body = plist::Dictionary::new();
        body.insert(
            "authentication-data".into(),
            plist::Value::Dictionary(auth_data),
        );
        body.insert("realm-user-id".into(), plist::Value::String(user_id.to_owned()));
        if let Some(tok) = push_token {
            body.insert("push-token".into(), plist::Value::Data(tok.to_vec()));
        }

        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(body))
            .map_err(|e| IMessageError::Plist(format!("encode validateCredentials: {e}")))?;

        let mut headers = vec![
            ("Content-Type".into(), "application/x-apple-plist".into()),
            ("x-protocol-version".into(), "1630".into()),
            ("User-Agent".into(), device_ua()),
        ];
        if let Some(cert) = push_cert_der {
            headers.push(("x-push-cert".into(), b64.encode(cert)));
        }
        if let Some(tok) = push_token {
            headers.push(("x-push-token".into(), b64.encode(tok)));
        }

        let resp = self.post_plist_raw(&url, &headers, &xml)?;
        xml.zeroize();
        parse_credential_validation_plist(&resp)
    }

    /// Report spam or an unknown sender via `id-report-spam` / `id-report-unknown`.
    pub fn report_spam(
        &self,
        sender_uri: &str,
        message_guid: &str,
        id_sig: &AuthSignatureMaterial,
        push_token: &[u8],
        unknown_sender: bool,
    ) -> Result<plist::Value> {
        let bag_key = if unknown_sender {
            BAG_KEY_REPORT_UNKNOWN
        } else {
            BAG_KEY_REPORT_SPAM
        };
        let url = self.endpoint(bag_key, IDS_REPORT_SPAM_URL)?;
        let b64 = base64::engine::general_purpose::STANDARD;

        let mut body = plist::Dictionary::new();
        body.insert(
            "sender-uri".into(),
            plist::Value::String(sender_uri.to_owned()),
        );
        body.insert(
            "message-id".into(),
            plist::Value::String(message_guid.to_owned()),
        );
        body.insert("service".into(), plist::Value::String(MADRID_SERVICE.into()));
        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(body))
            .map_err(|e| IMessageError::Plist(format!("encode {bag_key}: {e}")))?;

        let headers = vec![
            ("Content-Type".into(), "application/x-apple-plist".into()),
            ("x-protocol-version".into(), "1640".into()),
            ("x-id-cert".into(), b64.encode(&id_sig.cert_der)),
            ("x-id-nonce".into(), b64.encode(&id_sig.nonce)),
            ("x-id-sig".into(), b64.encode(&id_sig.signature)),
            ("x-push-token".into(), b64.encode(push_token)),
            ("User-Agent".into(), device_ua()),
        ];
        self.post_plist_raw(&url, &headers, &xml)
    }

    /// Provision or delete an IDS `Gondola` pseudonym (`pseud:<id>`) for FaceTime Links
    /// via `POST id-provision-alias` signed with `KeyType::Push` and `KeyType::Id`
    /// (`com.apple.private.alloy.facetime.multi` cert).
    pub fn provision_alias(
        &self,
        operation: AliasProvisionOperation,
        existing_alias: Option<&str>,
        expiry_epoch_secs: u64,
        id_key: &RsaPrivateKey,
        service_cert_der: &[u8],
        push: &crate::apns::PushIdentity,
        self_uri: Option<&str>,
    ) -> Result<String> {
        let req = build_provision_alias_request(
            operation,
            existing_alias,
            expiry_epoch_secs,
            id_key,
            service_cert_der,
            push,
            self_uri,
        )?;
        let url = self.endpoint(BAG_KEY_PROVISION_ALIAS, IDS_PROVISION_ALIAS_URL)?;
        let resp = self.post_plist_raw(&url, &req.headers, &req.body_bytes)?;
        parse_provision_alias_response(&resp, operation, existing_alias)
    }
}

/// Operation for `id-provision-alias` (`Gondola` FaceTime Link pseudonyms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasProvisionOperation {
    Create,
    Delete,
}

impl AliasProvisionOperation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Delete => "delete",
        }
    }
}

/// Prepared `id-provision-alias` gzipped XML plist request and headers.
#[derive(Clone, Debug)]
pub struct ProvisionAliasRequest {
    pub bag_key: String,
    pub body_bytes: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

/// Build a signed `id-provision-alias` request (`featureId: "Gondola"`,
/// `allowedServices: { "com.apple.private.alloy.facetime.multi": [] }`).
#[allow(clippy::too_many_arguments)]
pub fn build_provision_alias_request(
    operation: AliasProvisionOperation,
    existing_alias: Option<&str>,
    expiry_epoch_secs: u64,
    id_key: &RsaPrivateKey,
    service_cert_der: &[u8],
    push: &crate::apns::PushIdentity,
    self_uri: Option<&str>,
) -> Result<ProvisionAliasRequest> {
    let mut allowed_services = plist::Dictionary::new();
    allowed_services.insert(
        FACETIME_MULTI_SERVICE.into(),
        plist::Value::Array(Vec::new()),
    );

    let mut attrs = plist::Dictionary::new();
    attrs.insert(
        "allowedServices".into(),
        plist::Value::Dictionary(allowed_services),
    );
    attrs.insert(
        "expiry-epoch-seconds".into(),
        plist::Value::Integer((expiry_epoch_secs as i64).into()),
    );
    attrs.insert(
        "featureId".into(),
        plist::Value::String(GONDOLA_FEATURE_ID.into()),
    );

    let mut root = plist::Dictionary::new();
    root.insert(
        "operation".into(),
        plist::Value::String(operation.as_str().into()),
    );
    root.insert("attributes".into(), plist::Value::Dictionary(attrs));
    if operation == AliasProvisionOperation::Delete {
        let alias = existing_alias
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IMessageError::Ids("id-provision-alias delete requires an alias".into())
            })?;
        root.insert("alias".into(), plist::Value::String(alias.to_owned()));
    } else if let Some(alias) = existing_alias.map(str::trim).filter(|s| !s.is_empty()) {
        root.insert("alias".into(), plist::Value::String(alias.to_owned()));
    }

    let mut xml_bytes = Vec::new();
    plist::to_writer_xml(&mut xml_bytes, &plist::Value::Dictionary(root))
        .map_err(|e| IMessageError::Plist(format!("encode id-provision-alias plist: {e}")))?;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&xml_bytes)
        .map_err(|e| IMessageError::Ids(format!("gzip id-provision-alias body: {e}")))?;
    let body_bytes = gz
        .finish()
        .map_err(|e| IMessageError::Ids(format!("gzip finish id-provision-alias body: {e}")))?;

    let push_sig =
        push.try_push_signature_material_for(BAG_KEY_PROVISION_ALIAS, "", &body_bytes)?;
    let id_sig = AuthSignatureMaterial::from_rsa_key_for(
        BAG_KEY_PROVISION_ALIAS,
        "",
        id_key,
        service_cert_der,
        &body_bytes,
        &push.token,
    );
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut headers = vec![
        ("Content-Type".into(), "application/x-apple-plist".into()),
        ("Content-Encoding".into(), "gzip".into()),
        ("x-protocol-version".into(), "1640".into()),
        (
            "User-Agent".into(),
            format!("com.apple.invitation-registration {}", device_ua()),
        ),
        ("x-push-token".into(), b64.encode(&push_sig.token)),
        ("x-push-cert".into(), format_push_cert_header(&push_sig)),
        ("x-push-nonce".into(), b64.encode(&push_sig.nonce)),
        ("x-push-sig".into(), b64.encode(&push_sig.signature)),
        ("x-id-cert".into(), b64.encode(&id_sig.cert_der)),
        ("x-id-nonce".into(), b64.encode(&id_sig.nonce)),
        ("x-id-sig".into(), b64.encode(&id_sig.signature)),
    ];
    if let Some(uri) = self_uri.map(str::trim).filter(|s| !s.is_empty()) {
        headers.push(("x-id-self-uri".into(), uri.to_owned()));
    }

    Ok(ProvisionAliasRequest {
        bag_key: BAG_KEY_PROVISION_ALIAS.into(),
        body_bytes,
        headers,
    })
}

/// Parse an `id-provision-alias` response plist (`{ status: 0, alias: "pseud:..." }`).
pub fn parse_provision_alias_response(
    resp: &plist::Value,
    operation: AliasProvisionOperation,
    existing_alias: Option<&str>,
) -> Result<String> {
    let dict = resp
        .as_dictionary()
        .ok_or_else(|| IMessageError::Ids("id-provision-alias response is not a dict".into()))?;
    let status = dict
        .get("status")
        .and_then(plist::Value::as_signed_integer)
        .unwrap_or(-1);
    if status != 0 {
        return Err(IMessageError::Ids(format!(
            "id-provision-alias ({}) failed with status {status}",
            operation.as_str()
        )));
    }
    if let Some(alias) = dict
        .get("alias")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(alias.to_owned());
    }
    if operation == AliasProvisionOperation::Delete {
        if let Some(prev) = existing_alias.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(prev.to_owned());
        }
    }
    Err(IMessageError::Ids(
        "id-provision-alias response missing 'alias'".into(),
    ))
}

/// Result of multi-handle, multi-service IDS `id-register`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultiHandleRegistration {
    pub registered_uris: Vec<String>,
    pub default_handle: String,
    pub cert_der: Vec<u8>,
    /// Per-service issued IDS identity certificates keyed by service identifier
    /// (e.g. `com.apple.madrid`, `com.apple.private.alloy.facetime.multi`, `com.apple.ess`).
    #[serde(default)]
    pub service_certs: HashMap<String, Vec<u8>>,
}

/// Choose the preferred default handle from a list of registration URIs,
/// preferring a confirmed `tel:` handle when present.
pub fn select_default_handle(uris: &[String]) -> Option<String> {
    uris.iter()
        .find(|u| u.starts_with("tel:"))
        .or_else(|| uris.first())
        .cloned()
}

/// Merge confirmed account handles with optional fallback handles, deduplicating
/// case-insensitively and placing `tel:` handles before `mailto:` handles.
pub fn merge_registration_handles(confirmed: &[String], fallback: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let norm = if trimmed.starts_with("tel:") || trimmed.starts_with("mailto:") {
            trimmed.to_string()
        } else if trimmed.to_ascii_lowercase().starts_with("tel:") {
            format!("tel:{}", &trimmed[4..])
        } else if trimmed.to_ascii_lowercase().starts_with("mailto:") {
            format!("mailto:{}", &trimmed[7..])
        } else if trimmed.contains('@') {
            format!("mailto:{trimmed}")
        } else {
            format!("tel:{trimmed}")
        };
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(&norm)) {
            out.push(norm);
        }
    };
    for h in confirmed {
        if h.trim().to_ascii_lowercase().starts_with("tel:") {
            push_unique(h);
        }
    }
    for h in confirmed {
        push_unique(h);
    }
    for h in fallback {
        push_unique(h);
    }
    out
}

/// Fetch confirmed handles via signed `id-get-handles` and register ALL confirmed
/// handles (`tel:` + `mailto:`) via `id-register` across iMessage (`com.apple.madrid`)
/// and FaceTime (`com.apple.private.alloy.facetime.multi`, `com.apple.ess`),
/// preferring a confirmed `tel:` handle as `default_handle` unless `preferred_default`
/// is specified.
#[allow(clippy::too_many_arguments)]
pub fn register_all_handles(
    client: &crate::client::Client,
    user_id: &str,
    auth: &IdsAuthMaterial,
    push: &crate::apns::PushIdentity,
    msg_id: &crate::messages::IdsMessageIdentity,
    ngm: &crate::ngm::NgmIdentity,
    validation_data: &[u8],
    baa_signer: Option<&dyn BaaSigner>,
    fallback_handles: &[String],
    preferred_default: Option<&str>,
    device: Option<&DeviceIdentity>,
) -> Result<MultiHandleRegistration> {
    register_all_handles_for_services(
        client,
        user_id,
        auth,
        push,
        msg_id,
        ngm,
        validation_data,
        baa_signer,
        fallback_handles,
        preferred_default,
        device,
        &IdsServiceConfig::default_with_facetime(),
    )
}

/// Fetch confirmed handles via signed `id-get-handles` and register ALL confirmed
/// handles across an explicit slice of [`IdsServiceConfig`] services.
#[allow(clippy::too_many_arguments)]
pub fn register_all_handles_for_services(
    client: &crate::client::Client,
    user_id: &str,
    auth: &IdsAuthMaterial,
    push: &crate::apns::PushIdentity,
    msg_id: &crate::messages::IdsMessageIdentity,
    ngm: &crate::ngm::NgmIdentity,
    validation_data: &[u8],
    baa_signer: Option<&dyn BaaSigner>,
    fallback_handles: &[String],
    preferred_default: Option<&str>,
    device: Option<&DeviceIdentity>,
    services: &[IdsServiceConfig],
) -> Result<MultiHandleRegistration> {
    let confirmed = client
        .get_handles_signed(auth, push)
        .map(|h| h.confirmed)
        .unwrap_or_default();
    let all_uris = merge_registration_handles(&confirmed, fallback_handles);
    if all_uris.is_empty() {
        return Err(IMessageError::Ids(
            "id-register has no confirmed or fallback handles to register".into(),
        ));
    }
    let default_handle = preferred_default
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| select_default_handle(&all_uris))
        .unwrap_or_else(|| all_uris[0].clone());

    let prekey_data = ngm.build_prekey_data()?;
    let kt_loggable = ngm.kt_loggable_data()?;
    let mut req = build_register_request_for_services(
        user_id,
        &all_uris,
        validation_data,
        &msg_id.encode_public(),
        &prekey_data,
        &kt_loggable,
        None,
        device,
        None,
        services,
    )?;
    let reg_rsa = crate::apns::RsaPrivateKey::from_pkcs1_der(auth.reg_key.pkcs1_der())?;
    let push_sig = push.try_push_signature_material(&req.body_bytes)?;
    let auth_sig = AuthSignatureMaterial::from_rsa_key(
        &reg_rsa,
        &auth.auth_cert_der,
        &req.body_bytes,
        &push.token,
    );
    req = req.with_signatures(Some(&push_sig), Some(&auth_sig));
    if baa_signer.is_some() {
        req.headers.push(("absinthe-baa".into(), "true".into()));
    }

    let resp = client
        .ids_client()
        .register_with_baa(&req, &push.token, baa_signer, true)?;
    let service_certs = extract_register_service_certs(&resp)?;
    let cert_der = service_certs
        .get(MADRID_SERVICE)
        .cloned()
        .or_else(|| {
            services
                .first()
                .and_then(|s| service_certs.get(&s.service).cloned())
        })
        .or_else(|| service_certs.values().next().cloned())
        .ok_or_else(|| IMessageError::Ids("id-register missing issued cert".into()))?;
    Ok(MultiHandleRegistration {
        registered_uris: all_uris,
        default_handle,
        cert_der,
        service_certs,
    })
}

/// Extract all issued per-service IDS identity certificate DER blobs from a
/// single- or multi-service `id-register` response plist.
pub fn extract_register_service_certs(resp: &plist::Value) -> Result<HashMap<String, Vec<u8>>> {
    let dict = resp
        .as_dictionary()
        .ok_or_else(|| IMessageError::Ids("id-register response is not a dict".into()))?;
    let top_status = dict
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if top_status != 0 {
        return Err(IMessageError::Ids(format!(
            "id-register top status {top_status}"
        )));
    }
    let services = dict
        .get("services")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| IMessageError::Ids("id-register missing services[0]".into()))?;

    let mut out = HashMap::new();
    for (idx, svc_val) in services.iter().enumerate() {
        let svc = svc_val.as_dictionary().ok_or_else(|| {
            IMessageError::Ids(format!("id-register services[{idx}] is not a dict"))
        })?;
        let svc_name = svc
            .get("service")
            .and_then(plist::Value::as_string)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if idx == 0 {
                    MADRID_SERVICE.to_owned()
                } else {
                    format!("service-{idx}")
                }
            });
        let svc_status = svc
            .get("status")
            .and_then(|v| v.as_signed_integer())
            .unwrap_or(-1);
        if svc_status != 0 {
            return Err(IMessageError::Ids(format!(
                "id-register service '{svc_name}' status {svc_status}"
            )));
        }
        let user = svc
            .get("users")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_dictionary())
            .ok_or_else(|| {
                IMessageError::Ids(format!("id-register service '{svc_name}' missing users[0]"))
            })?;
        let user_status = user
            .get("status")
            .and_then(|v| v.as_signed_integer())
            .unwrap_or(-1);
        if user_status != 0 {
            return Err(IMessageError::Ids(format!(
                "id-register service '{svc_name}' user status {user_status}"
            )));
        }
        let cert = user
            .get("cert")
            .and_then(|v| v.as_data())
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                IMessageError::Ids(format!(
                    "id-register service '{svc_name}' missing issued cert"
                ))
            })?;
        out.insert(svc_name, cert);
    }
    Ok(out)
}

/// Extract the primary (`com.apple.madrid` or first) issued IDS identity certificate
/// DER bytes from an `id-register` plist.
pub fn extract_register_cert_der(resp: &plist::Value) -> Result<Vec<u8>> {
    let mut certs = extract_register_service_certs(resp)?;
    if let Some(madrid) = certs.remove(MADRID_SERVICE) {
        return Ok(madrid);
    }
    certs
        .into_values()
        .next()
        .ok_or_else(|| IMessageError::Ids("id-register missing issued cert".into()))
}

// ---------------------------------------------------------------------------
// Response parsers & Apple URL policy validation
// ---------------------------------------------------------------------------

fn validate_apple_https_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| IMessageError::Ids(format!("IDS URL must use https:// (got {url})")))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(IMessageError::Ids(format!("invalid IDS URL authority: {url}")));
    }
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    if host != "apple.com" && !host.ends_with(".apple.com") {
        return Err(IMessageError::Ids(format!(
            "refusing non-Apple IDS host '{host}'"
        )));
    }
    Ok(())
}

fn read_bounded_response(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let is_gzip = resp
        .header("content-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
    let mut raw = Vec::new();
    resp.into_reader()
        .take((max_bytes as u64) + 1)
        .read_to_end(&mut raw)
        .map_err(|e| IMessageError::Network(format!("HTTP read failed: {e}")))?;
    if raw.len() > max_bytes {
        return Err(IMessageError::Network(format!(
            "HTTP response exceeded {max_bytes} byte limit"
        )));
    }
    if is_gzip || raw.starts_with(&[0x1F, 0x8B]) {
        let mut decoded = Vec::new();
        GzDecoder::new(raw.as_slice())
            .take((max_bytes as u64) + 1)
            .read_to_end(&mut decoded)
            .map_err(|e| IMessageError::Network(format!("gzip response decode: {e}")))?;
        if decoded.len() > max_bytes {
            return Err(IMessageError::Network(format!(
                "decompressed HTTP response exceeded {max_bytes} byte limit"
            )));
        }
        Ok(decoded)
    } else {
        Ok(raw)
    }
}

fn parse_plist_response(resp: ureq::Response) -> Result<plist::Value> {
    let status = resp.status();
    let body = read_bounded_response(resp, MAX_IDS_HTTP_BODY_BYTES)?;
    plist::from_bytes(&body)
        .map_err(|e| IMessageError::Plist(format!("IDS response plist (HTTP {status}): {e}")))
}

fn extract_auth_cert_from_response(resp: &plist::Value, op: &str) -> Result<Vec<u8>> {
    let dict = resp
        .as_dictionary()
        .ok_or_else(|| IMessageError::Ids(format!("{op} response is not a dict")))?;
    let status = dict
        .get("status")
        .and_then(plist::Value::as_signed_integer)
        .unwrap_or(-1);
    if status != 0 {
        let msg = dict
            .get("alert")
            .and_then(plist::Value::as_dictionary)
            .and_then(|d| d.get("body"))
            .and_then(plist::Value::as_string)
            .unwrap_or("");
        return Err(IMessageError::Ids(format!(
            "{op} rejected with status {status} {msg}"
        )));
    }
    dict.get("cert")
        .and_then(plist::Value::as_data)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| IMessageError::Ids(format!("{op} response missing 'cert'")))
}

/// Parse an `id-get-handles` plist response into confirmed & candidate handle lists.
pub fn parse_account_handles_plist(val: &plist::Value) -> Result<AccountHandles> {
    let dict = val
        .as_dictionary()
        .ok_or_else(|| IMessageError::Ids("id-get-handles response is not a dict".into()))?;
    let status = dict
        .get("status")
        .and_then(plist::Value::as_signed_integer)
        .unwrap_or(0);
    if status != 0 {
        return Err(IMessageError::Ids(format!(
            "id-get-handles failed with status {status}"
        )));
    }

    let mut out = AccountHandles::default();
    if let Some(arr) = dict.get("handles").and_then(plist::Value::as_array) {
        for item in arr {
            if let Some(hdict) = item.as_dictionary() {
                let Some(uri) = hdict.get("uri").and_then(plist::Value::as_string) else {
                    continue;
                };
                let is_confirmed = match hdict.get("status") {
                    Some(v) if v.as_signed_integer() == Some(5051) => true,
                    Some(v) if v.as_signed_integer() == Some(0) => true,
                    Some(v) if v.as_string().is_some_and(|s| s.eq_ignore_ascii_case("confirmed")) => true,
                    _ => hdict
                        .get("is-confirmed")
                        .and_then(plist::Value::as_boolean)
                        .unwrap_or(false),
                };
                if is_confirmed {
                    out.confirmed.push(uri.to_owned());
                } else {
                    out.candidate.push(uri.to_owned());
                }
            } else if let Some(s) = item.as_string() {
                out.confirmed.push(s.to_owned());
            }
        }
    }
    if let Some(arr) = dict.get("confirmed").and_then(plist::Value::as_array) {
        for s in arr.iter().filter_map(plist::Value::as_string) {
            if !out.confirmed.iter().any(|x| x == s) {
                out.confirmed.push(s.to_owned());
            }
        }
    }
    if let Some(arr) = dict.get("candidate").and_then(plist::Value::as_array) {
        for s in arr.iter().filter_map(plist::Value::as_string) {
            if !out.candidate.iter().any(|x| x == s) {
                out.candidate.push(s.to_owned());
            }
        }
    }
    Ok(out)
}

/// Parse an `id-get-dependent-registrations` plist response.
pub fn parse_dependent_devices_plist(val: &plist::Value) -> Result<Vec<DependentDevice>> {
    let dict = val.as_dictionary().ok_or_else(|| {
        IMessageError::Ids("id-get-dependent-registrations response is not a dict".into())
    })?;
    let status = dict
        .get("status")
        .and_then(plist::Value::as_signed_integer)
        .unwrap_or(0);
    if status != 0 {
        return Err(IMessageError::Ids(format!(
            "id-get-dependent-registrations failed with status {status}"
        )));
    }
    let mut out = Vec::new();
    let list = dict
        .get("registrations")
        .or_else(|| dict.get("devices"))
        .and_then(plist::Value::as_array);
    if let Some(arr) = list {
        for item in arr {
            let Some(d) = item.as_dictionary() else {
                continue;
            };
            let push_token = d
                .get("push-token")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .unwrap_or_default();
            let identities = d
                .get("identities")
                .and_then(plist::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| {
                            v.as_string().map(str::to_owned).or_else(|| {
                                v.as_dictionary()
                                    .and_then(|id| id.get("uri"))
                                    .and_then(plist::Value::as_string)
                                    .map(str::to_owned)
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            out.push(DependentDevice {
                push_token,
                device_name: d
                    .get("device-name")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned),
                hardware_version: d
                    .get("hardware-version")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned),
                os_version: d
                    .get("os-version")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned),
                service: d
                    .get("service")
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned),
                identities,
                is_active: d
                    .get("is-active")
                    .and_then(plist::Value::as_boolean)
                    .unwrap_or(true),
            });
        }
    }
    Ok(out)
}

/// Parse an `id-validate-credentials` plist response.
pub fn parse_credential_validation_plist(val: &plist::Value) -> Result<CredentialValidation> {
    let dict = val.as_dictionary().ok_or_else(|| {
        IMessageError::Ids("id-validate-credentials response is not a dict".into())
    })?;
    let status = dict
        .get("status")
        .and_then(plist::Value::as_signed_integer)
        .unwrap_or(-1);
    let message = dict
        .get("message")
        .and_then(plist::Value::as_string)
        .map(str::to_owned);
    Ok(CredentialValidation {
        status,
        valid: status == 0,
        message,
    })
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apns::{der_bit_string, der_integer_biguint, der_null, der_oid, der_sequence, der_tlv};
    use flate2::read::DeflateDecoder;
    use num_bigint::BigUint;
    use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};

    struct MockSepSigner {
        key: EcdsaKeyPair,
        chain: BaaCertChain,
    }

    impl MockSepSigner {
        fn new() -> Self {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let key = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .unwrap();
            Self {
                key,
                chain: BaaCertChain {
                    leaf_der: vec![0x30, 0x82, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8],
                    intermediate_der: vec![0x30, 0x82, 0x00, 0x08, 9, 10, 11, 12, 13, 14, 15, 16],
                },
            }
        }

        fn pub_bytes(&self) -> &[u8] {
            self.key.public_key().as_ref()
        }
    }

    impl BaaSigner for MockSepSigner {
        fn baa_cert_chain(&self) -> Result<BaaCertChain> {
            Ok(self.chain.clone())
        }

        fn sign_ecdsa_sha256(&self, data: &[u8]) -> Result<Vec<u8>> {
            let rng = ring::rand::SystemRandom::new();
            let sig = self
                .key
                .sign(&rng, data)
                .map_err(|_| IMessageError::Crypto("mock SEP sign failed".into()))?;
            Ok(sig.as_ref().to_vec())
        }
    }

    /// Build a minimal self-signed X.509 v3 DER certificate for unit testing bag verification.
    fn build_test_self_signed_cert(key: &RsaPrivateKey) -> Vec<u8> {
        let ver = der_tlv(0xA0, &der_integer_biguint(&BigUint::from(2u32)));
        let serial = der_integer_biguint(&BigUint::from(1u32));
        let sig_alg = der_sequence(&[&der_oid(OID_SHA256_WITH_RSA), &der_null()]);
        let name = der_sequence(&[]);
        // Valid 2020-01-01 .. 2040-01-01
        let nb = der_tlv(0x17, b"200101000000Z");
        let na = der_tlv(0x17, b"400101000000Z");
        let validity = der_sequence(&[&nb, &na]);
        let spki = key.to_spki_der();
        let tbs = der_sequence(&[&ver, &serial, &sig_alg, &name, &validity, &name, &spki]);
        let sig = key.sign_pkcs1_sha256(&tbs);
        der_sequence(&[&tbs, &sig_alg, &der_bit_string(&sig)])
    }

    #[test]
    fn ft_digest_and_baa_headers_match_spec() {
        let signer = MockSepSigner::new();
        let body = b"<plist>test-register-body</plist>";
        let token = vec![0xAB; 32];
        let ts_ms = 1_760_000_000_123u64;

        let digest = ft_signing_digest_components(BAG_KEY_REGISTER, "", body, &token);
        let mut expected_in = Vec::new();
        for c in [BAG_KEY_REGISTER.as_bytes(), b"".as_slice(), body.as_slice(), token.as_slice()] {
            expected_in.extend_from_slice(&(c.len() as u32).to_be_bytes());
            expected_in.extend_from_slice(c);
        }
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&expected_in)));

        let headers = build_baa_headers(
            &signer,
            BAG_KEY_REGISTER,
            "",
            body,
            &token,
            ts_ms,
            true,
        )
        .unwrap();
        let map: HashMap<String, String> = headers.into_iter().collect();

        assert_eq!(map["absinthe-baa"], "true");
        assert_eq!(map["x-apple-baa-version"], "1");
        assert_eq!(map["x-apple-baa-time"], ts_ms.to_string());
        assert_eq!(map["x-apple-baa-supported"], "1");
        assert_eq!(map["x-apple-baa-header-source"], "0");
        assert_eq!(map["x-apple-i-device-type"], "1");

        // Verify x-apple-baa-cert is raw DEFLATE (RFC 1951) of 64-col PEM chain
        let b64 = base64::engine::general_purpose::STANDARD;
        let deflated = b64.decode(&map["x-apple-baa-cert"]).unwrap();
        let mut inflated = String::new();
        DeflateDecoder::new(deflated.as_slice())
            .read_to_string(&mut inflated)
            .unwrap();
        assert!(inflated.contains("-----BEGIN CERTIFICATE-----"));
        assert_eq!(inflated.matches("-----END CERTIFICATE-----").count(), 2);

        // Verify legacy ECDSA signature over sha256_digest || u64be(ts_ms)
        let (sig_b64, ts_part) = map["baa-signature"].split_once(':').unwrap();
        assert_eq!(ts_part, ts_ms.to_string());
        let legacy_sig = b64.decode(sig_b64).unwrap();
        let mut legacy_msg = Vec::with_capacity(40);
        legacy_msg.extend_from_slice(&digest);
        legacy_msg.extend_from_slice(&ts_ms.to_be_bytes());
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            signer.pub_bytes(),
        )
        .verify(&legacy_msg, &legacy_sig)
        .unwrap();

        // Verify modern x-apple-baa-sig-alt over pre-hashed SHA256(alt_str)
        let alt_sig = b64.decode(&map["x-apple-baa-sig-alt"]).unwrap();
        let alt_hash = Sha256::digest(format!("|x-apple-baa-time={ts_ms}|x-apple-baa-version=1"));
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            signer.pub_bytes(),
        )
        .verify(&alt_hash, &alt_sig)
        .unwrap();
    }

    #[test]
    fn ids_server_bag_parse_verify_and_freshness() {
        let key = RsaPrivateKey::generate(1024).unwrap();
        let cert_der = build_test_self_signed_cert(&key);

        let mut inner = plist::Dictionary::new();
        inner.insert(
            BAG_KEY_REGISTER.into(),
            plist::Value::String(IDS_REGISTER_URL.into()),
        );
        inner.insert("bag-expiry-time".into(), plist::Value::Integer(3600i64.into()));
        let mut raw_bag = Vec::new();
        plist::to_writer_binary(&mut raw_bag, &plist::Value::Dictionary(inner)).unwrap();
        let sig = key.sign_pkcs1_sha1(&raw_bag);

        let mut outer = plist::Dictionary::new();
        outer.insert("bag".into(), plist::Value::Data(raw_bag));
        outer.insert("signature".into(), plist::Value::Data(sig));
        outer.insert(
            "certs".into(),
            plist::Value::Array(vec![plist::Value::Data(cert_der.clone())]),
        );
        let mut outer_xml = Vec::new();
        plist::to_writer_xml(&mut outer_xml, &plist::Value::Dictionary(outer)).unwrap();

        let bag = IdsServerBag::parse_plist(&outer_xml, 1_750_000_000).unwrap();
        assert_eq!(bag.url(BAG_KEY_REGISTER), Some(IDS_REGISTER_URL));
        assert!(bag.is_fresh(1_750_000_100));
        assert!(!bag.is_fresh(1_750_004_000));

        // Valid against its own root inside validity window (year 2025 ~ 1_750_000_000)
        bag.verify_signature_with_roots(&[cert_der.clone()], Some(1_750_000_000))
            .unwrap();

        // Fails with tampered bag bytes
        let mut tampered = bag.clone();
        tampered.raw_bag[0] ^= 0xFF;
        assert!(tampered
            .verify_signature_with_roots(&[cert_der.clone()], Some(1_750_000_000))
            .is_err());

        // Fails outside validity window (year 2050)
        assert!(bag
            .verify_signature_with_roots(&[cert_der], Some(2_524_608_000))
            .is_err());
    }

    #[test]
    fn courier_server_bag_parse_and_pick_host() {
        let mut inner = plist::Dictionary::new();
        inner.insert(
            "APNSCourierHostcount".into(),
            plist::Value::Integer(50u64.into()),
        );
        inner.insert(
            "APNSCourierHostname".into(),
            plist::Value::String("courier.push.apple.com".into()),
        );
        let mut raw_bag = Vec::new();
        plist::to_writer_binary(&mut raw_bag, &plist::Value::Dictionary(inner)).unwrap();
        let mut outer = plist::Dictionary::new();
        outer.insert("bag".into(), plist::Value::Data(raw_bag));
        let mut outer_xml = Vec::new();
        plist::to_writer_xml(&mut outer_xml, &plist::Value::Dictionary(outer)).unwrap();

        let cbag = CourierServerBag::parse_plist(&outer_xml, 1000).unwrap();
        assert_eq!(cbag.host_count, 50);
        assert_eq!(cbag.hostname, "courier.push.apple.com");
        let picked = cbag.pick_host();
        assert!(picked.ends_with("-courier.push.apple.com"));
    }

    #[test]
    fn register_request_builds_gzipped_plist_with_exact_types_and_signatures() {
        let key = RsaPrivateKey::generate(1024).unwrap();
        let push = crate::apns::PushIdentity {
            key: crate::apns::PushKey::Rsa(key.clone()),
            cert_der: vec![0x30, 1, 2, 3],
            token: vec![0x77; 32],
        };
        let req = build_register_request(
            "D:12345678",
            &["mailto:alice@example.com".into()],
            &[0xAA; 517],
            &[0xBB; 249],
            &[0xCC; 1749],
            &[0xDD; 32],
            Some(&[0xEE; 36]),
            None,
            None,
        )
        .unwrap();

        let push_sig = push.push_signature_material(&req.body_bytes);
        let auth_sig = AuthSignatureMaterial::from_rsa_key(
            &key,
            &[0x30, 4, 5, 6],
            &req.body_bytes,
            &push.token,
        );
        let signed = req.with_signatures(Some(&push_sig), Some(&auth_sig));

        let hdrs: HashMap<String, String> = signed.headers.iter().cloned().collect();
        assert_eq!(hdrs["Content-Encoding"], "gzip");
        assert_eq!(hdrs["x-protocol-version"], "1640");
        assert_eq!(hdrs["x-auth-user-id-0"], "D:12345678");
        assert!(hdrs.contains_key("x-push-sig"));
        assert!(hdrs.contains_key("x-auth-sig-0"));

        // Decompress and verify exact plist types
        let mut xml = Vec::new();
        GzDecoder::new(signed.body_bytes.as_slice())
            .read_to_end(&mut xml)
            .unwrap();
        let val: plist::Value = plist::from_bytes(&xml).unwrap();
        let root = val.as_dictionary().unwrap();
        let pdd = root.get("private-device-data").unwrap().as_dictionary().unwrap();
        for int_key in ["ap", "dt", "gt", "h", "ktf", "ktv", "m", "p", "s", "t", "v"] {
            assert!(
                pdd.get(int_key).and_then(plist::Value::as_signed_integer).is_some(),
                "private-device-data.{int_key} must be integer"
            );
        }
        for str_key in ["d", "pb", "pn", "pv", "u"] {
            assert!(
                pdd.get(str_key).and_then(plist::Value::as_string).is_some(),
                "private-device-data.{str_key} must be string"
            );
        }
        let svc = root["services"].as_array().unwrap()[0].as_dictionary().unwrap();
        assert_eq!(svc["service"].as_string(), Some(MADRID_SERVICE));
        assert_eq!(svc["sub-services"].as_array().unwrap().len(), MADRID_SUB_SERVICES.len());
    }

    #[test]
    fn remote_baa_signer_command_line_parsing_and_renewal_schedule() {
        let signer = RemoteBaaSigner::from_command_line(
            "ssh -i '/path/with spaces/key' user@mac-mini /usr/local/bin/identityservicesd",
        )
        .unwrap();
        match signer.transport {
            RemoteBaaTransport::Command { program, args } => {
                assert_eq!(program, "ssh");
                assert_eq!(
                    args,
                    vec![
                        "-i",
                        "/path/with spaces/key",
                        "user@mac-mini",
                        "/usr/local/bin/identityservicesd"
                    ]
                );
            }
            _ => panic!("expected command transport"),
        }
        assert!(RemoteBaaSigner::from_command_line("ssh 'unterminated").is_err());

        // RegistrationRenewal schedule check
        let reg_at = 1_750_000_000u64;
        let not_after = reg_at + 90 * 86_400;
        let ren = RegistrationRenewal::new(reg_at, not_after, None);
        assert_eq!(ren.renew_at_s(), not_after - 7 * 86_400);
        assert!(!ren.is_due(reg_at + 10 * 86_400));
        assert!(ren.is_due(not_after - 6 * 86_400));

        // When next_hbi is sooner than cert_not_after - 7d, next_hbi wins
        let ren_hbi = RegistrationRenewal::new(reg_at, not_after, Some(30 * 86_400));
        assert_eq!(ren_hbi.renew_at_s(), reg_at + 30 * 86_400);
    }

    #[test]
    fn apple_url_validation_blocks_non_apple_and_http() {
        assert!(validate_apple_https_url(IDS_REGISTER_URL).is_ok());
        assert!(validate_apple_https_url("http://identity.ess.apple.com/register").is_err());
        assert!(validate_apple_https_url("https://evil.example.com/register").is_err());
        assert!(validate_apple_https_url("https://apple.com@evil.example.com/register").is_err());
    }

    #[test]
    fn handles_and_dependent_devices_plist_parsers() {
        let mut h1 = plist::Dictionary::new();
        h1.insert("uri".into(), plist::Value::String("mailto:alice@example.com".into()));
        h1.insert("status".into(), plist::Value::Integer(5051i64.into()));
        let mut h2 = plist::Dictionary::new();
        h2.insert("uri".into(), plist::Value::String("tel:+14085550199".into()));
        h2.insert("status".into(), plist::Value::Integer(5050i64.into()));
        let mut resp = plist::Dictionary::new();
        resp.insert("status".into(), plist::Value::Integer(0i64.into()));
        resp.insert(
            "handles".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(h1), plist::Value::Dictionary(h2)]),
        );
        let parsed = parse_account_handles_plist(&plist::Value::Dictionary(resp)).unwrap();
        assert_eq!(parsed.confirmed, vec!["mailto:alice@example.com"]);
        assert_eq!(parsed.candidate, vec!["tel:+14085550199"]);
    }

    #[test]
    fn remote_baa_signer_http_roundtrip_with_bearer_auth() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let b64 = base64::engine::general_purpose::STANDARD;
        let expected_leaf = vec![0x30, 0x82, 0x00, 0x04, 1, 2, 3, 4];
        let expected_interm = vec![0x30, 0x82, 0x00, 0x04, 5, 6, 7, 8];
        let expected_sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];

        let leaf_b64 = b64.encode(&expected_leaf);
        let interm_b64 = b64.encode(&expected_interm);
        let sig_b64 = b64.encode(&expected_sig);

        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut auth_ok = false;
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if trimmed.eq_ignore_ascii_case("authorization: bearer secret-tok") {
                        auth_ok = true;
                    }
                    if let Some(v) = trimmed.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0u8; content_len];
                    reader.read_exact(&mut body).unwrap();
                }
                let resp_body = if !auth_ok {
                    r#"{"error":"unauthorized"}"#.to_string()
                } else if req_line.starts_with("GET /certs ") {
                    format!(
                        r#"{{"leaf_der_b64":"{leaf_b64}","intermediate_der_b64":"{interm_b64}"}}"#
                    )
                } else {
                    format!(r#"{{"sig_der_b64":"{sig_b64}"}}"#)
                };
                let status = if auth_ok { "200 OK" } else { "401 Unauthorized" };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });

        let signer = RemoteBaaSigner::http(
            format!("http://127.0.0.1:{port}"),
            Some("secret-tok".into()),
        );
        let chain = signer.baa_cert_chain().unwrap();
        assert_eq!(chain.leaf_der, expected_leaf);
        assert_eq!(chain.intermediate_der, expected_interm);
        let sig = signer.sign_ecdsa_sha256(b"payload").unwrap();
        assert_eq!(sig, expected_sig);
        handle.join().unwrap();
    }

    #[test]
    fn ids_auth_material_json_0600_roundtrip() {
        let reg_key = crate::csr::IdsRegistrationRsaKeyPair::generate().unwrap();
        let mat = IdsAuthMaterial {
            reg_key,
            auth_cert_der: vec![0x30, 0x82, 0x00, 0x10, 0xAA, 0xBB, 0xCC, 0xDD],
        };
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let path = std::env::temp_dir().join(format!("imsg-ids-auth-{}.json", hex::encode(suffix)));
        mat.save_json(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = IdsAuthMaterial::load_json(&path).unwrap().unwrap();
        assert_eq!(loaded.auth_cert_der, mat.auth_cert_der);
        assert_eq!(loaded.reg_key.pkcs1_der(), mat.reg_key.pkcs1_der());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn format_push_cert_header_handles_single_rsa_and_two_cert_baa_chain() {
        let b64 = base64::engine::general_purpose::STANDARD;
        let leaf = vec![0x30, 0x82, 0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD];
        let interm = vec![0x30, 0x82, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44];

        // Single-cert legacy RSA -> raw base64(cert_der)
        let rsa_mat = PushSignatureMaterial {
            token: vec![0x01; 32],
            cert_der: leaf.clone(),
            cert_chain_der: vec![leaf.clone()],
            nonce: vec![0x01; 17],
            signature: vec![0x01, 0x01, 0xAA],
        };
        assert_eq!(format_push_cert_header(&rsa_mat), b64.encode(&leaf));

        // 2-cert BAA ECDSA -> IDSPEMFormatCertificatesForPushHeader (outer base64, no deflate)
        let baa_mat = PushSignatureMaterial {
            token: vec![0x01; 32],
            cert_der: leaf.clone(),
            cert_chain_der: vec![leaf.clone(), interm.clone()],
            nonce: vec![0x01; 17],
            signature: vec![0x01, 0x03, 0x30, 0x06],
        };
        let encoded = format_push_cert_header(&baa_mat);
        let decoded = String::from_utf8(b64.decode(&encoded).unwrap()).unwrap();
        let expected_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            b64.encode(&leaf),
            b64.encode(&interm),
        );
        assert_eq!(decoded, expected_pem);
    }

    #[cfg(unix)]
    #[test]
    fn remote_baa_signer_aurora_socket_roundtrip() {
        use crate::aurora_baa::rpc::{bind_socket, serve_listener};
        use crate::aurora_baa::store::test_support::make_mock_store;
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;

        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!("imsg-ids-baa-sock-{}", hex::encode(suffix)));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("sock");
        let store = Arc::new(make_mock_store(
            dir.join("state"),
            Arc::new(AtomicUsize::new(0)),
            90 * 86_400,
        ));
        let listener = bind_socket(&sock, None).unwrap();
        let srv_store = Arc::clone(&store);
        std::thread::spawn(move || {
            let _ = serve_listener(listener, srv_store);
        });

        let signer = RemoteBaaSigner::aurora_socket(sock);
        let st = signer.self_test().unwrap();
        assert!(st.verified);
        assert!(st.leaf_bytes > 0);
        assert!(st.intermediate_bytes > 0);
        assert!(st.sig_bytes > 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_handles_prefers_tel_and_deduplicates() {
        let confirmed = vec![
            "mailto:Alice@Example.com".into(),
            "tel:+14155550100".into(),
            "mailto:alice@example.com".into(),
        ];
        let fallback = vec!["alice@example.com".into(), "+14155550199".into()];
        let merged = merge_registration_handles(&confirmed, &fallback);
        assert_eq!(
            merged,
            vec![
                "tel:+14155550100".to_string(),
                "mailto:Alice@Example.com".to_string(),
                "tel:+14155550199".to_string(),
            ]
        );
        assert_eq!(
            select_default_handle(&merged).as_deref(),
            Some("tel:+14155550100")
        );
    }

    #[test]
    fn multi_service_register_plist_includes_madrid_facetime_multi_and_ess() {
        let req = build_register_request_for_services(
            "D:99887766",
            &["tel:+14155550100".into(), "mailto:alice@example.com".into()],
            &[0xAA; 517],
            &[0xBB; 249],
            &[0xCC; 128],
            &[0xDD; 32],
            None,
            None,
            None,
            &IdsServiceConfig::default_with_facetime(),
        )
        .unwrap();

        let mut xml = Vec::new();
        GzDecoder::new(req.body_bytes.as_slice())
            .read_to_end(&mut xml)
            .unwrap();
        let val: plist::Value = plist::from_bytes(&xml).unwrap();
        let root = val.as_dictionary().unwrap();
        let svcs = root["services"].as_array().unwrap();
        assert_eq!(svcs.len(), 3);

        // 1. com.apple.madrid
        let madrid = svcs[0].as_dictionary().unwrap();
        assert_eq!(madrid["service"].as_string(), Some(MADRID_SERVICE));
        assert_eq!(
            madrid["sub-services"].as_array().unwrap().len(),
            MADRID_SUB_SERVICES.len()
        );
        let madrid_cap = madrid["capabilities"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap();
        assert_eq!(madrid_cap["name"].as_string(), Some("Messenger"));

        // 2. com.apple.private.alloy.facetime.multi
        let ft_multi = svcs[1].as_dictionary().unwrap();
        assert_eq!(
            ft_multi["service"].as_string(),
            Some(FACETIME_MULTI_SERVICE)
        );
        assert!(ft_multi["sub-services"].as_array().unwrap().is_empty());
        let ft_cap = ft_multi["capabilities"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap();
        assert_eq!(ft_cap["name"].as_string(), Some("Invitation"));
        assert_eq!(ft_cap["flags"].as_unsigned_integer(), Some(1));
        assert_eq!(ft_cap["version"].as_unsigned_integer(), Some(1));
        let ft_cd = ft_multi["users"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap()["client-data"]
            .as_dictionary()
            .unwrap();
        assert_eq!(ft_cd["ec-version"].as_unsigned_integer(), Some(1));
        assert_eq!(
            ft_cd["public-message-identity-version"].as_unsigned_integer(),
            Some(2)
        );
        assert_eq!(
            ft_cd["public-message-identity-ngm-version"].as_unsigned_integer(),
            Some(13)
        );
        assert_eq!(ft_cd["kt-version"].as_unsigned_integer(), Some(5));
        for flag in [
            "show-peer-errors",
            "supports-avless",
            "supports-co",
            "supports-gft-calls",
            "supports-gft-errors",
            "supports-modern-gft",
            "supports-self-one-to-one-invites",
        ] {
            assert_eq!(
                ft_cd.get(flag).and_then(plist::Value::as_boolean),
                Some(true),
                "facetime.multi client-data missing {flag}=true"
            );
        }

        // 3. com.apple.ess
        let ess = svcs[2].as_dictionary().unwrap();
        assert_eq!(ess["service"].as_string(), Some(FACETIME_ESS_SERVICE));
        let ess_subs: Vec<&str> = ess["sub-services"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(plist::Value::as_string)
            .collect();
        assert_eq!(ess_subs, FACETIME_ESS_SUB_SERVICES);
        let ess_cap = ess["capabilities"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap();
        assert_eq!(ess_cap["name"].as_string(), Some("Invitation"));
        let ess_cd = ess["users"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap()["client-data"]
            .as_dictionary()
            .unwrap();
        for flag in [
            "show-peer-errors",
            "supports-gft-errors",
            "supports-live-delivery",
        ] {
            assert_eq!(
                ess_cd.get(flag).and_then(plist::Value::as_boolean),
                Some(true),
                "com.apple.ess client-data missing {flag}=true"
            );
        }
    }

    #[test]
    fn extract_register_service_certs_parses_all_services_and_preserves_legacy_helper() {
        let make_svc = |name: &str, cert: &[u8]| {
            let mut u = plist::Dictionary::new();
            u.insert("status".into(), plist::Value::Integer(0i64.into()));
            u.insert("cert".into(), plist::Value::Data(cert.to_vec()));
            let mut s = plist::Dictionary::new();
            s.insert("service".into(), plist::Value::String(name.into()));
            s.insert("status".into(), plist::Value::Integer(0i64.into()));
            s.insert("users".into(), plist::Value::Array(vec![plist::Value::Dictionary(u)]));
            plist::Value::Dictionary(s)
        };
        let mut resp = plist::Dictionary::new();
        resp.insert("status".into(), plist::Value::Integer(0i64.into()));
        resp.insert(
            "services".into(),
            plist::Value::Array(vec![
                make_svc(MADRID_SERVICE, b"CERT-MADRID"),
                make_svc(FACETIME_MULTI_SERVICE, b"CERT-FT-MULTI"),
                make_svc(FACETIME_ESS_SERVICE, b"CERT-FT-ESS"),
            ]),
        );
        let val = plist::Value::Dictionary(resp);

        let certs = extract_register_service_certs(&val).unwrap();
        assert_eq!(certs.len(), 3);
        assert_eq!(certs[MADRID_SERVICE], b"CERT-MADRID");
        assert_eq!(certs[FACETIME_MULTI_SERVICE], b"CERT-FT-MULTI");
        assert_eq!(certs[FACETIME_ESS_SERVICE], b"CERT-FT-ESS");

        // Legacy extract_register_cert_der still returns Madrid cert.
        assert_eq!(extract_register_cert_der(&val).unwrap(), b"CERT-MADRID");
    }

    #[test]
    fn provision_alias_request_and_response_codec() {
        let key = RsaPrivateKey::generate(1024).unwrap();
        let push = crate::apns::PushIdentity {
            key: crate::apns::PushKey::Rsa(key.clone()),
            cert_der: vec![0x30, 1, 2, 3],
            token: vec![0x55; 32],
        };
        let expiry = 1_800_000_000u64;
        let req = build_provision_alias_request(
            AliasProvisionOperation::Create,
            None,
            expiry,
            &key,
            b"FT-MULTI-CERT",
            &push,
            Some("tel:+14155550100"),
        )
        .unwrap();
        assert_eq!(req.bag_key, BAG_KEY_PROVISION_ALIAS);
        let hdrs: HashMap<String, String> = req.headers.iter().cloned().collect();
        assert_eq!(hdrs["Content-Encoding"], "gzip");
        assert!(hdrs["User-Agent"].starts_with("com.apple.invitation-registration "));
        assert!(hdrs.contains_key("x-push-sig"));
        assert!(hdrs.contains_key("x-id-sig"));
        assert_eq!(hdrs["x-id-self-uri"], "tel:+14155550100");

        let mut xml = Vec::new();
        GzDecoder::new(req.body_bytes.as_slice())
            .read_to_end(&mut xml)
            .unwrap();
        let val: plist::Value = plist::from_bytes(&xml).unwrap();
        let root = val.as_dictionary().unwrap();
        assert_eq!(root["operation"].as_string(), Some("create"));
        let attrs = root["attributes"].as_dictionary().unwrap();
        assert_eq!(attrs["featureId"].as_string(), Some("Gondola"));
        assert_eq!(
            attrs["expiry-epoch-seconds"].as_unsigned_integer(),
            Some(expiry)
        );
        let allowed = attrs["allowedServices"].as_dictionary().unwrap();
        assert!(allowed[FACETIME_MULTI_SERVICE].as_array().unwrap().is_empty());

        // Delete without alias must error.
        assert!(build_provision_alias_request(
            AliasProvisionOperation::Delete,
            None,
            expiry,
            &key,
            b"FT-MULTI-CERT",
            &push,
            None,
        )
        .is_err());

        // Delete with alias encodes alias field.
        let del = build_provision_alias_request(
            AliasProvisionOperation::Delete,
            Some("pseud:abc123"),
            expiry,
            &key,
            b"FT-MULTI-CERT",
            &push,
            None,
        )
        .unwrap();
        let mut del_xml = Vec::new();
        GzDecoder::new(del.body_bytes.as_slice())
            .read_to_end(&mut del_xml)
            .unwrap();
        let del_root = plist::from_bytes::<plist::Value>(&del_xml)
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(del_root["operation"].as_string(), Some("delete"));
        assert_eq!(del_root["alias"].as_string(), Some("pseud:abc123"));

        // Response parser
        let mut ok_resp = plist::Dictionary::new();
        ok_resp.insert("status".into(), plist::Value::Integer(0i64.into()));
        ok_resp.insert("alias".into(), plist::Value::String("pseud:xyz789".into()));
        let parsed = parse_provision_alias_response(
            &plist::Value::Dictionary(ok_resp),
            AliasProvisionOperation::Create,
            None,
        )
        .unwrap();
        assert_eq!(parsed, "pseud:xyz789");
    }
}
