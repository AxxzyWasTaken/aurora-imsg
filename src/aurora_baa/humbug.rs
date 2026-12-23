//! Apple Humbug BAA certificate minting (`https://humb.apple.com/humbug/baa`).
//!
//! Mints 2-certificate BAA chains (`[leaf_der, intermediate_der]`) directly from
//! SEP hardware keys without booting macOS or using Windows Albert FairPlay keys:
//! - [`BaaProfile::Ids`]: `com.apple.identityservicesd` (100-day validity, IDS BAA)
//! - [`BaaProfile::Apns`]: `com.apple.apsd` (~3-year validity, native ECDSA APNs)

use crate::aurora_baa::hw::DeviceHardwareInfo;
use crate::aurora_baa::sep::{
    SepKeyBackend, ATTEST_GEN_COMMITTED, PUB_LEN, SYSKEY_GEN_FACTORY, SYSKEY_SIK, SYSKEY_UIK,
};
use crate::csr::cert_validity_unix;
use crate::error::{IMessageError, Result};
use sha2::{Digest as _, Sha256};
use std::io::Read as _;

pub const HUMBUG_BAA_URL: &str = "https://humb.apple.com/humbug/baa";
pub const DEFAULT_OS_BUILD_VERSION: &str = "24E263";
pub const OS_BUILD_ENV_VAR: &str = "AURORA_BAA_OS_BUILD";

const MAX_HUMBUG_RESPONSE_BYTES: usize = 256 * 1024;
const SIK_PUB_LEN: usize = 97;
const UIK_PUB_LEN: usize = 65;

const IDS_OIDS: &[&str] = &[
    "1.2.840.113635.100.10.1",
    "1.2.840.113635.100.8.7",
    "1.2.840.113635.100.8.12",
    "1.2.840.113635.100.8.3",
];

const APNS_OIDS: &[&str] = &[
    "1.2.840.113635.100.8.12",
    "1.2.840.113635.100.8.5",
    "1.2.840.113635.100.8.2",
];

/// Supported Apple BAA certificate profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BaaProfile {
    /// `com.apple.identityservicesd` — IDS registration BAA (~100 days).
    Ids,
    /// `com.apple.apsd` — native APNs ECDSA push client certificate (~3 years).
    Apns,
}

impl BaaProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ids => "ids",
            Self::Apns => "apns",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ids" | "identityservicesd" | "com.apple.identityservicesd" => Ok(Self::Ids),
            "apns" | "apsd" | "com.apple.apsd" => Ok(Self::Apns),
            other => Err(IMessageError::Protocol(format!(
                "unknown BAA profile '{other}' (expected 'ids' or 'apns')"
            ))),
        }
    }

    pub fn app_id(self) -> &'static str {
        match self {
            Self::Ids => "com.apple.identityservicesd",
            Self::Apns => "com.apple.apsd",
        }
    }

    pub fn proc_name(self) -> &'static str {
        match self {
            Self::Ids => "identityservicesd",
            Self::Apns => "apsd",
        }
    }

    /// Requested certificate validity in minutes (`Validity` in `RKProperties`).
    pub fn validity_minutes(self) -> u64 {
        match self {
            Self::Ids => 144_000,   // 100 days
            Self::Apns => 1_555_200, // 1080 days (~3 years)
        }
    }

    /// Auto-renewal window in seconds before `notAfter`.
    pub fn renew_before_secs(self) -> u64 {
        match self {
            Self::Ids => 14 * 86_400,
            Self::Apns => 30 * 86_400,
        }
    }

    pub fn oids(self) -> &'static [&'static str] {
        match self {
            Self::Ids => IDS_OIDS,
            Self::Apns => APNS_OIDS,
        }
    }

    pub fn app_specific_data(self) -> Option<&'static [u8]> {
        match self {
            Self::Ids => None,
            Self::Apns => Some(&[0x01]),
        }
    }

    pub fn user_agent(self) -> String {
        format!(
            "iOS Device Activator (MobileActivation-1015.60.1) - {}",
            self.proc_name()
        )
    }
}

/// Verified 2-certificate BAA chain returned by Apple Humbug.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintedCertChain {
    pub leaf_der: Vec<u8>,
    pub intermediate_der: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
}

pub fn resolved_os_build_version() -> String {
    std::env::var(OS_BUILD_ENV_VAR)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_OS_BUILD_VERSION.to_owned())
}

/// Build the inner `RKProperties` XML plist bytes.
pub fn build_rk_properties_plist(
    hw: &DeviceHardwareInfo,
    sik_pub: &[u8],
    uik_pub: &[u8],
    rk_pub: &[u8; PUB_LEN],
    profile: BaaProfile,
    os_build: &str,
) -> Result<Vec<u8>> {
    if sik_pub.len() != SIK_PUB_LEN {
        return Err(IMessageError::Crypto(format!(
            "unexpected SIKPub length {} (expected {SIK_PUB_LEN})",
            sik_pub.len()
        )));
    }
    if uik_pub.len() != UIK_PUB_LEN {
        return Err(IMessageError::Crypto(format!(
            "unexpected UIKPub length {} (expected {UIK_PUB_LEN})",
            uik_pub.len()
        )));
    }
    if rk_pub[0] != 0x04 {
        return Err(IMessageError::Crypto(
            "RKCertificationPub must be an uncompressed 65-byte P-256 point".into(),
        ));
    }

    let mut dict = plist::Dictionary::new();
    dict.insert(
        "UniqueChipID".into(),
        plist::Value::Integer(plist::Integer::from(hw.ecid)),
    );
    dict.insert(
        "ChipID".into(),
        plist::Value::Integer(plist::Integer::from(hw.chip_id as u64)),
    );
    dict.insert(
        "BoardId".into(),
        plist::Value::Integer(plist::Integer::from(hw.board_id as u64)),
    );
    dict.insert("SecurityDomain".into(), plist::Value::Integer(1u64.into()));
    dict.insert(
        "SerialNumber".into(),
        plist::Value::String(hw.serial_number.clone()),
    );
    dict.insert(
        "OsBuildVersion".into(),
        plist::Value::String(os_build.to_owned()),
    );
    dict.insert("scrtAttestation".into(), plist::Value::Integer(0u64.into()));
    dict.insert("CertType".into(), plist::Value::Integer(0u64.into()));
    dict.insert(
        "Validity".into(),
        plist::Value::Integer(plist::Integer::from(profile.validity_minutes())),
    );
    dict.insert("CACert".into(), plist::Value::Integer(0u64.into()));
    dict.insert(
        "OIDSToInclude".into(),
        plist::Value::Array(
            profile
                .oids()
                .iter()
                .map(|oid| plist::Value::String((*oid).to_owned()))
                .collect(),
        ),
    );
    dict.insert("SIKPub".into(), plist::Value::Data(sik_pub.to_vec()));
    dict.insert("UIKPub".into(), plist::Value::Data(uik_pub.to_vec()));
    dict.insert(
        "RKCertificationPub".into(),
        plist::Value::Data(rk_pub.to_vec()),
    );
    dict.insert(
        "AppID".into(),
        plist::Value::String(profile.app_id().to_owned()),
    );
    if let Some(app_data) = profile.app_specific_data() {
        dict.insert(
            "AppSpecificData".into(),
            plist::Value::Data(app_data.to_vec()),
        );
    }

    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &plist::Value::Dictionary(dict))
        .map_err(|e| IMessageError::Plist(format!("encode RKProperties plist: {e}")))?;
    Ok(out)
}

/// Build the outer Humbug BAA XML plist request body.
pub fn build_humbug_request_body(
    rk_certification: &[u8],
    rk_properties_xml: &[u8],
    rk_properties_sig: &[u8],
) -> Result<Vec<u8>> {
    let mut outer = plist::Dictionary::new();
    outer.insert(
        "RKCertification".into(),
        plist::Value::Data(rk_certification.to_vec()),
    );
    outer.insert(
        "RKProperties".into(),
        plist::Value::Data(rk_properties_xml.to_vec()),
    );
    outer.insert(
        "RKPropertiesSignature".into(),
        plist::Value::Data(rk_properties_sig.to_vec()),
    );

    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &plist::Value::Dictionary(outer))
        .map_err(|e| IMessageError::Plist(format!("encode Humbug request plist: {e}")))?;
    Ok(out)
}

/// Extract the uncompressed 65-byte P-256 public key point from an X.509 DER certificate.
pub fn extract_x509_p256_pubkey(cert_der: &[u8]) -> Result<[u8; PUB_LEN]> {
    let mut pos = 0;
    let (tag, outer) = der_read_tlv(cert_der, &mut pos)?;
    if tag != 0x30 || pos != cert_der.len() {
        return Err(IMessageError::Crypto(
            "X.509 cert: outer element is not a single SEQUENCE".into(),
        ));
    }
    let mut op = 0;
    let (tbs_tag, tbs) = der_read_tlv(outer, &mut op)?;
    if tbs_tag != 0x30 {
        return Err(IMessageError::Crypto(
            "X.509 cert: TBSCertificate is not a SEQUENCE".into(),
        ));
    }

    let mut tp = 0;
    // Optional explicit [0] version
    if tbs.get(tp) == Some(&0xA0) {
        let _ = der_read_tlv(tbs, &mut tp)?;
    }
    let _ = der_read_tlv(tbs, &mut tp)?; // serialNumber
    let _ = der_read_tlv(tbs, &mut tp)?; // signature AlgorithmIdentifier
    let _ = der_read_tlv(tbs, &mut tp)?; // issuer
    let _ = der_read_tlv(tbs, &mut tp)?; // validity
    let _ = der_read_tlv(tbs, &mut tp)?; // subject
    let (spki_tag, spki) = der_read_tlv(tbs, &mut tp)?;
    if spki_tag != 0x30 {
        return Err(IMessageError::Crypto(
            "X.509 cert: subjectPublicKeyInfo is not a SEQUENCE".into(),
        ));
    }

    let mut sp = 0;
    let (alg_tag, _alg) = der_read_tlv(spki, &mut sp)?;
    if alg_tag != 0x30 {
        return Err(IMessageError::Crypto(
            "X.509 cert: SPKI algorithm is not a SEQUENCE".into(),
        ));
    }
    let (bs_tag, bs) = der_read_tlv(spki, &mut sp)?;
    if bs_tag != 0x03 || bs.is_empty() || bs[0] != 0x00 {
        return Err(IMessageError::Crypto(
            "X.509 cert: SPKI subjectPublicKey is not an aligned BIT STRING".into(),
        ));
    }
    let pt = &bs[1..];
    if pt.len() != PUB_LEN || pt[0] != 0x04 {
        return Err(IMessageError::Crypto(format!(
            "X.509 cert: expected 65-byte uncompressed P-256 point, got {} bytes",
            pt.len()
        )));
    }
    let mut out = [0u8; PUB_LEN];
    out.copy_from_slice(pt);
    Ok(out)
}

fn der_read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8])> {
    if *pos >= data.len() {
        return Err(IMessageError::Crypto("DER: unexpected EOF".into()));
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err(IMessageError::Crypto("DER: truncated length".into()));
    }
    let first = data[*pos];
    *pos += 1;
    let len = if first < 0x80 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || *pos + count > data.len() {
            return Err(IMessageError::Crypto("DER: invalid length encoding".into()));
        }
        let mut acc = 0usize;
        for _ in 0..count {
            acc = (acc << 8) | (data[*pos] as usize);
            *pos += 1;
        }
        acc
    };
    let end = pos
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("DER: length overflow".into()))?;
    if end > data.len() {
        return Err(IMessageError::Crypto("DER: element exceeds buffer".into()));
    }
    let content = &data[*pos..end];
    *pos = end;
    Ok((tag, content))
}

/// Parse and verify the 2 concatenated PEM certificates returned by Humbug.
pub fn parse_and_verify_humbug_certs(
    pem_body: &[u8],
    expected_rk_pub: &[u8; PUB_LEN],
) -> Result<MintedCertChain> {
    let mut cursor = pem_body;
    let certs: Vec<Vec<u8>> = rustls_pemfile::certs(&mut cursor)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| IMessageError::Crypto(format!("parse Humbug PEM certs: {e}")))?
        .into_iter()
        .map(|c| c.as_ref().to_vec())
        .collect();
    if certs.len() != 2 {
        return Err(IMessageError::Crypto(format!(
            "Humbug returned {} PEM certificate(s), expected 2",
            certs.len()
        )));
    }
    let leaf_der = certs[0].clone();
    let intermediate_der = certs[1].clone();

    let leaf_pub = extract_x509_p256_pubkey(&leaf_der)?;
    if leaf_pub != *expected_rk_pub {
        return Err(IMessageError::Crypto(
            "Humbug leaf certificate public key does not match SEP RK public key".into(),
        ));
    }

    let (not_before, not_after) = cert_validity_unix(&leaf_der)?;
    Ok(MintedCertChain {
        leaf_der,
        intermediate_der,
        not_before,
        not_after,
    })
}

/// Mint a live Apple BAA certificate chain from `https://humb.apple.com/humbug/baa`
/// for a SEP ref-key `handle` + `rk_pub`.
pub fn mint_baa_cert(
    sep: &dyn SepKeyBackend,
    hw: &DeviceHardwareInfo,
    handle: &[u8],
    rk_pub: &[u8; PUB_LEN],
    profile: BaaProfile,
) -> Result<MintedCertChain> {
    let sik_pub = sep.syskey_pub(SYSKEY_SIK, SYSKEY_GEN_FACTORY)?;
    let uik_pub = sep.syskey_pub(SYSKEY_UIK, ATTEST_GEN_COMMITTED)?;
    let rk_cert = sep.attest(SYSKEY_UIK, ATTEST_GEN_COMMITTED, handle, &[], &[])?;

    let os_build = resolved_os_build_version();
    let rk_props_xml =
        build_rk_properties_plist(hw, &sik_pub, &uik_pub, rk_pub, profile, &os_build)?;

    let digest: [u8; 32] = Sha256::digest(&rk_props_xml).into();
    let rk_props_sig = sep.sign(handle, &digest)?;

    let body = build_humbug_request_body(&rk_cert, &rk_props_xml, &rk_props_sig)?;

    let agent = crate::tls::apple_root_only_agent();
    let resp = agent
        .post(HUMBUG_BAA_URL)
        .set("Content-Type", "application/xml")
        .set("Accept-Encoding", "identity")
        .set("User-Agent", &profile.user_agent())
        .set("x-jmet-deviceid", &hw.udid())
        .send_bytes(&body)
        .map_err(|e| IMessageError::Network(format!("Humbug BAA POST failed: {e}")))?;

    let http_status = resp.status();
    if http_status != 200 {
        return Err(IMessageError::Network(format!(
            "Humbug BAA returned HTTP {http_status}"
        )));
    }
    let humbug_status = resp.header("HUMBUG_XHEADER_STATUS").unwrap_or("");
    if humbug_status != "0" {
        return Err(IMessageError::Ids(format!(
            "Humbug BAA rejected request (HUMBUG_XHEADER_STATUS={humbug_status:?})"
        )));
    }
    let is_gzip = resp
        .header("Content-Encoding")
        .map(|v| v.eq_ignore_ascii_case("gzip"))
        .unwrap_or(false);

    let mut raw_bytes = Vec::new();
    let mut reader = resp
        .into_reader()
        .take((MAX_HUMBUG_RESPONSE_BYTES as u64) + 1);
    reader
        .read_to_end(&mut raw_bytes)
        .map_err(|e| IMessageError::Network(format!("Humbug BAA read body: {e}")))?;
    if raw_bytes.len() > MAX_HUMBUG_RESPONSE_BYTES {
        return Err(IMessageError::Network(
            "Humbug BAA response exceeded size limit".into(),
        ));
    }

    let resp_bytes = if is_gzip {
        let mut dec = flate2::read::GzDecoder::new(&raw_bytes[..])
            .take((MAX_HUMBUG_RESPONSE_BYTES as u64) + 1);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| IMessageError::Network(format!("Humbug BAA gzip decode: {e}")))?;
        if out.len() > MAX_HUMBUG_RESPONSE_BYTES {
            return Err(IMessageError::Network(
                "Humbug BAA decompressed response exceeded size limit".into(),
            ));
        }
        out
    } else {
        raw_bytes
    };

    parse_and_verify_humbug_certs(&resp_bytes, rk_pub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 0x80 {
            out.push(val.len() as u8);
        } else {
            out.push(0x81);
            out.push(val.len() as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn build_synthetic_p256_cert(pubkey: &[u8; 65]) -> Vec<u8> {
        let alg = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            ]
            .concat(),
        );
        let mut bitstr = Vec::with_capacity(66);
        bitstr.push(0x00);
        bitstr.extend_from_slice(pubkey);
        let spki = der_tlv(0x30, &[alg, der_tlv(0x03, &bitstr)].concat());
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x17, b"290101000000Z"),
            ]
            .concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[0x02])), // v3
                der_tlv(0x02, &[0x01]),                 // serial
                der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])),
                der_tlv(0x30, &[]), // issuer
                validity,
                der_tlv(0x30, &[]), // subject
                spki,
            ]
            .concat(),
        );
        der_tlv(0x30, &tbs)
    }

    fn to_pem(der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
    }

    #[test]
    fn rk_properties_plist_matches_ids_and_apns_profiles() {
        let hw = DeviceHardwareInfo {
            chip_id: 0x8103,
            ecid: 0x0011_2233_4455_6677,
            board_id: 0x24,
            aon_security: 0x0800_002F,
            serial_number: "TESTSERIAL01".into(),
            model: "Synthetic Mac".into(),
            compatible: vec!["apple,synthetic".into()],
        };
        let mut sik = vec![0x04u8];
        sik.extend_from_slice(&[0x11; 96]);
        let mut uik = vec![0x04u8];
        uik.extend_from_slice(&[0x22; 64]);
        let mut rk = [0x33u8; 65];
        rk[0] = 0x04;

        let ids_xml =
            build_rk_properties_plist(&hw, &sik, &uik, &rk, BaaProfile::Ids, "24E263").unwrap();
        let ids_val: plist::Value = plist::from_bytes(&ids_xml).unwrap();
        let d = ids_val.as_dictionary().unwrap();
        assert_eq!(
            d.get("AppID").and_then(plist::Value::as_string),
            Some("com.apple.identityservicesd")
        );
        assert_eq!(
            d.get("Validity").and_then(plist::Value::as_unsigned_integer),
            Some(144_000)
        );
        assert!(d.get("AppSpecificData").is_none());
        assert_eq!(
            d.get("OIDSToInclude").and_then(plist::Value::as_array).unwrap().len(),
            4
        );

        let apns_xml =
            build_rk_properties_plist(&hw, &sik, &uik, &rk, BaaProfile::Apns, "24E263").unwrap();
        let apns_val: plist::Value = plist::from_bytes(&apns_xml).unwrap();
        let d2 = apns_val.as_dictionary().unwrap();
        assert_eq!(
            d2.get("AppID").and_then(plist::Value::as_string),
            Some("com.apple.apsd")
        );
        assert_eq!(
            d2.get("Validity").and_then(plist::Value::as_unsigned_integer),
            Some(1_555_200)
        );
        assert_eq!(
            d2.get("AppSpecificData").and_then(plist::Value::as_data),
            Some(&[0x01][..])
        );
        assert_eq!(
            d2.get("OIDSToInclude").and_then(plist::Value::as_array).unwrap().len(),
            3
        );
    }

    #[test]
    fn parse_and_verify_humbug_certs_checks_leaf_pubkey_and_validity() {
        let mut rk = [0x55u8; 65];
        rk[0] = 0x04;
        let leaf = build_synthetic_p256_cert(&rk);
        let mut other_rk = [0x66u8; 65];
        other_rk[0] = 0x04;
        let interm = build_synthetic_p256_cert(&other_rk);

        let pem = format!("{}{}", to_pem(&leaf), to_pem(&interm));
        let chain = parse_and_verify_humbug_certs(pem.as_bytes(), &rk).unwrap();
        assert_eq!(chain.leaf_der, leaf);
        assert_eq!(chain.intermediate_der, interm);
        assert_eq!(chain.not_before, 1_767_225_600); // 2026-01-01T00:00:00Z
        assert!(chain.not_after > chain.not_before);

        // Wrong expected rk_pub must fail closed
        assert!(parse_and_verify_humbug_certs(pem.as_bytes(), &other_rk).is_err());
    }
}
