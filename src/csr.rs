//! IDS registration keypairs, pure-DER PKCS#10 CSR construction, and X.509
//! certificate validity parsing (`identityservicesd` / `IDSRegistrationKeyManager`).
//!
//! Provides:
//! - [`IdsRegistrationRsaKeyPair`]: RSA-2048 registration keypair generating
//!   `sha256WithRSAEncryption` PKCS#10 CSRs with `CN=<lowercase_hex(SHA1(user_id))>`
//!   for `authenticateDS` / `authenticateUsers` (Apple rejects `sha1WithRSAEncryption`
//!   with IDS status `6008`).
//! - [`IdsRegistrationKeyPair`]: ECDSA P-256 registration keypair generating
//!   `ecdsa-with-SHA256` PKCS#10 CSRs.
//! - [`cert_validity_unix`]: X.509 DER `Validity` (`notBefore`, `notAfter`)
//!   parser returning Unix timestamps in seconds.

use crate::apns::RsaPrivateKey;
use crate::error::{IMessageError, Result};
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, RSA_PKCS1_SHA256,
};
use sha1::Digest as _;
use zeroize::Zeroizing;

/// OID 2.5.4.3 (`commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID 1.2.840.113549.1.1.1 (`rsaEncryption`).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// OID 1.2.840.113549.1.1.11 (`sha256WithRSAEncryption`).
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// OID 1.2.840.113549.1.1.5 (`sha1WithRSAEncryption`).
const OID_SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
/// OID 1.2.840.10045.2.1 (`id-ecPublicKey`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID 1.2.840.10045.3.1.7 (`prime256v1` / NIST P-256).
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// OID 1.2.840.10045.4.3.2 (`ecdsa-with-SHA256`).
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// ECDSA P-256 IDS registration keypair and PKCS#10 CSR builder.
pub struct IdsRegistrationKeyPair {
    pkcs8_der: Zeroizing<Vec<u8>>,
    key_pair: EcdsaKeyPair,
}

impl IdsRegistrationKeyPair {
    /// Generate a fresh ECDSA P-256 keypair.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| IMessageError::Crypto("ECDSA P-256 keypair generation failed".into()))?;
        Self::from_pkcs8_der(doc.as_ref())
    }

    /// Load an ECDSA P-256 keypair from PKCS#8 DER bytes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng)
            .map_err(|_| IMessageError::Crypto("invalid ECDSA P-256 PKCS#8 DER".into()))?;
        Ok(Self {
            pkcs8_der: Zeroizing::new(der.to_vec()),
            key_pair,
        })
    }

    /// Load an ECDSA P-256 keypair from a PKCS#8 PEM string.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let der = Zeroizing::new(decode_pem_block(pem)?);
        Self::from_pkcs8_der(&der)
    }

    /// Export PKCS#8 DER bytes.
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// Export PKCS#8 PEM string (`-----BEGIN PRIVATE KEY-----`).
    pub fn to_pem(&self) -> String {
        encode_pem("PRIVATE KEY", &self.pkcs8_der)
    }

    /// Uncompressed 65-byte SEC1 P-256 public key point (`0x04 || X || Y`).
    pub fn public_key_bytes(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    /// DER-encoded X.509 `SubjectPublicKeyInfo` for this P-256 key.
    pub fn public_key_spki_der(&self) -> Vec<u8> {
        let alg = der_sequence(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
        der_sequence(&[alg, der_bit_string(self.public_key_bytes())])
    }

    /// Build a DER-encoded PKCS#10 CSR for `user_id` with
    /// `CN=<lowercase_hex(SHA1(user_id))>` signed with `ecdsa-with-SHA256`.
    pub fn csr_der(&self, user_id: &str) -> Result<Vec<u8>> {
        let cn = user_id_cn(user_id);
        self.csr_der_with_cn(&cn)
    }

    /// Build a DER-encoded PKCS#10 CSR with an explicit Common Name (`CN`).
    pub fn csr_der_with_cn(&self, cn: &str) -> Result<Vec<u8>> {
        let spki = self.public_key_spki_der();
        let cri = build_certification_request_info(cn, &spki);
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, &cri)
            .map_err(|_| IMessageError::Crypto("ECDSA P-256 CSR signing failed".into()))?;
        let sig_alg = der_sequence(&[der_oid(OID_ECDSA_WITH_SHA256)]);
        Ok(der_sequence(&[cri, sig_alg, der_bit_string(sig.as_ref())]))
    }

    /// Build a PEM-encoded PKCS#10 CSR for `user_id`.
    pub fn csr_pem(&self, user_id: &str) -> Result<String> {
        Ok(encode_pem("CERTIFICATE REQUEST", &self.csr_der(user_id)?))
    }
}

impl Clone for IdsRegistrationKeyPair {
    fn clone(&self) -> Self {
        Self::from_pkcs8_der(&self.pkcs8_der).expect("cached ECDSA PKCS#8 DER is valid")
    }
}

impl std::fmt::Debug for IdsRegistrationKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdsRegistrationKeyPair")
            .field("public_key_len", &self.public_key_bytes().len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// RSA-2048 IDS registration keypair used for `authenticateDS` CSRs and
/// `x-auth-*` request signing.
pub struct IdsRegistrationRsaKeyPair {
    pkcs1_der: Zeroizing<Vec<u8>>,
    key: RsaPrivateKey,
}

impl IdsRegistrationRsaKeyPair {
    /// Generate a fresh RSA-2048 keypair (`e = 65537`).
    pub fn generate() -> Result<Self> {
        let key = RsaPrivateKey::generate(2048)?;
        let der = Zeroizing::new(key.to_pkcs1_der());
        Self::from_pkcs1_der(&der)
    }

    /// Load an RSA-2048 keypair from PKCS#1 `RSAPrivateKey` DER bytes.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self> {
        // Validate with ring to ensure RSA-2048+ CRT parameters are sound.
        RsaKeyPair::from_der(der)
            .map_err(|_| IMessageError::Crypto("invalid RSA PKCS#1 DER keypair".into()))?;
        let key = RsaPrivateKey::from_pkcs1_der(der)?;
        Ok(Self {
            pkcs1_der: Zeroizing::new(der.to_vec()),
            key,
        })
    }

    /// Load an RSA-2048 keypair from PKCS#8 `PrivateKeyInfo` DER bytes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let pkcs1 = Zeroizing::new(unwrap_pkcs8_rsa_to_pkcs1(der)?);
        Self::from_pkcs1_der(&pkcs1)
    }

    /// Load an RSA-2048 keypair from either PKCS#1 (`RSA PRIVATE KEY`) or
    /// PKCS#8 (`PRIVATE KEY`) PEM.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let der = Zeroizing::new(decode_pem_block(pem)?);
        if pem.contains("BEGIN RSA PRIVATE KEY") {
            Self::from_pkcs1_der(&der)
        } else if pem.contains("BEGIN PRIVATE KEY") {
            Self::from_pkcs8_der(&der)
        } else {
            Self::from_pkcs1_der(&der).or_else(|_| Self::from_pkcs8_der(&der))
        }
    }

    /// Export PKCS#1 `RSAPrivateKey` DER bytes.
    pub fn pkcs1_der(&self) -> &[u8] {
        &self.pkcs1_der
    }

    /// Export PKCS#1 PEM (`-----BEGIN RSA PRIVATE KEY-----`).
    pub fn to_pem(&self) -> String {
        encode_pem("RSA PRIVATE KEY", &self.pkcs1_der)
    }

    /// Borrow the underlying [`crate::apns::RsaPrivateKey`] for IDS request
    /// signing (`AuthSignatureMaterial`).
    pub fn key(&self) -> &RsaPrivateKey {
        &self.key
    }

    /// DER-encoded X.509 `SubjectPublicKeyInfo` for this RSA public key.
    pub fn public_key_spki_der(&self) -> Result<Vec<u8>> {
        let kp = RsaKeyPair::from_der(&self.pkcs1_der)
            .map_err(|_| IMessageError::Crypto("parse cached RSA keypair".into()))?;
        let alg = der_sequence(&[der_oid(OID_RSA_ENCRYPTION), der_null()]);
        Ok(der_sequence(&[alg, der_bit_string(kp.public().as_ref())]))
    }

    /// Build a DER-encoded PKCS#10 CSR for `user_id` with
    /// `CN=<lowercase_hex(SHA1(user_id))>` signed with `sha256WithRSAEncryption`.
    pub fn csr_der(&self, user_id: &str) -> Result<Vec<u8>> {
        let cn = user_id_cn(user_id);
        self.csr_der_with_cn(&cn)
    }

    /// Build a DER-encoded PKCS#10 CSR with an explicit Common Name (`CN`),
    /// signed with `sha256WithRSAEncryption`.
    pub fn csr_der_with_cn(&self, cn: &str) -> Result<Vec<u8>> {
        self.sign_csr_rsa(cn, true)
    }

    /// Build a DER-encoded PKCS#10 CSR signed with legacy `sha1WithRSAEncryption`.
    ///
    /// Note: Do not use for `authenticateDS` (Apple rejects SHA-1 CSRs with
    /// status `6008`); use [`Self::csr_der`] instead.
    pub fn csr_der_sha1(&self, user_id: &str) -> Result<Vec<u8>> {
        let cn = user_id_cn(user_id);
        self.sign_csr_rsa(&cn, false)
    }

    /// Build a PEM-encoded PKCS#10 CSR for `user_id`.
    pub fn csr_pem(&self, user_id: &str) -> Result<String> {
        Ok(encode_pem("CERTIFICATE REQUEST", &self.csr_der(user_id)?))
    }

    fn sign_csr_rsa(&self, cn: &str, use_sha256: bool) -> Result<Vec<u8>> {
        let kp = RsaKeyPair::from_der(&self.pkcs1_der)
            .map_err(|_| IMessageError::Crypto("parse cached RSA keypair".into()))?;
        let spki_alg = der_sequence(&[der_oid(OID_RSA_ENCRYPTION), der_null()]);
        let spki = der_sequence(&[spki_alg, der_bit_string(kp.public().as_ref())]);
        let cri = build_certification_request_info(cn, &spki);

        let (sig, oid) = if use_sha256 {
            let rng = SystemRandom::new();
            let mut sig = vec![0u8; kp.public().modulus_len()];
            kp.sign(&RSA_PKCS1_SHA256, &rng, &cri, &mut sig)
                .map_err(|_| IMessageError::Crypto("RSA CSR signing failed".into()))?;
            (sig, OID_SHA256_WITH_RSA)
        } else {
            (self.key.sign_pkcs1_sha1(&cri), OID_SHA1_WITH_RSA)
        };

        let sig_alg = der_sequence(&[der_oid(oid), der_null()]);
        Ok(der_sequence(&[cri, sig_alg, der_bit_string(&sig)]))
    }
}

impl Clone for IdsRegistrationRsaKeyPair {
    fn clone(&self) -> Self {
        Self::from_pkcs1_der(&self.pkcs1_der).expect("cached RSA PKCS#1 DER is valid")
    }
}

impl std::fmt::Debug for IdsRegistrationRsaKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdsRegistrationRsaKeyPair")
            .field("pkcs1_der_len", &self.pkcs1_der.len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Compute the IDS CSR Common Name: lowercase hex of `SHA1(user_id)`.
pub fn user_id_cn(user_id: &str) -> String {
    let digest = sha1::Sha1::digest(user_id.as_bytes());
    hex::encode(digest)
}

/// Parse an X.509 DER certificate's `Validity` field and return
/// `(not_before, not_after)` as Unix timestamps in seconds.
pub fn cert_validity_unix(cert_der: &[u8]) -> Result<(u64, u64)> {
    let mut pos = 0;
    let (tag, cert_content) = der_read_tlv(cert_der, &mut pos)?;
    if tag != 0x30 {
        return Err(IMessageError::Crypto(
            "X.509 cert: outer element is not a SEQUENCE".into(),
        ));
    }

    let mut cpos = 0;
    let (tbs_tag, tbs) = der_read_tlv(cert_content, &mut cpos)?;
    if tbs_tag != 0x30 {
        return Err(IMessageError::Crypto(
            "X.509 cert: TBSCertificate is not a SEQUENCE".into(),
        ));
    }

    // TBSCertificate ::= SEQUENCE {
    //   version [0] EXPLICIT Version DEFAULT v1,
    //   serialNumber INTEGER,
    //   signature AlgorithmIdentifier,
    //   issuer Name,
    //   validity Validity,
    //   ...
    // }
    let mut tpos = 0;
    let (first_tag, _) = der_read_tlv(tbs, &mut tpos)?;
    if first_tag == 0xa0 {
        // Skip serialNumber
        let _ = der_read_tlv(tbs, &mut tpos)?;
    }
    // Skip signature AlgorithmIdentifier
    let _ = der_read_tlv(tbs, &mut tpos)?;
    // Skip issuer Name
    let _ = der_read_tlv(tbs, &mut tpos)?;
    // Read validity SEQUENCE
    let (val_tag, validity) = der_read_tlv(tbs, &mut tpos)?;
    if val_tag != 0x30 {
        return Err(IMessageError::Crypto(
            "X.509 cert: Validity is not a SEQUENCE".into(),
        ));
    }

    let mut vpos = 0;
    let (nb_tag, nb_bytes) = der_read_tlv(validity, &mut vpos)?;
    let (na_tag, na_bytes) = der_read_tlv(validity, &mut vpos)?;

    let not_before = parse_x509_time(nb_tag, nb_bytes)?;
    let not_after = parse_x509_time(na_tag, na_bytes)?;
    Ok((not_before, not_after))
}

// ---------------------------------------------------------------------------
// PKCS#10 DER helpers
// ---------------------------------------------------------------------------

fn build_certification_request_info(cn: &str, spki_der: &[u8]) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x00]);
    let cn_attr = der_sequence(&[der_oid(OID_COMMON_NAME), der_tlv(0x0c, cn.as_bytes())]);
    let rdn = der_tlv(0x31, &cn_attr);
    let subject = der_sequence(&[rdn]);
    let attributes = vec![0xa0, 0x00];
    der_sequence(&[version, subject, spki_der.to_vec(), attributes])
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let slice = &bytes[first_nz..];
        let mut out = Vec::with_capacity(1 + slice.len());
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let l = der_len(content.len());
    let mut out = Vec::with_capacity(1 + l.len() + content.len());
    out.push(tag);
    out.extend_from_slice(&l);
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut content = Vec::with_capacity(total);
    for p in parts {
        content.extend_from_slice(p);
    }
    der_tlv(0x30, &content)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(1 + bytes.len());
    content.push(0x00); // 0 unused bits
    content.extend_from_slice(bytes);
    der_tlv(0x03, &content)
}

fn der_read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8])> {
    if *pos >= data.len() {
        return Err(IMessageError::Crypto("DER: unexpected end of input".into()));
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err(IMessageError::Crypto("DER: truncated length".into()));
    }
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > std::mem::size_of::<usize>() || *pos + count > data.len() {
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
        return Err(IMessageError::Crypto("DER: content exceeds buffer".into()));
    }
    let content = &data[*pos..end];
    *pos = end;
    Ok((tag, content))
}

fn unwrap_pkcs8_rsa_to_pkcs1(der: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    let (tag, content) = der_read_tlv(der, &mut pos)?;
    if tag != 0x30 {
        return Err(IMessageError::Crypto("PKCS#8: outer not SEQUENCE".into()));
    }
    let mut cpos = 0;
    let (vtag, _) = der_read_tlv(content, &mut cpos)?;
    if vtag != 0x02 {
        return Err(IMessageError::Crypto("PKCS#8: missing version INTEGER".into()));
    }
    let (atag, _) = der_read_tlv(content, &mut cpos)?;
    if atag != 0x30 {
        return Err(IMessageError::Crypto(
            "PKCS#8: missing AlgorithmIdentifier SEQUENCE".into(),
        ));
    }
    let (ktag, pkcs1) = der_read_tlv(content, &mut cpos)?;
    if ktag != 0x04 {
        return Err(IMessageError::Crypto(
            "PKCS#8: missing privateKey OCTET STRING".into(),
        ));
    }
    Ok(pkcs1.to_vec())
}

// ---------------------------------------------------------------------------
// PEM encoding / decoding
// ---------------------------------------------------------------------------

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + 80);
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn decode_pem_block(pem: &str) -> Result<Vec<u8>> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
            inside = true;
            continue;
        }
        if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
            break;
        }
        if inside {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err(IMessageError::Crypto("PEM block is empty or malformed".into()));
    }
    base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|e| IMessageError::Crypto(format!("PEM base64 decode: {e}")))
}

// ---------------------------------------------------------------------------
// X.509 UTCTime / GeneralizedTime parsing
// ---------------------------------------------------------------------------

fn parse_x509_time(tag: u8, bytes: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| IMessageError::Crypto("X.509 time is not ASCII".into()))?;
    let parse2 = |slice: &str| -> Result<u32> {
        slice
            .parse::<u32>()
            .map_err(|_| IMessageError::Crypto(format!("X.509 invalid time field: {s}")))
    };

    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1)
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(IMessageError::Crypto(format!("unsupported UTCTime: {s}")));
            }
            let yy = parse2(&s[0..2])? as i64;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.2)
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(IMessageError::Crypto(format!(
                    "unsupported GeneralizedTime: {s}"
                )));
            }
            let year = s[0..4]
                .parse::<i64>()
                .map_err(|_| IMessageError::Crypto(format!("invalid GeneralizedTime year: {s}")))?;
            (year, &s[4..14])
        }
        other => {
            return Err(IMessageError::Crypto(format!(
                "unexpected X.509 time tag 0x{other:02x}"
            )));
        }
    };

    let month = parse2(&rest[0..2])?;
    let day = parse2(&rest[2..4])?;
    let hour = parse2(&rest[4..6])?;
    let minute = parse2(&rest[6..8])?;
    let second = parse2(&rest[8..10])?;

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(IMessageError::Crypto(format!(
            "X.509 timestamp out of range: {s}"
        )));
    }

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(IMessageError::Crypto(format!(
            "X.509 timestamp precedes Unix epoch: {s}"
        )));
    }
    Ok((days as u64) * 86_400 + (hour as u64) * 3600 + (minute as u64) * 60 + (second as u64))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-date to Unix days algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{
        UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
        RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA256,
    };

    /// Parse a PKCS#10 CSR back into `(cri_tlv, sig_alg_oid, sig_bytes, spki_pubkey_bytes)`.
    fn parse_csr_for_verify(csr: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut p = 0;
        let (tag, outer) = der_read_tlv(csr, &mut p).unwrap();
        assert_eq!(tag, 0x30);
        assert_eq!(p, csr.len());

        let mut op = 0;
        let cri_start = op;
        let (cri_tag, cri_content) = der_read_tlv(outer, &mut op).unwrap();
        assert_eq!(cri_tag, 0x30);
        let cri_tlv = outer[cri_start..op].to_vec();

        let (alg_tag, alg_content) = der_read_tlv(outer, &mut op).unwrap();
        assert_eq!(alg_tag, 0x30);
        let mut ap = 0;
        let (oid_tag, oid) = der_read_tlv(alg_content, &mut ap).unwrap();
        assert_eq!(oid_tag, 0x06);

        let (sig_tag, sig_bits) = der_read_tlv(outer, &mut op).unwrap();
        assert_eq!(sig_tag, 0x03);
        assert_eq!(sig_bits[0], 0x00);

        // Extract subjectPublicKey BIT STRING inside CRI
        let mut cp = 0;
        let _ = der_read_tlv(cri_content, &mut cp).unwrap(); // version
        let _ = der_read_tlv(cri_content, &mut cp).unwrap(); // subject
        let (spki_tag, spki) = der_read_tlv(cri_content, &mut cp).unwrap();
        assert_eq!(spki_tag, 0x30);
        let mut sp = 0;
        let _ = der_read_tlv(spki, &mut sp).unwrap(); // alg
        let (pk_tag, pk_bits) = der_read_tlv(spki, &mut sp).unwrap();
        assert_eq!(pk_tag, 0x03);
        assert_eq!(pk_bits[0], 0x00);

        (cri_tlv, oid.to_vec(), sig_bits[1..].to_vec(), pk_bits[1..].to_vec())
    }

    #[test]
    fn ecdsa_p256_csr_generates_verifies_and_roundtrips_pem() {
        let kp = IdsRegistrationKeyPair::generate().unwrap();
        let pem = kp.to_pem();
        assert!(pem.contains("BEGIN PRIVATE KEY"));
        let reloaded = IdsRegistrationKeyPair::from_pem(&pem).unwrap();
        assert_eq!(kp.public_key_bytes(), reloaded.public_key_bytes());

        let csr = reloaded.csr_der("D:123456789").unwrap();
        let (cri, oid, sig, pubkey) = parse_csr_for_verify(&csr);
        assert_eq!(oid, OID_ECDSA_WITH_SHA256);
        assert_eq!(pubkey, kp.public_key_bytes());
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey)
            .verify(&cri, &sig)
            .expect("ECDSA P-256 CSR signature must verify");

        let csr_pem = reloaded.csr_pem("D:123456789").unwrap();
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
    }

    #[test]
    fn rsa_2048_csr_generates_verifies_sha256_and_sha1_and_roundtrips_pem() {
        let kp = IdsRegistrationRsaKeyPair::generate().unwrap();
        let pem = kp.to_pem();
        assert!(pem.contains("BEGIN RSA PRIVATE KEY"));
        let reloaded = IdsRegistrationRsaKeyPair::from_pem(&pem).unwrap();
        assert_eq!(kp.pkcs1_der(), reloaded.pkcs1_der());

        // SHA-256 CSR (default for authenticateDS)
        let csr = reloaded.csr_der("D:987654321").unwrap();
        let (cri, oid, sig, pubkey) = parse_csr_for_verify(&csr);
        assert_eq!(oid, OID_SHA256_WITH_RSA);
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &pubkey)
            .verify(&cri, &sig)
            .expect("RSA-2048 SHA-256 CSR signature must verify");

        // Legacy SHA-1 CSR
        let csr1 = reloaded.csr_der_sha1("D:987654321").unwrap();
        let (cri1, oid1, sig1, pubkey1) = parse_csr_for_verify(&csr1);
        assert_eq!(oid1, OID_SHA1_WITH_RSA);
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, &pubkey1)
            .verify(&cri1, &sig1)
            .expect("RSA-2048 SHA-1 CSR signature must verify");
    }

    #[test]
    fn cert_validity_parses_embedded_apple_root_and_synthetic_times() {
        // Verify against the crate's embedded Apple Root CA certificate.
        let roots = crate::tls::apple_root_certs_der();
        assert!(!roots.is_empty());
        let (nb, na) = cert_validity_unix(&roots[0]).unwrap();
        assert!(nb > 1_000_000_000 && na > nb);

        // Synthetic minimal X.509 cert testing both UTCTime and GeneralizedTime.
        let validity = der_sequence(&[
            der_tlv(0x17, b"260101000000Z"),   // 2026-01-01T00:00:00Z = 1767225600
            der_tlv(0x18, b"20500615123045Z"), // 2050-06-15T12:30:45Z = 2538909045
        ]);
        let tbs = der_sequence(&[
            der_tlv(0xa0, &der_tlv(0x02, &[0x02])), // v3
            der_tlv(0x02, &[0x01]),                 // serial
            der_sequence(&[der_oid(OID_SHA256_WITH_RSA), der_null()]),
            der_sequence(&[]),                      // issuer
            validity,
        ]);
        let cert = der_sequence(&[tbs]);
        let (nb2, na2) = cert_validity_unix(&cert).unwrap();
        assert_eq!(nb2, 1_767_225_600);
        assert_eq!(na2, 2_538_909_045);
    }

    #[test]
    fn user_id_cn_matches_lowercase_sha1_hex() {
        assert_eq!(
            user_id_cn("D:123456"),
            hex::encode(sha1::Sha1::digest(b"D:123456"))
        );
        assert_eq!(user_id_cn("D:123456").len(), 40);
    }
}
