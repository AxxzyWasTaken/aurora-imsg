//! SecureBackup Escrow enrollment vault builder and Apple Escrow Service Root
//! CA certificate verification.
//!
//! Builds the two-layer Escrow Vault enrollment frame:
//! - Inner vault frame `{160, 0, rounds, 10}`:
//!   `dsid(16) | salt(64) | srp_verifier(512) | aes128_cbc(record) | label(80) | timestamp(24)`
//! - Outer vault frame `{161, 1, 0, 0, 10}`:
//!   `hmac_sha256(32) | iv(16)||aes256_cbc(inner) | rsa_oaep_sha1(outer_key||hmac_key) | sha256(club_cert) | sha256(inner)`
//!
//! Club certificates returned by Apple's Escrow Proxy are strictly verified
//! against the embedded Apple `Escrow Service Root CA` certificates extracted
//! directly from macOS (`src/escrow_certs/{101,102,103,500}.crt`, plus
//! `{100,300,510,600,610}.crt`).

use crate::error::{IMessageError, Result};
use crate::keychain::constant_time_eq;
use crate::keyvault::{EscrowVaultFrame, InnerVaultHeader, OuterVaultHeader};
use crate::srp_escrow::{compute_verifier, derive_passcode_key};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use rand::RngCore;
use ring::signature::{
    UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Primary macOS Apple Escrow Service Root CA DER certificates.
pub const ESCROW_ROOT_CA_101_DER: &[u8] = include_bytes!("escrow_certs/101.crt");
pub const ESCROW_ROOT_CA_102_DER: &[u8] = include_bytes!("escrow_certs/102.crt");
pub const ESCROW_ROOT_CA_103_DER: &[u8] = include_bytes!("escrow_certs/103.crt");
pub const ESCROW_ROOT_CA_500_DER: &[u8] = include_bytes!("escrow_certs/500.crt");

/// Additional macOS Apple Escrow Service Root CA DER certificates.
pub const ESCROW_ROOT_CA_100_DER: &[u8] = include_bytes!("escrow_certs/100.crt");
pub const ESCROW_ROOT_CA_300_DER: &[u8] = include_bytes!("escrow_certs/300.crt");
pub const ESCROW_ROOT_CA_510_DER: &[u8] = include_bytes!("escrow_certs/510.crt");
pub const ESCROW_ROOT_CA_600_DER: &[u8] = include_bytes!("escrow_certs/600.crt");
pub const ESCROW_ROOT_CA_610_DER: &[u8] = include_bytes!("escrow_certs/610.crt");

/// Fixed field lengths inside the inner vault frame `{160, 0, rounds, 10}`.
pub const INNER_DSID_LEN: usize = 16;
pub const INNER_SALT_LEN: usize = 64;
pub const INNER_LABEL_LEN: usize = 80;
pub const INNER_TIMESTAMP_LEN: usize = 24;

/// Return all embedded macOS Apple Escrow Service Root CA DER certificates.
pub fn embedded_escrow_root_certs() -> &'static [&'static [u8]] {
    &[
        ESCROW_ROOT_CA_101_DER,
        ESCROW_ROOT_CA_102_DER,
        ESCROW_ROOT_CA_103_DER,
        ESCROW_ROOT_CA_500_DER,
        ESCROW_ROOT_CA_100_DER,
        ESCROW_ROOT_CA_300_DER,
        ESCROW_ROOT_CA_510_DER,
        ESCROW_ROOT_CA_600_DER,
        ESCROW_ROOT_CA_610_DER,
    ]
}

/// Verified RSA public key extracted from an Apple Escrow club certificate.
#[derive(Clone, Debug)]
pub struct EscrowClubPublicKey {
    /// Raw RSA modulus `n` (big-endian unsigned bytes).
    pub modulus_n: Vec<u8>,
    /// Raw RSA public exponent `e` (big-endian unsigned bytes).
    pub exponent_e: Vec<u8>,
    /// Raw DER bytes of the verified leaf club certificate.
    pub cert_der: Vec<u8>,
    /// `SHA-256(cert_der)` placed in section 3 of the outer vault frame.
    pub cert_sha256: [u8; 32],
}

/// Parameters required to build a SecureBackup Escrow enrollment vault frame.
#[derive(Clone, Debug)]
pub struct EnrollmentVaultParams<'a> {
    /// Account DSID string (padded/encoded into 16 bytes).
    pub dsid: &'a str,
    /// User passcode or recovery secret bytes.
    pub secret: &'a [u8],
    /// PBKDF2-HMAC-SHA256 iteration count (`rounds` in inner header).
    pub pbkdf2_rounds: u32,
    /// Plaintext escrow record payload (binary plist) to seal inside the vault.
    pub record_payload: &'a [u8],
    /// Record label (e.g. `"com.apple.protectedcloudstorage.record"`, padded to 80 bytes).
    pub label: &'a str,
    /// UTC ISO-8601 timestamp string (padded to 24 bytes, e.g. `"2026-12-21T00:00:00Z"`).
    pub timestamp: &'a str,
}

/// Output of [`build_enrollment_vault`].
#[derive(Clone, Debug)]
pub struct BuiltEnrollmentVault {
    /// Complete outer vault frame `{161, 1, 0, 0, 10}` ready for `ENROLL`.
    pub outer_vault: Vec<u8>,
    /// 64-byte random salt embedded in the inner vault frame.
    pub salt: [u8; INNER_SALT_LEN],
    /// `SHA-256` of the plaintext inner vault frame.
    pub inner_sha256: [u8; 32],
}

// ---------------------------------------------------------------------------
// Minimal DER X.509 certificate parser and RSA chain verifier
// ---------------------------------------------------------------------------

struct ParsedX509<'a> {
    tbs_der: &'a [u8],
    sig_alg_oid: &'a [u8],
    signature: &'a [u8],
    issuer_der: &'a [u8],
    subject_der: &'a [u8],
    rsa_pub_der: &'a [u8],
    rsa_n: Vec<u8>,
    rsa_e: Vec<u8>,
}

/// Parse a DER-encoded ASN.1 TLV `(tag, value, full_tlv, rest)`.
fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(IMessageError::Crypto("truncated DER TLV".into()));
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(IMessageError::Crypto("invalid DER length encoding".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("DER length overflow".into()))?;
    if end > input.len() {
        return Err(IMessageError::Crypto("DER value exceeds buffer".into()));
    }
    Ok((tag, &input[header_len..end], &input[..end], &input[end..]))
}

fn parse_rsa_pub_key_der(rsa_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let (tag, seq, _, rest) = parse_der_tlv(rsa_der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(IMessageError::Crypto("RSAPublicKey not a SEQUENCE".into()));
    }
    let (n_tag, n_val, _, rem) = parse_der_tlv(seq)?;
    let (e_tag, e_val, _, rem2) = parse_der_tlv(rem)?;
    if n_tag != 0x02 || e_tag != 0x02 || !rem2.is_empty() {
        return Err(IMessageError::Crypto("RSAPublicKey missing (n, e) INTEGERs".into()));
    }
    let n = strip_leading_zero(n_val);
    let e = strip_leading_zero(e_val);
    if n.len() < 256 || e.is_empty() {
        return Err(IMessageError::Crypto(
            "RSA key size below 2048 bits or invalid exponent".into(),
        ));
    }
    Ok((n.to_vec(), e.to_vec()))
}

fn strip_leading_zero(bytes: &[u8]) -> &[u8] {
    let mut s = bytes;
    while s.len() > 1 && s[0] == 0x00 {
        s = &s[1..];
    }
    s
}

fn parse_x509_cert(der: &[u8]) -> Result<ParsedX509<'_>> {
    let (tag, cert_seq, _, trailing) = parse_der_tlv(der)?;
    if tag != 0x30 || !trailing.is_empty() {
        return Err(IMessageError::Crypto("X.509 cert is not a single SEQUENCE".into()));
    }
    let (tbs_tag, tbs_val, tbs_der, rem1) = parse_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 missing tbsCertificate".into()));
    }
    let (alg_tag, alg_seq, _, rem2) = parse_der_tlv(rem1)?;
    if alg_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 missing signatureAlgorithm".into()));
    }
    let (oid_tag, sig_alg_oid, _, _) = parse_der_tlv(alg_seq)?;
    if oid_tag != 0x06 {
        return Err(IMessageError::Crypto("X.509 signatureAlgorithm missing OID".into()));
    }
    let (sig_tag, sig_bits, _, _) = parse_der_tlv(rem2)?;
    if sig_tag != 0x03 || sig_bits.is_empty() || sig_bits[0] != 0x00 {
        return Err(IMessageError::Crypto("X.509 invalid signature BIT STRING".into()));
    }
    let signature = &sig_bits[1..];

    // Walk TBSCertificate: [0] version (optional), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    let mut cur = tbs_val;
    let (t, _, _, next) = parse_der_tlv(cur)?;
    if t == 0xA0 {
        cur = next;
    }
    // serialNumber
    let (_, _, _, next) = parse_der_tlv(cur)?;
    // signature alg inside TBS
    let (_, _, _, next) = parse_der_tlv(next)?;
    // issuer
    let (iss_tag, _, issuer_der, next) = parse_der_tlv(next)?;
    if iss_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 missing issuer SEQUENCE".into()));
    }
    // validity
    let (_, _, _, next) = parse_der_tlv(next)?;
    // subject
    let (sub_tag, _, subject_der, next) = parse_der_tlv(next)?;
    if sub_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 missing subject SEQUENCE".into()));
    }
    // subjectPublicKeyInfo
    let (spki_tag, spki_val, _, _) = parse_der_tlv(next)?;
    if spki_tag != 0x30 {
        return Err(IMessageError::Crypto("X.509 missing SubjectPublicKeyInfo".into()));
    }
    let (_, _, _, spki_rem) = parse_der_tlv(spki_val)?;
    let (pk_tag, pk_bits, _, _) = parse_der_tlv(spki_rem)?;
    if pk_tag != 0x03 || pk_bits.is_empty() || pk_bits[0] != 0x00 {
        return Err(IMessageError::Crypto("X.509 invalid subjectPublicKey BIT STRING".into()));
    }
    let rsa_pub_der = &pk_bits[1..];
    let (rsa_n, rsa_e) = parse_rsa_pub_key_der(rsa_pub_der)?;

    Ok(ParsedX509 {
        tbs_der,
        sig_alg_oid,
        signature,
        issuer_der,
        subject_der,
        rsa_pub_der,
        rsa_n,
        rsa_e,
    })
}

// OID DER bytes for sha256WithRSAEncryption (1.2.840.113549.1.1.11) and sha384WithRSAEncryption (.12).
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];

fn verify_cert_signed_by(child: &ParsedX509<'_>, issuer: &ParsedX509<'_>) -> Result<()> {
    if child.issuer_der != issuer.subject_der {
        return Err(IMessageError::Crypto(
            "X.509 issuer DN does not match parent subject DN".into(),
        ));
    }
    let alg: &'static dyn ring::signature::VerificationAlgorithm = match child.sig_alg_oid {
        OID_RSA_SHA256 => &RSA_PKCS1_2048_8192_SHA256,
        OID_RSA_SHA384 => &RSA_PKCS1_2048_8192_SHA384,
        _ => {
            return Err(IMessageError::Crypto(
                "unsupported X.509 RSA signature algorithm OID".into(),
            ));
        }
    };
    UnparsedPublicKey::new(alg, issuer.rsa_pub_der)
        .verify(child.tbs_der, child.signature)
        .map_err(|_| IMessageError::Crypto("X.509 RSA signature verification failed".into()))
}

/// Strictly verify an Escrow club certificate chain (`[leaf, intermediate..., optional root]`)
/// against the embedded macOS Apple `Escrow Service Root CA` trust anchors.
pub fn verify_club_cert_chain(cert_chain_der: &[&[u8]]) -> Result<EscrowClubPublicKey> {
    verify_club_cert_chain_with_roots(cert_chain_der, embedded_escrow_root_certs())
}

/// Verify a club certificate chain against an explicit list of trusted root CA
/// DER certificates.
pub fn verify_club_cert_chain_with_roots(
    cert_chain_der: &[&[u8]],
    trusted_roots_der: &[&[u8]],
) -> Result<EscrowClubPublicKey> {
    if cert_chain_der.is_empty() {
        return Err(IMessageError::Escrow("empty club certificate chain".into()));
    }
    let mut parsed_chain = Vec::with_capacity(cert_chain_der.len());
    for &der in cert_chain_der {
        parsed_chain.push(parse_x509_cert(der)?);
    }

    // Verify adjacent links in the presented chain.
    for i in 0..parsed_chain.len() - 1 {
        verify_cert_signed_by(&parsed_chain[i], &parsed_chain[i + 1])?;
    }

    // Top certificate must either BE a trusted embedded root or be signed by one.
    let top_der = *cert_chain_der.last().unwrap();
    let top_parsed = parsed_chain.last().unwrap();
    let mut anchored = false;
    for &root_der in trusted_roots_der {
        if constant_time_eq(top_der, root_der) {
            let root_parsed = parse_x509_cert(root_der)?;
            verify_cert_signed_by(&root_parsed, &root_parsed)?;
            anchored = true;
            break;
        }
        if let Ok(root_parsed) = parse_x509_cert(root_der) {
            if verify_cert_signed_by(top_parsed, &root_parsed).is_ok() {
                anchored = true;
                break;
            }
        }
    }
    if !anchored {
        return Err(IMessageError::Crypto(
            "escrow club certificate chain does not anchor to an Apple Escrow Service Root CA"
                .into(),
        ));
    }

    let leaf_der = cert_chain_der[0];
    let leaf = &parsed_chain[0];
    let cert_sha256: [u8; 32] = Sha256::digest(leaf_der).into();
    Ok(EscrowClubPublicKey {
        modulus_n: leaf.rsa_n.clone(),
        exponent_e: leaf.rsa_e.clone(),
        cert_der: leaf_der.to_vec(),
        cert_sha256,
    })
}

// ---------------------------------------------------------------------------
// RFC 8017 RSAES-OAEP-SHA1 encryption
// ---------------------------------------------------------------------------

fn mgf1_sha1(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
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

/// RFC 8017 Section 7.1.1 RSAES-OAEP encryption with SHA-1 and MGF1-SHA1.
pub fn rsa_oaep_sha1_encrypt(
    modulus_n: &[u8],
    exponent_e: &[u8],
    message: &[u8],
    label: &[u8],
) -> Result<Vec<u8>> {
    let k = modulus_n.len();
    const H_LEN: usize = 20; // SHA-1 digest size
    if k < 2 * H_LEN + 2 {
        return Err(IMessageError::Crypto("RSA modulus too small for OAEP-SHA1".into()));
    }
    let max_msg_len = k - 2 * H_LEN - 2;
    if message.len() > max_msg_len {
        return Err(IMessageError::Crypto(format!(
            "OAEP message too long ({} > {max_msg_len})",
            message.len()
        )));
    }

    let l_hash = Sha1::digest(label);
    let ps_len = k - message.len() - 2 * H_LEN - 2;
    let mut db = Vec::with_capacity(k - H_LEN - 1);
    db.extend_from_slice(&l_hash);
    db.resize(db.len() + ps_len, 0x00);
    db.push(0x01);
    db.extend_from_slice(message);

    let mut seed = [0u8; H_LEN];
    rand::rngs::OsRng.fill_bytes(&mut seed);

    let db_mask = mgf1_sha1(&seed, db.len());
    let mut masked_db = vec![0u8; db.len()];
    for i in 0..db.len() {
        masked_db[i] = db[i] ^ db_mask[i];
    }

    let seed_mask = mgf1_sha1(&masked_db, H_LEN);
    let mut masked_seed = [0u8; H_LEN];
    for i in 0..H_LEN {
        masked_seed[i] = seed[i] ^ seed_mask[i];
    }
    seed.zeroize();
    db.zeroize();

    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);

    let m = BigUint::from_bytes_be(&em);
    let n = BigUint::from_bytes_be(modulus_n);
    let e = BigUint::from_bytes_be(exponent_e);
    let c = m.modpow(&e, &n);
    let c_raw = c.to_bytes_be();
    let mut out = vec![0u8; k];
    if c_raw.len() > k {
        return Err(IMessageError::Crypto("RSA ciphertext exceeds modulus width".into()));
    }
    out[k - c_raw.len()..].copy_from_slice(&c_raw);
    Ok(out)
}

#[cfg(test)]
fn rsa_oaep_sha1_decrypt(
    modulus_n: &[u8],
    exponent_d: &BigUint,
    ciphertext: &[u8],
    label: &[u8],
) -> Result<Vec<u8>> {
    let k = modulus_n.len();
    const H_LEN: usize = 20;
    if ciphertext.len() != k || k < 2 * H_LEN + 2 {
        return Err(IMessageError::Crypto("invalid OAEP ciphertext length".into()));
    }
    let c = BigUint::from_bytes_be(ciphertext);
    let n = BigUint::from_bytes_be(modulus_n);
    let m = c.modpow(exponent_d, &n);
    let m_raw = m.to_bytes_be();
    let mut em = vec![0u8; k];
    em[k - m_raw.len()..].copy_from_slice(&m_raw);
    if em[0] != 0x00 {
        return Err(IMessageError::Crypto("OAEP leading byte non-zero".into()));
    }
    let masked_seed = &em[1..1 + H_LEN];
    let masked_db = &em[1 + H_LEN..];

    let seed_mask = mgf1_sha1(masked_db, H_LEN);
    let mut seed = [0u8; H_LEN];
    for i in 0..H_LEN {
        seed[i] = masked_seed[i] ^ seed_mask[i];
    }
    let db_mask = mgf1_sha1(&seed, masked_db.len());
    let mut db = vec![0u8; masked_db.len()];
    for i in 0..masked_db.len() {
        db[i] = masked_db[i] ^ db_mask[i];
    }
    let l_hash = Sha1::digest(label);
    if !constant_time_eq(&db[..H_LEN], &l_hash) {
        return Err(IMessageError::Crypto("OAEP label hash mismatch".into()));
    }
    let mut idx = H_LEN;
    while idx < db.len() && db[idx] == 0x00 {
        idx += 1;
    }
    if idx >= db.len() || db[idx] != 0x01 {
        return Err(IMessageError::Crypto("OAEP 0x01 separator missing".into()));
    }
    Ok(db[idx + 1..].to_vec())
}

// ---------------------------------------------------------------------------
// Inner + outer enrollment vault frame builder
// ---------------------------------------------------------------------------

fn pad_fixed(bytes: &[u8], len: usize, field_name: &str) -> Result<Vec<u8>> {
    if bytes.len() > len {
        return Err(IMessageError::Escrow(format!(
            "enrollment field '{field_name}' length {} exceeds fixed width {len}",
            bytes.len()
        )));
    }
    let mut out = vec![0u8; len];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}

/// Build an Apple SecureBackup Escrow enrollment vault frame (inner
/// `{160, 0, rounds, 10}` wrapped in outer `{161, 1, 0, 0, 10}`) encrypted to
/// the verified `club_key`.
pub fn build_enrollment_vault(
    params: &EnrollmentVaultParams<'_>,
    club_key: &EscrowClubPublicKey,
) -> Result<BuiltEnrollmentVault> {
    let mut salt = [0u8; INNER_SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);

    let dsid_padded = pad_fixed(params.dsid.as_bytes(), INNER_DSID_LEN, "dsid")?;
    let label_padded = pad_fixed(params.label.as_bytes(), INNER_LABEL_LEN, "label")?;
    let ts_padded = pad_fixed(params.timestamp.as_bytes(), INNER_TIMESTAMP_LEN, "timestamp")?;

    // Derive passcode key via PBKDF2-HMAC-SHA256: 32 bytes for SRP secret +
    // 16 bytes for AES-128-CBC record encryption.
    let mut derived = derive_passcode_key(params.secret, &salt, params.pbkdf2_rounds, 48)?;
    let srp_secret = &derived[..32];
    let record_aes_key = &derived[32..48];

    let srp_verifier = compute_verifier(params.dsid.as_bytes(), srp_secret, &salt);

    let mut record_iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut record_iv);
    let rec_enc = Aes128CbcEnc::new_from_slices(record_aes_key, &record_iv)
        .map_err(|e| IMessageError::Crypto(format!("inner AES-128-CBC init: {e}")))?;
    let rec_ct = rec_enc.encrypt_padded_vec_mut::<Pkcs7>(params.record_payload);
    let mut encrypted_record = Vec::with_capacity(16 + rec_ct.len());
    encrypted_record.extend_from_slice(&record_iv);
    encrypted_record.extend_from_slice(&rec_ct);
    derived.zeroize();

    let inner_hdr = InnerVaultHeader::new(params.pbkdf2_rounds);
    let inner_frame = EscrowVaultFrame::encode_inner(
        &inner_hdr,
        &[
            &dsid_padded,
            &salt,
            &srp_verifier,
            &encrypted_record,
            &label_padded,
            &ts_padded,
        ],
    )?;
    let inner_sha256: [u8; 32] = Sha256::digest(&inner_frame).into();

    // Outer encryption: AES-256-CBC(inner) + HMAC-SHA256 + RSA-OAEP-SHA1(outer_key || hmac_key).
    let mut outer_aes_key = [0u8; 32];
    let mut hmac_key = [0u8; 32];
    let mut outer_iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut outer_aes_key);
    rand::rngs::OsRng.fill_bytes(&mut hmac_key);
    rand::rngs::OsRng.fill_bytes(&mut outer_iv);

    let outer_enc = Aes256CbcEnc::new_from_slices(&outer_aes_key, &outer_iv)
        .map_err(|e| IMessageError::Crypto(format!("outer AES-256-CBC init: {e}")))?;
    let outer_ct = outer_enc.encrypt_padded_vec_mut::<Pkcs7>(&inner_frame);
    let mut iv_and_ct = Vec::with_capacity(16 + outer_ct.len());
    iv_and_ct.extend_from_slice(&outer_iv);
    iv_and_ct.extend_from_slice(&outer_ct);

    let mut key_bundle = [0u8; 64];
    key_bundle[..32].copy_from_slice(&outer_aes_key);
    key_bundle[32..64].copy_from_slice(&hmac_key);
    let wrapped_keys = rsa_oaep_sha1_encrypt(
        &club_key.modulus_n,
        &club_key.exponent_e,
        &key_bundle,
        &[],
    )?;
    key_bundle.zeroize();

    let outer_hdr = OuterVaultHeader::new();
    let outer_hdr_bytes = outer_hdr.encode();

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&hmac_key)
        .map_err(|e| IMessageError::Crypto(format!("outer HMAC init: {e}")))?;
    mac.update(&outer_hdr_bytes);
    mac.update(&iv_and_ct);
    mac.update(&wrapped_keys);
    mac.update(&club_key.cert_sha256);
    mac.update(&inner_sha256);
    let hmac_tag: [u8; 32] = mac.finalize().into_bytes().into();

    outer_aes_key.zeroize();
    hmac_key.zeroize();

    let outer_vault = EscrowVaultFrame::encode_outer(
        &outer_hdr,
        &[
            &hmac_tag,
            &iv_and_ct,
            &wrapped_keys,
            &club_key.cert_sha256,
            &inner_sha256,
        ],
    )?;

    Ok(BuiltEnrollmentVault {
        outer_vault,
        salt,
        inner_sha256,
    })
}

/// Unpack and authenticate an outer enrollment vault frame given the unwrapped
/// 64-byte `(outer_aes_key || hmac_key)` bundle.
pub fn unpack_outer_vault(
    outer_vault: &[u8],
    outer_aes_key: &[u8; 32],
    hmac_key: &[u8; 32],
) -> Result<(InnerVaultHeader, Vec<Vec<u8>>)> {
    let (outer_hdr, sections) = EscrowVaultFrame::decode_outer(outer_vault)?;
    if sections.len() != 5 {
        return Err(IMessageError::Escrow(format!(
            "outer vault has {} sections (expected 5)",
            sections.len()
        )));
    }
    let mac_tag = &sections[0];
    let iv_and_ct = &sections[1];
    let wrapped_keys = &sections[2];
    let club_cert_hash = &sections[3];
    let raw_hash = &sections[4];

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(hmac_key)
        .map_err(|e| IMessageError::Crypto(format!("outer HMAC init: {e}")))?;
    mac.update(&outer_hdr.encode());
    mac.update(iv_and_ct);
    mac.update(wrapped_keys);
    mac.update(club_cert_hash);
    mac.update(raw_hash);
    let expected_tag = mac.finalize().into_bytes();
    if !constant_time_eq(mac_tag, &expected_tag) {
        return Err(IMessageError::Crypto(
            "outer vault HMAC-SHA256 verification failed".into(),
        ));
    }

    if iv_and_ct.len() < 32 || (iv_and_ct.len() - 16) % 16 != 0 {
        return Err(IMessageError::Escrow(
            "outer vault ciphertext has invalid length".into(),
        ));
    }
    let dec = Aes256CbcDec::new_from_slices(outer_aes_key, &iv_and_ct[..16])
        .map_err(|e| IMessageError::Crypto(format!("outer AES-256-CBC init: {e}")))?;
    let inner_bytes = dec
        .decrypt_padded_vec_mut::<Pkcs7>(&iv_and_ct[16..])
        .map_err(|_| IMessageError::Escrow("outer vault AES-256-CBC unpad failed".into()))?;

    let computed_raw_hash = Sha256::digest(&inner_bytes);
    if !constant_time_eq(&computed_raw_hash, raw_hash) {
        return Err(IMessageError::Crypto(
            "outer vault inner SHA-256 mismatch".into(),
        ));
    }
    EscrowVaultFrame::decode_inner(&inner_bytes)
}

/// Decrypt section 3 (`encrypted_record`) of a decoded inner vault frame using
/// the user's passcode/secret, salt, and PBKDF2 rounds.
pub fn decrypt_inner_vault_record(
    secret: &[u8],
    salt: &[u8],
    pbkdf2_rounds: u32,
    encrypted_record: &[u8],
) -> Result<Vec<u8>> {
    if encrypted_record.len() < 32 || (encrypted_record.len() - 16) % 16 != 0 {
        return Err(IMessageError::Escrow(
            "inner encrypted record has invalid length".into(),
        ));
    }
    let mut derived = derive_passcode_key(secret, salt, pbkdf2_rounds, 48)?;
    let dec = Aes128CbcDec::new_from_slices(&derived[32..48], &encrypted_record[..16])
        .map_err(|e| IMessageError::Crypto(format!("inner AES-128-CBC init: {e}")))?;
    derived.zeroize();
    dec.decrypt_padded_vec_mut::<Pkcs7>(&encrypted_record[16..])
        .map_err(|_| IMessageError::Escrow("inner AES-128-CBC decrypt failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_macos_escrow_root_cas_parse_and_self_verify() {
        let roots = embedded_escrow_root_certs();
        assert_eq!(roots.len(), 9);
        for root_der in roots {
            let club = verify_club_cert_chain(&[root_der]).unwrap();
            assert_eq!(club.modulus_n.len(), 256); // 2048-bit RSA
            assert_eq!(club.exponent_e, vec![0x01, 0x00, 0x01]);
        }
    }

    #[test]
    fn tampered_club_cert_signature_is_rejected() {
        let mut tampered = ESCROW_ROOT_CA_101_DER.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(verify_club_cert_chain(&[&tampered]).is_err());
    }

    #[test]
    fn rsa_oaep_sha1_and_enrollment_vault_roundtrip() {
        // Verify RSA-OAEP-SHA1 encrypt/decrypt using two known 256-bit primes
        // (secp256k1 p and Curve25519 2^255 - 19 -> gcd(65537, phi) == 1).
        let p = BigUint::parse_bytes(
            b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            16,
        )
        .unwrap(); // secp256k1 p
        let q = BigUint::parse_bytes(
            b"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
            16,
        )
        .unwrap(); // 2^255 - 19
        let n = &p * &q;
        let phi = (&p - 1u32) * (&q - 1u32);
        let e = BigUint::from(65537u32);
        // Compute d = e^-1 mod phi using extended Euclidean algorithm.
        let d = modinv(&e, &phi).unwrap();
        let n_bytes = n.to_bytes_be();
        let e_bytes = e.to_bytes_be();
        assert_eq!(n_bytes.len(), 64);

        let msg = b"16-byte-key-test";
        let ct = rsa_oaep_sha1_encrypt(&n_bytes, &e_bytes, msg, &[]).unwrap();
        let pt = rsa_oaep_sha1_decrypt(&n_bytes, &d, &ct, &[]).unwrap();
        assert_eq!(pt, msg);

        // Full enrollment vault build using real embedded Apple Escrow Root CA 101.
        let club = verify_club_cert_chain(&[ESCROW_ROOT_CA_101_DER]).unwrap();
        let params = EnrollmentVaultParams {
            dsid: "1234567890",
            secret: b"135790",
            pbkdf2_rounds: 1_000,
            record_payload: b"bplist00-test-escrow-record",
            label: "com.apple.protectedcloudstorage.record",
            timestamp: "2026-12-21T00:00:00Z",
        };
        let built = build_enrollment_vault(&params, &club).unwrap();
        let (outer_hdr, sections) = EscrowVaultFrame::decode_outer(&built.outer_vault).unwrap();
        assert_eq!(outer_hdr, OuterVaultHeader::new());
        assert_eq!(sections.len(), 5);
        assert_eq!(sections[0].len(), 32); // HMAC-SHA256
        assert_eq!(sections[2].len(), 256); // RSA-2048 OAEP wrapped keys
        assert_eq!(sections[3], club.cert_sha256);
        assert_eq!(sections[4], built.inner_sha256);
    }

    #[test]
    fn full_outer_and_inner_vault_unpack_with_known_rsa_key() {
        // Use two known 512-bit-ish primes (secp384r1 p and secp521r1 p) -> 905-bit n (114 bytes > 64 + 42).
        let p = BigUint::parse_bytes(
            b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            16,
        )
        .unwrap(); // P-384 prime
        let q = BigUint::parse_bytes(
            b"01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            16,
        )
        .unwrap(); // P-521 Mersenne prime 2^521 - 1
        let n = &p * &q;
        let phi = (&p - 1u32) * (&q - 1u32);
        let e = BigUint::from(65537u32);
        let d = modinv(&e, &phi).unwrap();
        let n_bytes = n.to_bytes_be();
        let e_bytes = e.to_bytes_be();

        let fake_cert = b"test-club-cert-der";
        let club = EscrowClubPublicKey {
            modulus_n: n_bytes.clone(),
            exponent_e: e_bytes,
            cert_der: fake_cert.to_vec(),
            cert_sha256: Sha256::digest(fake_cert).into(),
        };
        let params = EnrollmentVaultParams {
            dsid: "987654321",
            secret: b"654321",
            pbkdf2_rounds: 500,
            record_payload: b"secret-bottle-entropy-payload",
            label: "com.apple.protectedcloudstorage.record",
            timestamp: "2026-12-21T06:00:00Z",
        };
        let built = build_enrollment_vault(&params, &club).unwrap();
        let (_, outer_secs) = EscrowVaultFrame::decode_outer(&built.outer_vault).unwrap();
        let key_bundle = rsa_oaep_sha1_decrypt(&n_bytes, &d, &outer_secs[2], &[]).unwrap();
        assert_eq!(key_bundle.len(), 64);

        let mut outer_aes = [0u8; 32];
        let mut hmac_key = [0u8; 32];
        outer_aes.copy_from_slice(&key_bundle[..32]);
        hmac_key.copy_from_slice(&key_bundle[32..64]);

        let (inner_hdr, inner_secs) =
            unpack_outer_vault(&built.outer_vault, &outer_aes, &hmac_key).unwrap();
        assert_eq!(inner_hdr, InnerVaultHeader::new(500));
        assert_eq!(inner_secs.len(), 6);
        assert_eq!(&inner_secs[0][..9], b"987654321");
        assert_eq!(inner_secs[1], built.salt);
        assert_eq!(inner_secs[2].len(), 512);

        let recovered_record =
            decrypt_inner_vault_record(b"654321", &inner_secs[1], inner_hdr.pbkdf2_rounds, &inner_secs[3])
                .unwrap();
        assert_eq!(recovered_record, b"secret-bottle-entropy-payload");
    }

    fn modinv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
        use num_traits::{One, Zero};
        let mut t = (BigUint::zero(), false);
        let mut new_t = (BigUint::one(), false);
        let mut r = m.clone();
        let mut new_r = a.clone();
        while !new_r.is_zero() {
            let q = &r / &new_r;
            let next_r = &r - &q * &new_r;
            r = new_r;
            new_r = next_r;

            let qnt = (&q * &new_t.0, new_t.1);
            let next_t = signed_sub(&t, &qnt);
            t = new_t;
            new_t = next_t;
        }
        if !r.is_one() {
            return None;
        }
        if t.1 {
            Some(m - (&t.0 % m))
        } else {
            Some(&t.0 % m)
        }
    }

    fn signed_sub(a: &(BigUint, bool), b: &(BigUint, bool)) -> (BigUint, bool) {
        let neg_b = (b.0.clone(), !b.1);
        if a.1 == neg_b.1 {
            (&a.0 + &neg_b.0, a.1)
        } else if a.0 >= neg_b.0 {
            (&a.0 - &neg_b.0, a.1)
        } else {
            (&neg_b.0 - &a.0, neg_b.1)
        }
    }
}
