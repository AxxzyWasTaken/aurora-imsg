//! Direct NAC request and key-establishment algorithms.
//!
//! This path parses Apple's validation certificate and computes the request
//! from fresh inputs. It does not stage a captured NACInit memory image.
//! The tables and algorithms are differential-tested against Apple's live
//! `initializeValidation` endpoint.

use crate::error::{IMessageError, Result};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha1::Sha1;

const TABLES: &[u8] = include_bytes!("nacclean/nac_init_tables.bin");
const REQUEST_HEADER: &[u8; 10] = b"\x01\x08\x4b\x2c\x91\x48\x1d\x9b\x7d\xa0";
const WHITEN: [usize; 16] = [12, 13, 14, 15, 10, 9, 11, 7, 3, 2, 5, 6, 0, 1, 8, 4];
const ROUND_IN: [usize; 16] = [12, 3, 10, 4, 15, 8, 5, 2, 14, 7, 1, 9, 0, 6, 13, 11];
const ROUND_OUT_W: [usize; 16] = [3, 3, 3, 3, 2, 2, 2, 1, 0, 0, 1, 1, 0, 0, 2, 1];
const ROUND_OUT_B: [usize; 16] = [0, 1, 2, 3, 2, 1, 3, 3, 3, 2, 1, 2, 0, 1, 0, 0];
const FINAL_P: [usize; 16] = [12, 10, 4, 3, 15, 5, 2, 8, 14, 1, 9, 7, 0, 13, 11, 6];
const DECRYPT_P: [usize; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];
const DEC_ROUND: [usize; 32] = [
    1, 0, 0, 7, 2, 13, 3, 10,
    1, 4, 0, 11, 2, 1, 3, 14,
    1, 8, 0, 15, 2, 5, 3, 2,
    1, 12, 0, 3, 2, 9, 3, 6,
];

fn direct_err(message: impl Into<String>) -> IMessageError {
    IMessageError::Crypto(format!("direct NAC: {}", message.into()))
}

fn table(offset: usize) -> &'static [u8] {
    &TABLES[offset..offset + 256]
}

fn word(offset: usize, index: usize) -> u32 {
    let at = offset + 4 * index;
    u32::from_le_bytes(TABLES[at..at + 4].try_into().expect("word table"))
}

fn create_rounds(key: &[u8], sbox: &[u8], rcon: &[u8]) -> [u32; 44] {
    let mut words = [0u32; 44];
    for i in 0..4 {
        words[i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().expect("key word"));
    }
    let mut ridx = 1;
    for i in 4..44 {
        let mut value = words[i - 1];
        if i % 4 == 0 {
            value = value.rotate_right(8);
            value = u32::from(sbox[(value & 0xff) as usize])
                | (u32::from(sbox[((value >> 8) & 0xff) as usize]) << 8)
                | (u32::from(sbox[((value >> 16) & 0xff) as usize]) << 16)
                | (u32::from(sbox[((value >> 24) & 0xff) as usize]) << 24);
            value ^= u32::from(rcon[ridx]);
            ridx += 1;
        }
        words[i] = words[i - 4] ^ value;
    }
    words
}

fn pack_words(words: &[u32; 44]) -> [u8; 176] {
    let mut out = [0u8; 176];
    for (index, word) in words.iter().enumerate() {
        out[4 * index..4 * index + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn init_key(key: &[u8; 16]) -> [u8; 176] {
    let scrambled: Vec<u8> = key.iter().map(|byte| table(1552)[usize::from(*byte)]).collect();
    pack_words(&create_rounds(&scrambled, table(15120), table(15376)))
}

fn establish_key(key: &[u8; 16]) -> [u8; 176] {
    let mut words = create_rounds(key, table(10512), table(10768));
    for round in 1..10 {
        for lane in 0..4 {
            let index = 4 * round + lane;
            let value = words[index];
            let b0 = (value & 0xff) as usize;
            let b1 = ((value >> 8) & 0xff) as usize;
            let b2 = ((value >> 16) & 0xff) as usize;
            let b3 = ((value >> 24) & 0xff) as usize;
            words[index] = word(11024, b3) ^ word(14096, b2) ^ word(12048, b0) ^ word(13072, b1);
        }
    }
    pack_words(&words)
}

fn encrypt_cbc(data: &[u8], iv: &[u8; 16], round_keys: &[u8; 176]) -> Vec<u8> {
    assert_eq!(data.len() % 16, 0);
    let mut out = Vec::with_capacity(data.len());
    let mut chain = *iv;
    for block in data.chunks_exact(16) {
        let mut state = [0u8; 16];
        for i in 0..16 {
            let at = WHITEN[i];
            state[i] = block[at] ^ chain[at] ^ round_keys[at];
        }
        for round in 1..10 {
            let rkb = 16 * round;
            let mut mixed = [0u32; 4];
            for lane in 0..4 {
                let at = 4 * lane;
                mixed[lane] = word(7440, state[ROUND_IN[at]] as usize)
                    ^ word(6416, state[ROUND_IN[at + 1]] as usize)
                    ^ word(8464, state[ROUND_IN[at + 2]] as usize)
                    ^ word(9488, state[ROUND_IN[at + 3]] as usize);
            }
            for i in 0..16 {
                let byte = ((mixed[ROUND_OUT_W[i]] >> (24 - 8 * ROUND_OUT_B[i])) & 0xff) as u8;
                state[i] = byte ^ round_keys[rkb + WHITEN[i]];
            }
        }
        for i in 0..16 {
            out.push(table(6160)[state[FINAL_P[i]] as usize] ^ round_keys[160 + i]);
        }
        chain.copy_from_slice(&out[out.len() - 16..]);
    }
    out
}

fn decrypt_cbc(ciphertext: &[u8], iv: &[u8; 16], round_keys: &[u8; 176]) -> Vec<u8> {
    assert_eq!(ciphertext.len() % 16, 0);
    let decrypt_tables = [2064, 3088, 4112, 5136];
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut chain = *iv;
    for block in ciphertext.chunks_exact(16) {
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        let mut round_offset = 160;
        while round_offset >= 32 {
            let mut input = [0u8; 16];
            for i in 0..16 {
                input[i] = state[i] ^ round_keys[round_offset + i];
            }
            let mut mixed = [0u32; 4];
            for lane in 0..4 {
                for table_index in 0..4 {
                    let table_number = DEC_ROUND[8 * lane + 2 * table_index];
                    let selector = DEC_ROUND[8 * lane + 2 * table_index + 1];
                    mixed[lane] ^= word(decrypt_tables[table_number], input[selector] as usize);
                }
            }
            for lane in 0..4 {
                state[4 * lane..4 * lane + 4].copy_from_slice(&mixed[lane].to_le_bytes());
            }
            round_offset -= 16;
        }
        for i in 0..16 {
            let mapped = table(1808)[(state[DECRYPT_P[i]] ^ round_keys[16 + DECRYPT_P[i]]) as usize];
            out.push(mapped ^ chain[i] ^ round_keys[i]);
        }
        chain.copy_from_slice(block);
    }
    out
}

/// Split the validation-cert chain blob into its DER certificates. A bare
/// DER certificate parses as a one-element chain.
pub fn chain_ders(blob: &[u8]) -> Result<Vec<&[u8]>> {
    if blob.starts_with(&[0x30, 0x82]) {
        return Ok(vec![blob]);
    }
    if blob.len() < 7 || blob[6] != 0x30 {
        return Err(direct_err("validation chain has no first DER certificate"));
    }
    let first_len = usize::from(u16::from_be_bytes([blob[4], blob[5]]));
    let mut offset = 6usize.checked_add(first_len).ok_or_else(|| direct_err("certificate length overflow"))?;
    if offset > blob.len() {
        return Err(direct_err("truncated first certificate"));
    }
    let mut ders = vec![&blob[6..offset]];
    while offset < blob.len() {
        if offset + 4 > blob.len() {
            return Err(direct_err("truncated certificate length"));
        }
        let length = u32::from_be_bytes(blob[offset..offset + 4].try_into().expect("length")) as usize;
        offset += 4;
        let end = offset.checked_add(length).ok_or_else(|| direct_err("certificate length overflow"))?;
        if end > blob.len() {
            return Err(direct_err("truncated chained certificate"));
        }
        ders.push(&blob[offset..end]);
        offset = end;
    }
    Ok(ders)
}

/// Return the final DER certificate from the validation-cert chain blob.
/// A bare DER certificate is also accepted.
pub fn final_cert_der(blob: &[u8]) -> Result<&[u8]> {
    chain_ders(blob)?
        .into_iter()
        .last()
        .ok_or_else(|| direct_err("validation chain is empty"))
}

/// Embedded Apple Root CA (same pin as adi_provision.rs / nac.rs).
const APPLE_ROOT_PEM: &str = include_str!("adi_apple_root.pem");

/// The parsed pieces of one X.509 certificate the chain check needs.
struct ParsedCert<'a> {
    tbs: &'a [u8],
    sig_alg_oid: &'a [u8],
    signature: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    spki: &'a [u8],
}

/// OID content bytes of sha1WithRSAEncryption (1.2.840.113549.1.1.5); the
/// whole 2011-era Apple validation chain uses it.
const OID_SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];

/// Read one DER element at `pos`; returns (tag, content_range, next_pos).
fn der_read_tlv(der: &[u8], pos: usize) -> Result<(u8, (usize, usize), usize)> {
    if pos + 2 > der.len() {
        return Err(direct_err("der: truncated header"));
    }
    let tag = der[pos];
    let first = der[pos + 1];
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else if first == 0x81 {
        if pos + 3 > der.len() {
            return Err(direct_err("der: truncated length"));
        }
        (der[pos + 2] as usize, 3)
    } else if first == 0x82 {
        if pos + 4 > der.len() {
            return Err(direct_err("der: truncated length"));
        }
        (u16::from_be_bytes([der[pos + 2], der[pos + 3]]) as usize, 4)
    } else {
        return Err(direct_err("der: unsupported long length"));
    };
    let start = pos + hdr;
    let end = start.checked_add(len).ok_or_else(|| direct_err("der: length overflow"))?;
    if end > der.len() {
        return Err(direct_err("der: content past end"));
    }
    Ok((tag, (start, end), end))
}

/// Parse one DER certificate into the fields path verification needs.
fn parse_cert(der: &[u8]) -> Result<ParsedCert<'_>> {
    let (tag, (ostart, oend), _) = der_read_tlv(der, 0)?;
    if tag != 0x30 || oend != der.len() {
        return Err(direct_err("cert: outer not a single SEQUENCE"));
    }
    let (tag, (tstart, _), next) = der_read_tlv(der, ostart)?;
    if tag != 0x30 {
        return Err(direct_err("cert: tbs not a SEQUENCE"));
    }
    // The full tbs TLV (tag+len+content) is the signature input.
    let tbs_tlv = &der[ostart..next];
    // signatureAlgorithm SEQUENCE { OID }
    let (tag, (sstart, send), next2) = der_read_tlv(der, next)?;
    if tag != 0x30 {
        return Err(direct_err("cert: sigAlg not a SEQUENCE"));
    }
    let (tag, (oid_start, oid_end), _) = der_read_tlv(der, sstart)?;
    if tag != 0x06 || oid_end > send {
        return Err(direct_err("cert: sigAlg OID"));
    }
    let sig_alg_oid = &der[oid_start..oid_end];
    // signatureValue BIT STRING
    let (tag, (bstart, bend), _) = der_read_tlv(der, next2)?;
    if tag != 0x03 || bend - bstart < 1 || der[bstart] != 0 {
        return Err(direct_err("cert: bad signature BIT STRING"));
    }
    let signature = &der[bstart + 1..bend];

    // tbs content: [0] version?, serial, sigalg, issuer, validity, subject, spki
    let mut pos = tstart;
    let (tag, (_, _), next3) = der_read_tlv(der, pos)?;
    pos = next3;
    let skip = if tag == 0xa0 { 2 } else { 1 };
    for _ in 0..skip {
        let (_, (_, _), next4) = der_read_tlv(der, pos)?;
        pos = next4;
    }
    let (tag, (_, _), next6) = der_read_tlv(der, pos)?;
    if tag != 0x30 {
        return Err(direct_err("cert: issuer not a SEQUENCE"));
    }
    let issuer_tlv = &der[pos..next6];
    pos = next6;
    // validity
    let (tag, (_, _), next7) = der_read_tlv(der, pos)?;
    if tag != 0x30 {
        return Err(direct_err("cert: validity not a SEQUENCE"));
    }
    pos = next7;
    let (tag, (_, _), next8) = der_read_tlv(der, pos)?;
    if tag != 0x30 {
        return Err(direct_err("cert: subject not a SEQUENCE"));
    }
    let subject_tlv = &der[pos..next8];
    pos = next8;
    let (tag, (_, _), next9) = der_read_tlv(der, pos)?;
    if tag != 0x30 {
        return Err(direct_err("cert: spki not a SEQUENCE"));
    }
    let spki_tlv = &der[pos..next9];

    Ok(ParsedCert {
        tbs: tbs_tlv,
        sig_alg_oid,
        signature,
        issuer: issuer_tlv,
        subject: subject_tlv,
        spki: spki_tlv,
    })
}

/// Extract the bare PKCS#1 RSAPublicKey (RFC 3447 A.1.1) from an SPKI.
fn spki_rsa_public_key(spki: &[u8]) -> Result<&[u8]> {
    let (tag, (start, _), _) = der_read_tlv(spki, 0)?;
    if tag != 0x30 {
        return Err(direct_err("spki: not a SEQUENCE"));
    }
    // algorithm identifier
    let (_, (_, _), next) = der_read_tlv(spki, start)?;
    let (tag, (bstart, bend), _) = der_read_tlv(spki, next)?;
    if tag != 0x03 || bend - bstart < 1 || spki[bstart] != 0 {
        return Err(direct_err("spki: bad public-key BIT STRING"));
    }
    Ok(&spki[bstart + 1..bend])
}

/// Parse the PKCS#1 RSAPublicKey (modulus, exponent) from an SPKI.
fn rsa_pubkey_from_spki(spki: &[u8]) -> Result<(num_bigint::BigUint, num_bigint::BigUint)> {
    let pkcs1 = spki_rsa_public_key(spki)?;
    let (tag, (start, _), _) = der_read_tlv(pkcs1, 0)?;
    if tag != 0x30 {
        return Err(direct_err("spki: RSAPublicKey not a SEQUENCE"));
    }
    let (tag, (nstart, nend), next) = der_read_tlv(pkcs1, start)?;
    if tag != 0x02 {
        return Err(direct_err("spki: modulus not an INTEGER"));
    }
    let (tag, (estart, eend), _) = der_read_tlv(pkcs1, next)?;
    if tag != 0x02 {
        return Err(direct_err("spki: exponent not an INTEGER"));
    }
    // Strip any 0x00 sign pad for magnitudes.
    fn strip(b: &[u8]) -> &[u8] {
        if b.len() > 1 && b[0] == 0 {
            &b[1..]
        } else {
            b
        }
    }
    Ok((
        num_bigint::BigUint::from_bytes_be(strip(&pkcs1[nstart..nend])),
        num_bigint::BigUint::from_bytes_be(strip(&pkcs1[estart..eend])),
    ))
}

/// BasicConstraints cA flag: None when the extension is absent (cA FALSE
/// by default), Some(v) when present.
fn basic_constraints_ca(der: &[u8]) -> Result<Option<bool>> {
    const BC_OID: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
    let Some(pos) = der.windows(BC_OID.len()).position(|w| w == BC_OID) else {
        return Ok(None);
    };
    // Layout after the OID: [critical BOOLEAN DEFAULT FALSE] OCTET STRING.
    let mut i = pos + BC_OID.len();
    let (tag, (vstart, vend), next) = der_read_tlv(der, i)?;
    let (tag, (vstart, vend)) = if tag == 0x01 {
        // critical flag present; the value OCTET STRING follows it
        let (tag, range, _) = der_read_tlv(der, next)?;
        (tag, range)
    } else {
        (tag, (vstart, vend))
    };
    let _ = i;
    i = vstart;
    if tag != 0x04 {
        return Err(direct_err("BasicConstraints value not OCTET STRING"));
    }
    // The OCTET STRING wraps one SEQUENCE; bound every read to vend.
    let (tag, (sstart, send), _) = der_read_tlv(&der[..vend], i)?;
    if tag != 0x30 {
        return Err(direct_err("BasicConstraints content not a SEQUENCE"));
    }
    let _ = send;
    // first child, if BOOLEAN, is cA
    if let Ok((tag, (bstart, bend), _)) = der_read_tlv(der, sstart) {
        if tag == 0x01 && bend == bstart + 1 && bend <= vend {
            return Ok(Some(der[bstart] != 0));
        }
    }
    Ok(Some(false))
}

/// Verify one signature hop: `child` signed by `parent_spki` (RSA PKCS#1
/// v1.5 SHA-1, the only algorithm this chain uses).
fn verify_hop(child: &ParsedCert, parent_spki: &[u8]) -> Result<()> {
    if child.sig_alg_oid != OID_SHA1_WITH_RSA {
        return Err(direct_err("cert: unexpected signature algorithm"));
    }
    let key = ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        spki_rsa_public_key(parent_spki)?,
    );
    key.verify(child.tbs, child.signature)
        .map_err(|_| direct_err("cert: signature verification failed"))
}

/// Verify the NAC validation certificate chain against the embedded Apple
/// Root CA. The chain arrives over PLAINTEXT HTTP; without this check a
/// network attacker substitutes their own chain and reads the request
/// secrets we encrypt to the rogue RSA key.
///
/// webpki cannot parse the chain (Apple-private critical extension
/// 1.2.840.113635.100.6.12.1), so the path check is hand-rolled: DN
/// chaining plus RSA PKCS#1 v1.5 signature verification at each hop.
/// Expiry is NOT enforced: Apple still serves this 2011-era anonymous
/// chain (expired 2014/2019) and has never rotated it.
pub fn verify_cert_chain(blob: &[u8]) -> Result<()> {
    let ders = chain_ders(blob)?;
    if ders.is_empty() {
        return Err(direct_err("validation chain is empty"));
    }
    let mut parsed = Vec::with_capacity(ders.len());
    for der in &ders {
        parsed.push(parse_cert(der)?);
    }
    // Root: self-signed anchor embedded in the crate; its subject must
    // match the top intermediate's issuer, and the intermediate must
    // verify against the root's SPKI.
    let root_der = {
        let mut pem = APPLE_ROOT_PEM.as_bytes();
        let mut roots = rustls_pemfile::certs(&mut pem);
        roots
            .next()
            .ok_or_else(|| direct_err("embedded Apple root pem empty"))?
            .map_err(|e| direct_err(format!("embedded Apple root pem: {e}")))?
    };
    let root = parse_cert(&root_der)?;
    // DN chain: the blob is parent-first, so each child's issuer must be
    // its predecessor's subject, and the first cert must anchor at Apple.
    for pair in parsed.windows(2) {
        if pair[1].issuer != pair[0].subject {
            return Err(direct_err("cert: issuer/subject chain broken"));
        }
    }
    let top = parsed.first().expect("nonempty");
    if top.issuer != root.subject {
        return Err(direct_err("cert: chain does not anchor at Apple Root CA"));
    }
    // Signature hops: each child verifies with its parent's SPKI.
    for pair in parsed.windows(2) {
        verify_hop(&pair[1], pair[0].spki)?;
    }
    verify_hop(top, root.spki)?;
    // BasicConstraints: every non-leaf must be cA:TRUE; the leaf must not
    // be a CA (so it cannot issue certs a MITM would chain beneath it).
    for der in &ders[..ders.len() - 1] {
        if basic_constraints_ca(der)? != Some(true) {
            return Err(direct_err("cert: intermediate is not a CA"));
        }
    }
    if basic_constraints_ca(ders.last().expect("nonempty"))? == Some(true) {
        return Err(direct_err("cert: leaf must not be a CA"));
    }
    Ok(())
}

fn request_field32(outer_key: &[u8; 16], inner_key: &[u8; 16], slot: &[u8; 16]) -> [u8; 32] {
    let field_map = table(15632);
    let mut inverse = [0u8; 256];
    for (index, value) in field_map.iter().enumerate() {
        inverse[usize::from(*value)] = index as u8;
    }
    let mut iv = [0u8; 16];
    for i in 0..16 {
        iv[i] = inverse[usize::from(slot[i])];
    }
    let mut plain = [0u8; 32];
    plain[0] = 2;
    plain[4] = 1;
    plain[5..21].copy_from_slice(inner_key);
    let payload_map = table(15888);
    let mapped: Vec<u8> = plain.iter().map(|byte| payload_map[usize::from(*byte)]).collect();
    let encrypted = encrypt_cbc(&mapped, &iv, &init_key(outer_key));
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = field_map[encrypted[i] as usize];
    }
    out
}

/// High-level random values that bind a request to its establishment.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct NacRequestSecrets {
    pub outer_key: [u8; 16],
    pub hmac_key: [u8; 20],
    pub inner_key: [u8; 16],
    pub slot: [u8; 16],
    pub oaep_seed: [u8; 20],
}

impl NacRequestSecrets {
    pub fn random() -> Self {
        use rand::RngCore;
        let mut out = Self {
            outer_key: [0; 16],
            hmac_key: [0; 20],
            inner_key: [0; 16],
            slot: [0; 16],
            oaep_seed: [0; 20],
        };
        rand::rngs::OsRng.fill_bytes(&mut out.outer_key);
        rand::rngs::OsRng.fill_bytes(&mut out.hmac_key);
        rand::rngs::OsRng.fill_bytes(&mut out.inner_key);
        rand::rngs::OsRng.fill_bytes(&mut out.slot);
        rand::rngs::OsRng.fill_bytes(&mut out.oaep_seed);
        out
    }
}

/// Build the 338-byte initializeValidation request from any supported cert.
pub fn build_request(validation_blob: &[u8], secrets: &NacRequestSecrets) -> Result<Vec<u8>> {
    // The chain came over plaintext HTTP: it must anchor at Apple before
    // its RSA key is trusted with the request secrets.
    verify_cert_chain(validation_blob)?;
    // Extract the key from the VERIFIED leaf's SPKI, not a raw byte scan.
    let leaf = parse_cert(
        chain_ders(validation_blob)?
            .last()
            .ok_or_else(|| direct_err("validation chain is empty"))?,
    )?;
    let (modulus, exponent) = rsa_pubkey_from_spki(leaf.spki)?;
    let field = request_field32(&secrets.outer_key, &secrets.inner_key, &secrets.slot);
    let mut plain = Vec::with_capacity(36);
    plain.extend_from_slice(&secrets.outer_key);
    plain.extend_from_slice(&secrets.hmac_key);
    let encoded = crate::messages::oaep_sha1_encode(&plain, &secrets.oaep_seed, 256)?;
    let wrapped = BigUint::from_bytes_be(&encoded).modpow(&exponent, &modulus).to_bytes_be();
    if wrapped.len() > 256 {
        return Err(direct_err("RSA request wrapping overflow"));
    }
    let mut request = Vec::with_capacity(338);
    request.extend_from_slice(REQUEST_HEADER);
    request.extend(std::iter::repeat(0).take(256 - wrapped.len()));
    request.extend_from_slice(&wrapped);
    request.extend_from_slice(&secrets.slot);
    request.extend_from_slice(&32u32.to_be_bytes());
    request.extend_from_slice(&field);
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&secrets.hmac_key).expect("HMAC key");
    mac.update(&field);
    request.extend_from_slice(&mac.finalize().into_bytes());
    debug_assert_eq!(request.len(), 338);
    Ok(request)
}

/// Decrypted establishment payload and the response's trailing bytes.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct NacEstablished {
    pub payload: Vec<u8>,
    pub trailing: Vec<u8>,
}

/// Establish the session using the inner key embedded in our request.
pub fn key_establishment(session_info: &[u8], inner_key: &[u8; 16]) -> Result<NacEstablished> {
    if session_info.len() < 21 {
        return Err(direct_err("truncated establishment response"));
    }
    let body_len = u32::from_be_bytes(session_info[17..21].try_into().expect("body length")) as usize;
    if session_info.len() < 21 + body_len {
        return Err(direct_err("truncated establishment body"));
    }
    if body_len % 16 != 0 {
        return Err(direct_err("establishment body not block-aligned"));
    }
    let sbox = table(16144);
    let mut transformed = [0u8; 16];
    for i in 0..16 {
        transformed[i] = sbox[usize::from(inner_key[i])];
    }
    let round_keys = establish_key(&transformed);
    let skey = table(272);
    let mut iv = [0u8; 16];
    for i in 0..16 {
        iv[i] = skey[usize::from(session_info[1 + i])];
    }
    let mapped: Vec<u8> = session_info[21..21 + body_len]
        .iter()
        .map(|byte| skey[usize::from(*byte)])
        .collect();
    let mut payload = decrypt_cbc(&mapped, &iv, &round_keys);
    let sdat = table(16);
    for byte in &mut payload {
        *byte = sdat[usize::from(*byte)];
    }
    if payload.len() < 578 {
        return Err(direct_err(format!("establishment payload is only {} bytes", payload.len())));
    }
    Ok(NacEstablished {
        payload,
        trailing: session_info[21 + body_len..].to_vec(),
    })
}

/// Hardware serialization consumed by the NAC validation-body whitener.
pub struct NacHardwareConfig {
    pub product_name: Vec<u8>,
    pub mac_address: [u8; 6],
    pub platform_serial: Vec<u8>,
    pub platform_uuid: Vec<u8>,
    pub root_disk_uuid: Vec<u8>,
    pub board_id: Vec<u8>,
    pub os_build: Vec<u8>,
    pub rom: Vec<u8>,
    pub mlb: Vec<u8>,
    pub serial_enc: Vec<u8>,
    pub platform_uuid_enc: Vec<u8>,
    pub root_disk_uuid_enc: Vec<u8>,
    pub rom_enc: Vec<u8>,
    pub mlb_enc: Vec<u8>,
}

impl NacHardwareConfig {
    pub fn from_device(device: &crate::nacclean::DeviceProperties, os_build: &[u8]) -> Result<Self> {
        fn required<'a>(device: &'a crate::nacclean::DeviceProperties, key: &str) -> Result<&'a [u8]> {
            device.iokit.get(key).map(Vec::as_slice).ok_or_else(|| direct_err(format!("missing hardware key {key}")))
        }
        fn text(device: &crate::nacclean::DeviceProperties, key: &str) -> Result<Vec<u8>> {
            Ok(required(device, key)?.iter().copied().filter(|byte| *byte != 0).collect())
        }
        Ok(Self {
            product_name: text(device, "product-name")?,
            mac_address: required(device, "IOMACAddress")?.try_into().map_err(|_| direct_err("MAC address must be six bytes"))?,
            platform_serial: text(device, "IOPlatformSerialNumber")?,
            platform_uuid: text(device, "IOPlatformUUID")?,
            root_disk_uuid: device.root_disk_uuid.clone(),
            board_id: text(device, "board-id")?,
            os_build: os_build.to_vec(),
            rom: required(device, "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM")?.to_vec(),
            mlb: text(device, "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:MLB")?,
            serial_enc: required(device, "Gq3489ugfi")?.to_vec(),
            platform_uuid_enc: required(device, "Fyp98tpgj")?.to_vec(),
            root_disk_uuid_enc: required(device, "kbjfrfpoJU")?.to_vec(),
            rom_enc: required(device, "oycqAZloTNDm")?.to_vec(),
            mlb_enc: required(device, "abKPld1EcMni")?.to_vec(),
        })
    }

    /// Serialize the hardware data and allocate the complementary whitening
    /// pad. The signer accepts one through 380 bytes of hardware data.
    pub fn signing_material(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let session = self.to_bin()?;
        if session.is_empty() || session.len() > 0x17c {
            return Err(direct_err(format!(
                "hardware serialization is {} bytes; signer requires 1..=380",
                session.len()
            )));
        }
        let pad = vec![0u8; 0x17c - session.len()];
        Ok((session, pad))
    }

    pub fn to_bin(&self) -> Result<Vec<u8>> {
        fn string(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
            if value.len() >= 0xff {
                return Err(direct_err("hardware string exceeds the u8 prefix"));
            }
            out.push((value.len() + 1) as u8);
            out.extend_from_slice(value);
            out.push(0);
            Ok(())
        }
        fn item(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
            if value.len() > 0xff {
                return Err(direct_err("hardware item exceeds the u8 prefix"));
            }
            out.push(value.len() as u8);
            out.extend_from_slice(value);
            Ok(())
        }
        let mut out = Vec::new();
        string(&mut out, &self.product_name)?;
        out.extend_from_slice(&self.mac_address);
        string(&mut out, &self.platform_serial)?;
        string(&mut out, &self.platform_uuid)?;
        string(&mut out, &self.root_disk_uuid)?;
        string(&mut out, &self.board_id)?;
        string(&mut out, &self.os_build)?;
        out.extend_from_slice(&[0, 0, 0, 0]);
        item(&mut out, &self.serial_enc)?;
        item(&mut out, &self.platform_uuid_enc)?;
        item(&mut out, &self.root_disk_uuid_enc)?;
        item(&mut out, &self.rom)?;
        item(&mut out, &self.rom_enc)?;
        item(&mut out, &self.mlb)?;
        item(&mut out, &self.mlb_enc)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha1::Digest;

    #[test]
    fn genuine_cert_chain_verifies_and_tamper_fails() {
        let fixture: serde_json::Value = serde_json::from_str(
            include_str!("../tests/fixtures/nac/fixture.json"),
        )
        .unwrap();
        let blob = base64::engine::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            fixture["cert_b64"].as_str().unwrap(),
        )
        .unwrap();
        // The genuine 2011-era anonymous chain anchors at Apple Root CA.
        verify_cert_chain(&blob).expect("genuine chain must verify");
        // Chain layout parses into leaf + intermediate.
        let ders = chain_ders(&blob).unwrap();
        assert_eq!(ders.len(), 2);
        // A single flipped byte in the leaf must break path verification.
        let mut tampered = blob.clone();
        let leaf_start = blob.len() - ders[1].len();
        tampered[leaf_start + 100] ^= 0x01;
        assert!(verify_cert_chain(&tampered).is_err());
    }

    fn hex(value: &str) -> Vec<u8> {
        hex::decode(value).unwrap()
    }

    #[test]
    fn request_field_matches_genuine_vector() {
        let outer: [u8; 16] = hex("80422dce4d634e44da4996c8ec871c5f").try_into().unwrap();
        let inner: [u8; 16] = hex("0238210e70ba93d3b0188c21ccc64d17").try_into().unwrap();
        let slot: [u8; 16] = hex("018c1c81233a8b9d3fb8b9ff94228649").try_into().unwrap();
        let expected = hex("16f0af0b2ac8ac222dcfea95d6a7c9ddad8182f3b395502517854d6913d91fc5");
        assert_eq!(request_field32(&outer, &inner, &slot).as_slice(), expected);
    }

    #[test]
    fn establishment_matches_genuine_vector() {
        let mapped_inner = hex("aebfc2884fd1e6ffdc60273be5756ff5");
        let session = hex("021b0e89cab86b89c2911da5bbf6f475e3000002502feb2054e4786cfb482f083fb085cb87e0906991e2003bb2a45b65ecf9764d2c39bafe46cdd93600af6d1af6f27999fb275eacc6b6663b075be0bee9fc04e4018899a0e028954cd0f74a51d3c353a1b711ec431974926847dc715d71918f43d424a0c8ea663034699e704306c3c25ab7fa76e3e99a8944a6c1916204bb923e41218232ccc2d4df2658f96bad8f1e4e8e41c20a159de8485e1ec398ea86d1ef9f036d3c92d103500f9be66718c503c18d6cf724909a7e29da398a6b360b56511c034a437483612b5ee1f1fcdb582e0e9a6de81e306542beac6e96c89faa1eb43324b7051598bac4c7e2542542a0bfd6704152a187fe61623b0fdd9ec67105b22190c4b06b68c66a1ddd972ef6e23b269e128a21d9f36c0f0ca1422f4ea90bb1b7e6c5f32d524bd38beaffe99af5ad573fe7a07f3f20094adb6aa281b95e3a20fd6b7489c8d231d94287165e425de90ce4bf0a21cf523146fb0e1dac3c942eb40f75db11b3edd853975f37851adcb8883eac8952d8ad8232d17910ffcd8524167d7c14034b19e3c4a28266d45569384c5d2591333b46a542981ef4ed16e57979170276e079efecf83ec517b12ffa8cf6968d0d7ffb4c15422a6ca034d93096311bfdb724ea37155a2b8923d2bd8eb270b378f528ffd694c0a822bfe1c3016853c6474bada51f519e440f68df4589b377e36f19f839b8fa4965836d75135a5fc7dde8e083652a692cf0e2236e23044e20703d46ac3535ad2e084289c94c4e46c2220fd53e72d5ecba1baab23063544b03c01fb37160e2f2b7878ca58e55944f879c8e5a3feb6ae035cd16a4ec555c28fd73f5aa154e8aa0ce47fb96a0bc18f382bf7101638d563bfe2bd7a7d7ebc4284087ad43556ee2b6ba3973ea044d300d79d2a96dafe22e5fd1b1cfbab9cc5ccc19cd653b689b3a409882eb3441654852a593e128262806");
        let sbox = table(16144);
        let mut inverse = [0u8; 256];
        for (index, value) in sbox.iter().enumerate() {
            inverse[usize::from(*value)] = index as u8;
        }
        let inner: [u8; 16] = std::array::from_fn(|i| inverse[mapped_inner[i] as usize]);
        let established = key_establishment(&session, &inner).unwrap();
        assert_eq!(established.payload.len(), 592);
        assert_eq!(established.trailing.len(), 85);
        assert_eq!(
            sha2::Sha256::digest(&established.payload).as_slice(),
            hex("c8e1004d0855f39e97650261ce5a628e60bab783fbe5a111429460befadfeaa1"),
        );
        assert_eq!(established.trailing, session[session.len() - 85..]);
    }

    fn small_hardware() -> NacHardwareConfig {
        NacHardwareConfig {
            product_name: b"X".to_vec(),
            mac_address: [0, 1, 2, 3, 4, 5],
            platform_serial: b"S".to_vec(),
            platform_uuid: b"U".to_vec(),
            root_disk_uuid: b"R".to_vec(),
            board_id: b"B".to_vec(),
            os_build: b"O".to_vec(),
            rom: vec![6],
            mlb: b"M".to_vec(),
            serial_enc: vec![1],
            platform_uuid_enc: vec![2],
            root_disk_uuid_enc: vec![3],
            rom_enc: vec![5],
            mlb_enc: vec![7],
        }
    }

    #[test]
    fn hardware_serialization_matches_capture() {
        use base64::Engine;
        let fixture: serde_json::Value = serde_json::from_str(
            include_str!("../tests/fixtures/nac/fixture.json"),
        )
        .unwrap();
        let mut device = crate::nacclean::DeviceProperties::new();
        device.root_disk_uuid = fixture["device_props"]["root_disk_uuid"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        let b64 = base64::engine::general_purpose::STANDARD;
        for (key, value) in fixture["device_props"]["iokit"].as_object().unwrap() {
            let bytes = match value {
                serde_json::Value::String(text) => text.as_bytes().to_vec(),
                serde_json::Value::Object(object) => b64
                    .decode(object["__b64__"].as_str().unwrap())
                    .unwrap(),
                _ => continue,
            };
            device.set_iokit(key, bytes);
        }
        let hardware = NacHardwareConfig::from_device(&device, &[0; 10]).unwrap();
        let expected: serde_json::Value = serde_json::from_str(
            include_str!("../tests/fixtures/nac/direct_session.json"),
        )
        .unwrap();
        assert_eq!(
            hardware.to_bin().unwrap(),
            hex(expected["session264"].as_str().unwrap()),
        );
    }

    #[test]
    fn hardware_lengths_and_encrypted_keys_are_preserved() {
        let mut device = crate::nacclean::DeviceProperties::new();
        device.root_disk_uuid = b"R".to_vec();
        for (key, value) in [
            ("product-name", b"X\0".as_slice()),
            ("IOMACAddress", &[0, 1, 2, 3, 4, 5]),
            ("IOPlatformSerialNumber", b"S\0".as_slice()),
            ("IOPlatformUUID", b"U\0".as_slice()),
            ("board-id", b"B\0".as_slice()),
            ("4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ROM", &[6][..]),
            ("4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:MLB", b"M\0".as_slice()),
            ("Gq3489ugfi", &[1][..]),
            ("Fyp98tpgj", &[2][..]),
            ("kbjfrfpoJU", &[3][..]),
            ("oycqAZloTNDm", &[5][..]),
            ("abKPld1EcMni", &[7][..]),
        ] {
            device.set_iokit(key, value.to_vec());
        }
        let hardware = NacHardwareConfig::from_device(&device, b"O").unwrap();
        assert_eq!(hardware.serial_enc, [1]);
        assert_eq!(hardware.platform_uuid_enc, [2]);
        assert_eq!(hardware.root_disk_uuid_enc, [3]);
        assert_eq!(hardware.rom_enc, [5]);
        assert_eq!(hardware.mlb_enc, [7]);

        let mut expected = vec![2, b'X', 0, 0, 1, 2, 3, 4, 5];
        for value in [b'S', b'U', b'R', b'B', b'O'] {
            expected.extend_from_slice(&[2, value, 0]);
        }
        expected.extend_from_slice(&[0, 0, 0, 0]);
        for value in [1, 2, 3, 6, 5, b'M', 7] {
            expected.extend_from_slice(&[1, value]);
        }
        assert_eq!(hardware.to_bin().unwrap(), expected);
    }

    #[test]
    fn signing_material_checks_the_380_byte_boundary() {
        let mut hardware = small_hardware();
        let (session, pad) = hardware.signing_material().unwrap();
        assert_eq!(session.len(), 42);
        assert_eq!(session.len() + pad.len(), 0x17c);

        hardware.product_name = vec![b'P'; 200];
        let (longer, longer_pad) = hardware.signing_material().unwrap();
        assert!(longer.len() > session.len());
        assert_eq!(longer.len() + longer_pad.len(), 0x17c);

        hardware.platform_serial = vec![b'S'; 200];
        hardware.platform_uuid = vec![b'U'; 200];
        assert!(hardware.signing_material().is_err());
    }

    #[test]
    fn mint_accepts_short_and_maximum_sessions() {
        let cert = [0xA5; 79];
        let rand = [0x5A; 16];
        let body: Vec<u8> = (0..576).map(|i| i as u8).collect();
        for length in [1usize, 250, 0x17c] {
            let session = vec![0x3C; length];
            let pad = vec![0xC3; 0x17c - length];
            let vd = crate::nac_sign_direct::mint(&cert, &session, &pad, &rand, &body).unwrap();
            assert_eq!(vd.len(), 517);
            assert_eq!(vd[0], 2);
            assert_eq!(&vd[1..17], &rand);
            assert_eq!(vd, crate::nac_sign_direct::mint(&cert, &session, &pad, &rand, &body).unwrap());
        }
    }
}
