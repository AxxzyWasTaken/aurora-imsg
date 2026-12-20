//! Parser for the version-7 NAC validation data emitted by AuthKit.
//!
//! The legacy pure-Rust signer emits the 517-byte version-5 form. Native
//! `AKAbsintheSigner` can instead emit a 597-byte version-7 form for MME v2.
//! This module validates that container without treating its attestation bytes
//! as a reusable credential. The attestation's signed coverage and identifier
//! derivation are not established here.

use crate::error::{IMessageError, Result};

const OUTER_VERSION: u8 = 2;
const INNER_VERSION: u8 = 7;
const OUTER_HEADER_LEN: usize = 37;
const RANDOM_LEN: usize = 16;
const SIGNATURE_LEN: usize = 16;
const SCRAMBLED_LEN: usize = 384;
const ATTESTATION_ID_LEN: usize = 20;
const FIELD_ALIGNMENT: usize = 16;

/// The additional attestation carried by version 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V7Attestation<'a> {
    /// Attestation structure version. The observed native value is 1.
    pub version: u8,
    /// Opaque 20-byte identifier. Its derivation is unknown.
    pub identifier: &'a [u8],
    /// Opaque attestation signature bytes.
    pub signature: &'a [u8],
}

/// A validated view of a version-7 NAC validation blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationV7<'a> {
    /// Fresh random value from the outer header.
    pub random: &'a [u8],
    /// Outer 16-byte signature.
    pub signature: &'a [u8],
    /// The 384-byte scrambled session field.
    pub scrambled: &'a [u8],
    /// Native client-info string, such as the MME client-info header value.
    pub client_info: &'a str,
    /// Additional native attestation.
    pub attestation: V7Attestation<'a>,
}

fn error(message: &str) -> IMessageError {
    IMessageError::Crypto(format!("bad NAC v7 validation data: {message}"))
}

fn take<'a>(data: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| error("length overflow"))?;
    if end > data.len() {
        return Err(error("truncated input"));
    }
    let value = &data[*offset..end];
    *offset = end;
    Ok(value)
}

fn take_u32(data: &[u8], offset: &mut usize) -> Result<u32> {
    let bytes = take(data, offset, 4)?;
    Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
}

fn take_field<'a>(data: &'a [u8], offset: &mut usize) -> Result<&'a [u8]> {
    let len = take_u32(data, offset)? as usize;
    take(data, offset, len)
}

/// Parse and validate version-7 NAC validation data.
pub fn parse_validation_v7(data: &[u8]) -> Result<ValidationV7<'_>> {
    if data.len() < OUTER_HEADER_LEN {
        return Err(error("short outer header"));
    }
    if data[0] != OUTER_VERSION {
        return Err(error("unsupported outer version"));
    }

    let blob_len = u32::from_be_bytes(data[33..37].try_into().unwrap()) as usize;
    if data.len() != OUTER_HEADER_LEN + blob_len {
        return Err(error("outer length mismatch"));
    }

    let blob = &data[OUTER_HEADER_LEN..];
    let mut offset = 0;
    if *take(blob, &mut offset, 1)?.first().unwrap() != INNER_VERSION {
        return Err(error("unsupported inner version"));
    }
    if take_u32(blob, &mut offset)? != 1 {
        return Err(error("unsupported inner marker"));
    }

    let scrambled_len = take_u32(blob, &mut offset)? as usize;
    if scrambled_len != SCRAMBLED_LEN {
        return Err(error("unexpected scrambled-field length"));
    }
    let scrambled = take(blob, &mut offset, scrambled_len)?;
    let client_info = take_field(blob, &mut offset)?;
    let client_info =
        std::str::from_utf8(client_info).map_err(|_| error("client info is not UTF-8"))?;
    let attestation = take_field(blob, &mut offset)?;
    if blob.len() % FIELD_ALIGNMENT != 0 || blob[offset..].iter().any(|byte| *byte != 0) {
        return Err(error("invalid trailing padding"));
    }

    let mut attestation_offset = 0;
    let version = *take(attestation, &mut attestation_offset, 1)?
        .first()
        .unwrap();
    if version != 1 {
        return Err(error("unsupported attestation version"));
    }
    let identifier = take(attestation, &mut attestation_offset, ATTESTATION_ID_LEN)?;
    let signature_len = take_u32(attestation, &mut attestation_offset)? as usize;
    let signature = take(attestation, &mut attestation_offset, signature_len)?;
    if attestation_offset != attestation.len() {
        return Err(error("attestation length mismatch"));
    }

    Ok(ValidationV7 {
        random: &data[1..1 + RANDOM_LEN],
        signature: &data[17..17 + SIGNATURE_LEN],
        scrambled,
        client_info,
        attestation: V7Attestation {
            version,
            identifier,
            signature,
        },
    })
}

/// Serialize a version-7 NAC validation container with 16-byte zero alignment
/// matching native `AKAbsintheSigner`. Note: minting genuine Apple v7 hardware
/// attestation bytes (`identifier` + `signature`) requires Apple's native
/// Absinthe/SEP attestation key; pure-Rust MME/IDS login uses v5 (`nac_direct`).
pub fn build_validation_v7(v: &ValidationV7<'_>) -> Result<Vec<u8>> {
    if v.random.len() != RANDOM_LEN {
        return Err(error("random must be 16 bytes"));
    }
    if v.signature.len() != SIGNATURE_LEN {
        return Err(error("outer signature must be 16 bytes"));
    }
    if v.scrambled.len() != SCRAMBLED_LEN {
        return Err(error("scrambled field must be 384 bytes"));
    }
    if v.attestation.version != 1 {
        return Err(error("unsupported attestation version"));
    }
    if v.attestation.identifier.len() != ATTESTATION_ID_LEN {
        return Err(error("attestation identifier must be 20 bytes"));
    }

    let mut attestation = Vec::with_capacity(1 + ATTESTATION_ID_LEN + 4 + v.attestation.signature.len());
    attestation.push(v.attestation.version);
    attestation.extend_from_slice(v.attestation.identifier);
    attestation.extend_from_slice(&(v.attestation.signature.len() as u32).to_be_bytes());
    attestation.extend_from_slice(v.attestation.signature);

    let mut blob = Vec::new();
    blob.push(INNER_VERSION);
    blob.extend_from_slice(&1u32.to_be_bytes());
    blob.extend_from_slice(&(SCRAMBLED_LEN as u32).to_be_bytes());
    blob.extend_from_slice(v.scrambled);
    blob.extend_from_slice(&(v.client_info.len() as u32).to_be_bytes());
    blob.extend_from_slice(v.client_info.as_bytes());
    blob.extend_from_slice(&(attestation.len() as u32).to_be_bytes());
    blob.extend_from_slice(&attestation);
    while blob.len() % FIELD_ALIGNMENT != 0 {
        blob.push(0);
    }

    let mut out = Vec::with_capacity(OUTER_HEADER_LEN + blob.len());
    out.push(OUTER_VERSION);
    out.extend_from_slice(v.random);
    out.extend_from_slice(v.signature);
    out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    out.extend_from_slice(&blob);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_field(output: &mut Vec<u8>, value: &[u8]) {
        output.extend_from_slice(&(value.len() as u32).to_be_bytes());
        output.extend_from_slice(value);
    }

    fn fixture() -> Vec<u8> {
        fixture_with_client(
            b"<Mac16,9> <macOS;26.5.2;25F84> <com.apple.AOSKit/282 (com.apple.accountsd/113)>",
        )
    }

    fn fixture_with_client(client_info: &[u8]) -> Vec<u8> {
        let mut blob = vec![INNER_VERSION];
        blob.extend_from_slice(&1u32.to_be_bytes());
        blob.extend_from_slice(&(SCRAMBLED_LEN as u32).to_be_bytes());
        blob.extend((0..SCRAMBLED_LEN).map(|index| (index % 251) as u8));
        push_field(&mut blob, client_info);

        let mut attestation = vec![1];
        attestation.extend((0..ATTESTATION_ID_LEN).map(|index| (0x40 + index) as u8));
        attestation.extend_from_slice(&54u32.to_be_bytes());
        attestation.extend((0..54).map(|index| (0x90 + index % 32) as u8));
        push_field(&mut blob, &attestation);
        while blob.len() % FIELD_ALIGNMENT != 0 {
            blob.push(0);
        }

        let mut output = vec![OUTER_VERSION];
        output.extend(0..RANDOM_LEN as u8);
        output.extend(0xa0..0xa0 + SIGNATURE_LEN as u8);
        output.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        output.extend_from_slice(&blob);
        output
    }

    #[test]
    fn parses_synthetic_native_layout() {
        let data = fixture();
        let parsed = parse_validation_v7(&data).unwrap();
        assert_eq!(parsed.random, &(0..16).collect::<Vec<u8>>());
        assert_eq!(parsed.signature, &(0xa0..0xb0).collect::<Vec<u8>>());
        assert_eq!(parsed.scrambled.len(), SCRAMBLED_LEN);
        assert_eq!(parsed.scrambled[255], 4);
        assert_eq!(
            parsed.client_info,
            "<Mac16,9> <macOS;26.5.2;25F84> <com.apple.AOSKit/282 (com.apple.accountsd/113)>"
        );
        assert_eq!(parsed.client_info.len(), 79);
        assert_eq!(data.len(), 597);
        assert_eq!(parsed.attestation.version, 1);
        assert_eq!(parsed.attestation.identifier.len(), ATTESTATION_ID_LEN);
        assert_eq!(parsed.attestation.signature.len(), 54);
        assert_eq!(build_validation_v7(&parsed).unwrap(), data);
    }

    #[test]
    fn parses_short_client_info() {
        let data = fixture_with_client(b"L");
        let parsed = parse_validation_v7(&data).unwrap();
        assert_eq!(data.len(), 533);
        assert_eq!(parsed.client_info, "L");
        assert_eq!(parsed.attestation.signature.len(), 54);
    }

    #[test]
    fn rejects_bad_versions_and_truncation() {
        let data = fixture();
        let mut bad = data.clone();
        bad[0] = 3;
        assert!(parse_validation_v7(&bad).is_err());

        let mut bad = data.clone();
        bad[OUTER_HEADER_LEN] = 5;
        assert!(parse_validation_v7(&bad).is_err());

        for end in [0, 32, 36, data.len() - 1] {
            assert!(parse_validation_v7(&data[..end]).is_err());
        }
    }

    #[test]
    fn rejects_bad_padding_and_lengths() {
        let data = fixture();
        let mut bad = data.clone();
        let last = bad.len() - 1;
        bad[last] = 1;
        assert!(parse_validation_v7(&bad).is_err());

        let mut bad = data.clone();
        bad[33..37].copy_from_slice(&1u32.to_be_bytes());
        assert!(parse_validation_v7(&bad).is_err());

        let mut bad = data;
        bad.push(0);
        assert!(parse_validation_v7(&bad).is_err());
    }
}
