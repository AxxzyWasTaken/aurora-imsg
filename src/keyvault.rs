//! Binary section framing (`[u32be(len)][section]`) for Apple Escrow Vault
//! blobs.
//!
//! Apple's SecureBackup Escrow enrollment blobs consist of two nested framed
//! containers:
//! - Inner vault frame: header `{160, 0, rounds, 10}` followed by length-prefixed
//!   sections `(dsid, salt, srp_verifier, encrypted_record, label, timestamp)`.
//! - Outer vault frame: header `{161, 1, 0, 0, 10}` followed by length-prefixed
//!   sections `(hmac_sha256, iv_and_ciphertext, rsa_oaep_keys, club_cert_sha256,
//!   inner_raw_sha256)`.

use crate::error::{IMessageError, Result};

/// Tag for an inner SecureBackup Escrow vault header (`{160, 0, rounds, 10}`).
pub const INNER_VAULT_TAG: u32 = 160;
/// Tag for an outer SecureBackup Escrow vault header (`{161, 1, 0, 0, 10}`).
pub const OUTER_VAULT_TAG: u32 = 161;
/// KeyVault wire message magic for `SRP_INIT` server response (`0x000000A4`).
pub const KEYVAULT_MAGIC_SRP_INIT_RESP: u32 = 164;
/// KeyVault wire message magic for `RECOVER` client request (`0x000000A5`).
pub const KEYVAULT_MAGIC_RECOVER_REQ: u32 = 165;
/// KeyVault wire message magic for `RECOVER` server response (`0x000000A6`).
pub const KEYVAULT_MAGIC_RECOVER_RESP: u32 = 166;
/// Fixed header byte width in an `SRP_INIT` `respBlob` KeyVault message.
pub const SRP_INIT_RESP_HEADER_LEN: usize = 24;
/// Section count in an `SRP_INIT` `respBlob` (`[exchange_token, salt, B]`).
pub const SRP_INIT_RESP_SECTIONS: usize = 3;
/// Fixed byte footprint (including 4-byte length prefix) of the exchange token
/// section in a `RECOVER` request blob.
pub const RECOVER_REQ_TOKEN_FOOTPRINT: usize = 20;
/// Fixed header byte width in a legacy (v0 / non-club) `RECOVER` `respBlob`.
pub const RECOVER_RESP_HEADER_LEN_V0: usize = 24;
/// Fixed header byte width in a clubTypeID=1 (v2 AES-GCM) `RECOVER` `respBlob`.
pub const RECOVER_RESP_HEADER_LEN_V2: usize = 40;
/// Section count in a `RECOVER` `respBlob` (`[M2, iv, ciphertext]`).
pub const RECOVER_RESP_SECTIONS: usize = 3;
/// Fixed header byte width in a decrypted inner `BlobA0` record.
pub const INNER_RECORD_HEADER_LEN: usize = 16;
/// Standard section count in a decrypted inner `BlobA0` record
/// (`[dsid, salt2, verifier, encrypted_record, label, timestamp]`).
pub const INNER_RECORD_SECTIONS: usize = 6;
/// Outer vault format version word.
pub const OUTER_VAULT_VERSION: u32 = 1;
/// Default maximum passcode attempts recorded in the vault header.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 10;

/// Byte size of an encoded [`InnerVaultHeader`] (4 big-endian `u32` words).
pub const INNER_HEADER_LEN: usize = 16;
/// Byte size of an encoded [`OuterVaultHeader`] (5 big-endian `u32` words).
pub const OUTER_HEADER_LEN: usize = 20;

/// Defensive upper bound on section count during decoding.
const MAX_VAULT_SECTIONS: usize = 64;

/// Inner Escrow Vault frame header (`{160, 0, rounds, 10}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InnerVaultHeader {
    pub tag: u32,
    pub flags: u32,
    pub pbkdf2_rounds: u32,
    pub max_attempts: u32,
}

impl InnerVaultHeader {
    /// Build a standard inner vault header `{160, 0, pbkdf2_rounds, 10}`.
    pub fn new(pbkdf2_rounds: u32) -> Self {
        Self {
            tag: INNER_VAULT_TAG,
            flags: 0,
            pbkdf2_rounds,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }

    /// Encode as 16 big-endian bytes (`4 x u32be`).
    pub fn encode(&self) -> [u8; INNER_HEADER_LEN] {
        let mut out = [0u8; INNER_HEADER_LEN];
        out[0..4].copy_from_slice(&self.tag.to_be_bytes());
        out[4..8].copy_from_slice(&self.flags.to_be_bytes());
        out[8..12].copy_from_slice(&self.pbkdf2_rounds.to_be_bytes());
        out[12..16].copy_from_slice(&self.max_attempts.to_be_bytes());
        out
    }

    /// Decode a 16-byte inner vault header and validate `tag == 160`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < INNER_HEADER_LEN {
            return Err(IMessageError::Escrow(format!(
                "inner vault header too short ({} bytes)",
                bytes.len()
            )));
        }
        let tag = read_u32_be(&bytes[0..4]);
        let flags = read_u32_be(&bytes[4..8]);
        let pbkdf2_rounds = read_u32_be(&bytes[8..12]);
        let max_attempts = read_u32_be(&bytes[12..16]);
        if tag != INNER_VAULT_TAG {
            return Err(IMessageError::Escrow(format!(
                "unexpected inner vault header tag {tag} (expected {INNER_VAULT_TAG})"
            )));
        }
        Ok(Self {
            tag,
            flags,
            pbkdf2_rounds,
            max_attempts,
        })
    }
}

/// Outer Escrow Vault frame header (`{161, 1, 0, 0, 10}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OuterVaultHeader {
    pub tag: u32,
    pub version: u32,
    pub flags: u32,
    pub reserved: u32,
    pub max_attempts: u32,
}

impl OuterVaultHeader {
    /// Build a standard outer vault header `{161, 1, 0, 0, 10}`.
    pub fn new() -> Self {
        Self {
            tag: OUTER_VAULT_TAG,
            version: OUTER_VAULT_VERSION,
            flags: 0,
            reserved: 0,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }

    /// Encode as 20 big-endian bytes (`5 x u32be`).
    pub fn encode(&self) -> [u8; OUTER_HEADER_LEN] {
        let mut out = [0u8; OUTER_HEADER_LEN];
        out[0..4].copy_from_slice(&self.tag.to_be_bytes());
        out[4..8].copy_from_slice(&self.version.to_be_bytes());
        out[8..12].copy_from_slice(&self.flags.to_be_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_be_bytes());
        out[16..20].copy_from_slice(&self.max_attempts.to_be_bytes());
        out
    }

    /// Decode a 20-byte outer vault header and validate `tag == 161`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < OUTER_HEADER_LEN {
            return Err(IMessageError::Escrow(format!(
                "outer vault header too short ({} bytes)",
                bytes.len()
            )));
        }
        let tag = read_u32_be(&bytes[0..4]);
        let version = read_u32_be(&bytes[4..8]);
        let flags = read_u32_be(&bytes[8..12]);
        let reserved = read_u32_be(&bytes[12..16]);
        let max_attempts = read_u32_be(&bytes[16..20]);
        if tag != OUTER_VAULT_TAG {
            return Err(IMessageError::Escrow(format!(
                "unexpected outer vault header tag {tag} (expected {OUTER_VAULT_TAG})"
            )));
        }
        Ok(Self {
            tag,
            version,
            flags,
            reserved,
            max_attempts,
        })
    }
}

impl Default for OuterVaultHeader {
    fn default() -> Self {
        Self::new()
    }
}

/// Generic framed vault message consisting of big-endian `u32` header words
/// followed by `[u32be(len)][section]` binary records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowVaultFrame {
    pub header_words: Vec<u32>,
    pub sections: Vec<Vec<u8>>,
}

impl EscrowVaultFrame {
    /// Construct a new vault frame from raw header words and sections.
    pub fn new(header_words: Vec<u32>, sections: Vec<Vec<u8>>) -> Self {
        Self {
            header_words,
            sections,
        }
    }

    /// Encode an inner vault frame `{160, 0, rounds, 10}` + sections.
    pub fn encode_inner(header: &InnerVaultHeader, sections: &[&[u8]]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            INNER_HEADER_LEN + sections.iter().map(|s| 4 + s.len()).sum::<usize>(),
        );
        out.extend_from_slice(&header.encode());
        encode_sections_into(sections, &mut out)?;
        Ok(out)
    }

    /// Decode an inner vault frame `{160, 0, rounds, 10}` + sections.
    pub fn decode_inner(bytes: &[u8]) -> Result<(InnerVaultHeader, Vec<Vec<u8>>)> {
        let header = InnerVaultHeader::decode(bytes)?;
        let sections = decode_sections(&bytes[INNER_HEADER_LEN..])?;
        Ok((header, sections))
    }

    /// Encode an outer vault frame `{161, 1, 0, 0, 10}` + sections.
    pub fn encode_outer(header: &OuterVaultHeader, sections: &[&[u8]]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            OUTER_HEADER_LEN + sections.iter().map(|s| 4 + s.len()).sum::<usize>(),
        );
        out.extend_from_slice(&header.encode());
        encode_sections_into(sections, &mut out)?;
        Ok(out)
    }

    /// Decode an outer vault frame `{161, 1, 0, 0, 10}` + sections.
    pub fn decode_outer(bytes: &[u8]) -> Result<(OuterVaultHeader, Vec<Vec<u8>>)> {
        let header = OuterVaultHeader::decode(bytes)?;
        let sections = decode_sections(&bytes[OUTER_HEADER_LEN..])?;
        Ok((header, sections))
    }

    /// Encode this frame's header words followed by its length-prefixed sections.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            self.header_words.len() * 4
                + self.sections.iter().map(|s| 4 + s.len()).sum::<usize>(),
        );
        for word in &self.header_words {
            out.extend_from_slice(&word.to_be_bytes());
        }
        let refs: Vec<&[u8]> = self.sections.iter().map(|s| s.as_slice()).collect();
        encode_sections_into(&refs, &mut out)?;
        Ok(out)
    }

    /// Decode a frame with `header_word_count` leading `u32be` words followed by
    /// length-prefixed sections.
    pub fn decode_with_header_words(bytes: &[u8], header_word_count: usize) -> Result<Self> {
        let header_bytes = header_word_count
            .checked_mul(4)
            .ok_or_else(|| IMessageError::Escrow("vault header word count overflow".into()))?;
        if bytes.len() < header_bytes {
            return Err(IMessageError::Escrow(format!(
                "vault frame shorter than {header_bytes}-byte header"
            )));
        }
        let mut header_words = Vec::with_capacity(header_word_count);
        for i in 0..header_word_count {
            header_words.push(read_u32_be(&bytes[i * 4..(i + 1) * 4]));
        }
        let sections = decode_sections(&bytes[header_bytes..])?;
        Ok(Self {
            header_words,
            sections,
        })
    }
}

/// Encode a slice of binary sections as concatenated `[u32be(len)][section]`.
pub fn encode_sections(sections: &[&[u8]]) -> Result<Vec<u8>> {
    let total: usize = sections.iter().map(|s| 4 + s.len()).sum();
    let mut out = Vec::with_capacity(total);
    encode_sections_into(sections, &mut out)?;
    Ok(out)
}

fn encode_sections_into(sections: &[&[u8]], out: &mut Vec<u8>) -> Result<()> {
    for section in sections {
        let len = u32::try_from(section.len())
            .map_err(|_| IMessageError::Escrow("vault section exceeds u32::MAX bytes".into()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(section);
    }
    Ok(())
}

/// Decode a sequence of `[u32be(len)][section]` binary records.
pub fn decode_sections(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut pos = 0usize;
    let mut sections = Vec::new();
    while pos < bytes.len() {
        if sections.len() >= MAX_VAULT_SECTIONS {
            return Err(IMessageError::Escrow(
                "vault frame exceeds maximum section count".into(),
            ));
        }
        if bytes.len() - pos < 4 {
            return Err(IMessageError::Escrow(format!(
                "truncated vault section length at offset {pos}"
            )));
        }
        let len = read_u32_be(&bytes[pos..pos + 4]) as usize;
        pos += 4;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| IMessageError::Escrow("vault section length overflow".into()))?;
        if end > bytes.len() {
            return Err(IMessageError::Escrow(format!(
                "truncated vault section at offset {pos}: need {len} bytes, have {}",
                bytes.len() - pos
            )));
        }
        sections.push(bytes[pos..end].to_vec());
        pos = end;
    }
    Ok(sections)
}

fn read_u32_be(slice: &[u8]) -> u32 {
    u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
}

// ---------------------------------------------------------------------------
// Apple CloudServices / CKVR offset-table KeyVault binary framing
// Layout: [u32be total_len][header (header_len B)][(n+1) x u32be offsets][body]
// Each section at body + offsets[i] is: [u32be data_len][data][optional 0-pad]
// ---------------------------------------------------------------------------

/// A single section in an Apple CKVR / KeyVault offset-table wire message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyVaultSection {
    pub data: Vec<u8>,
    /// Optional fixed footprint (including the 4-byte length prefix). When set,
    /// the encoded section is right-padded with zero bytes to this exact width.
    pub footprint: Option<usize>,
}

impl KeyVaultSection {
    /// Create a tightly packed section (`[u32be len][data]`).
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            footprint: None,
        }
    }

    /// Create a section padded with trailing zeros to occupy exactly `footprint`
    /// bytes (including its 4-byte length prefix).
    pub fn with_footprint(data: Vec<u8>, footprint: usize) -> Self {
        Self {
            data,
            footprint: Some(footprint),
        }
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let data_len = u32::try_from(self.data.len())
            .map_err(|_| IMessageError::Escrow("KeyVault section exceeds u32::MAX bytes".into()))?;
        let raw_len = 4usize
            .checked_add(self.data.len())
            .ok_or_else(|| IMessageError::Escrow("KeyVault section size overflow".into()))?;
        let target_len = match self.footprint {
            None => raw_len,
            Some(fp) if fp >= raw_len => fp,
            Some(fp) => {
                return Err(IMessageError::Escrow(format!(
                    "KeyVault section ({raw_len} bytes with length prefix) exceeds footprint {fp}"
                )));
            }
        };
        let mut out = Vec::with_capacity(target_len);
        out.extend_from_slice(&data_len.to_be_bytes());
        out.extend_from_slice(&self.data);
        out.resize(target_len, 0);
        Ok(out)
    }
}

/// Pack an Apple CloudServices / CKVR KeyVault wire message:
/// `[u32be total_len][header][(n+1) x u32be offsets][body]`.
pub fn pack_keyvault_message(header: &[u8], sections: &[KeyVaultSection]) -> Result<Vec<u8>> {
    if sections.len() > MAX_VAULT_SECTIONS {
        return Err(IMessageError::Escrow(
            "KeyVault message exceeds maximum section count".into(),
        ));
    }
    let mut body = Vec::new();
    let mut offsets = Vec::with_capacity(sections.len() + 1);
    for section in sections {
        let off = u32::try_from(body.len())
            .map_err(|_| IMessageError::Escrow("KeyVault section offset overflow".into()))?;
        offsets.push(off);
        body.extend_from_slice(&section.encode()?);
    }
    let end_off = u32::try_from(body.len())
        .map_err(|_| IMessageError::Escrow("KeyVault body size overflow".into()))?;
    offsets.push(end_off);

    let total_len = 4usize
        .checked_add(header.len())
        .and_then(|n| n.checked_add(offsets.len() * 4))
        .and_then(|n| n.checked_add(body.len()))
        .ok_or_else(|| IMessageError::Escrow("KeyVault total length overflow".into()))?;
    let total_u32 = u32::try_from(total_len)
        .map_err(|_| IMessageError::Escrow("KeyVault message exceeds u32::MAX bytes".into()))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&total_u32.to_be_bytes());
    out.extend_from_slice(header);
    for off in offsets {
        out.extend_from_slice(&off.to_be_bytes());
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// Unpack an Apple CloudServices / CKVR KeyVault wire message with the expected
/// `header_len` and `section_count`, returning `(header, sections)`.
///
/// Tolerates trailing non-frame bytes (for example a signed certificate appended
/// after `total_len` in `reqVersion == 1` replies) while strictly validating
/// `total_len`, the offset table, and every section length against `total_len`.
pub fn unpack_keyvault_message(
    bytes: &[u8],
    header_len: usize,
    section_count: usize,
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    if section_count > MAX_VAULT_SECTIONS {
        return Err(IMessageError::Escrow(
            "KeyVault unpack exceeds maximum section count".into(),
        ));
    }
    let offsets_at = 4usize
        .checked_add(header_len)
        .ok_or_else(|| IMessageError::Escrow("KeyVault header length overflow".into()))?;
    let body_at = offsets_at
        .checked_add((section_count + 1) * 4)
        .ok_or_else(|| IMessageError::Escrow("KeyVault offset table overflow".into()))?;
    if bytes.len() < body_at {
        return Err(IMessageError::Escrow(format!(
            "KeyVault message too short ({} bytes, need at least {body_at})",
            bytes.len()
        )));
    }

    let declared_total = read_u32_be(&bytes[0..4]) as usize;
    if declared_total < body_at || declared_total > bytes.len() {
        return Err(IMessageError::Escrow(format!(
            "KeyVault declared total length {declared_total} out of bounds (min {body_at}, actual {})",
            bytes.len()
        )));
    }
    let frame = &bytes[..declared_total];
    let body_len = declared_total - body_at;

    let mut offsets = Vec::with_capacity(section_count + 1);
    for i in 0..=section_count {
        let pos = offsets_at + i * 4;
        offsets.push(read_u32_be(&frame[pos..pos + 4]) as usize);
    }
    if offsets[0] != 0 || offsets[section_count] != body_len {
        return Err(IMessageError::Escrow(format!(
            "KeyVault offset table mismatch (first={}, last={}, body_len={body_len})",
            offsets[0], offsets[section_count]
        )));
    }

    let header = frame[4..4 + header_len].to_vec();
    let mut sections = Vec::with_capacity(section_count);
    for i in 0..section_count {
        if offsets[i] > offsets[i + 1] {
            return Err(IMessageError::Escrow(format!(
                "KeyVault section {i} offsets are non-monotonic ({} > {})",
                offsets[i],
                offsets[i + 1]
            )));
        }
        let sec_start = body_at
            .checked_add(offsets[i])
            .ok_or_else(|| IMessageError::Escrow("KeyVault section offset overflow".into()))?;
        let sec_limit = body_at
            .checked_add(offsets[i + 1])
            .ok_or_else(|| IMessageError::Escrow("KeyVault section limit overflow".into()))?;
        if sec_start + 4 > sec_limit || sec_limit > frame.len() {
            return Err(IMessageError::Escrow(format!(
                "KeyVault section {i} header truncated"
            )));
        }
        let data_len = read_u32_be(&frame[sec_start..sec_start + 4]) as usize;
        let data_end = (sec_start + 4)
            .checked_add(data_len)
            .ok_or_else(|| IMessageError::Escrow("KeyVault section data length overflow".into()))?;
        if data_end > sec_limit {
            return Err(IMessageError::Escrow(format!(
                "KeyVault section {i} claims {data_len} bytes exceeding slot width {}",
                sec_limit - (sec_start + 4)
            )));
        }
        sections.push(frame[sec_start + 4..data_end].to_vec());
    }
    Ok((header, sections))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inner_and_outer_vault_frames_roundtrip() {
        let inner_hdr = InnerVaultHeader::new(20_000);
        assert_eq!(inner_hdr.tag, 160);
        assert_eq!(inner_hdr.flags, 0);
        assert_eq!(inner_hdr.pbkdf2_rounds, 20_000);
        assert_eq!(inner_hdr.max_attempts, 10);

        let inner_bytes = EscrowVaultFrame::encode_inner(
            &inner_hdr,
            &[b"dsid123456789012", b"salt", b"verifier", b"ct", b"label", b"ts"],
        )
        .unwrap();
        let (dec_inner_hdr, dec_inner_secs) = EscrowVaultFrame::decode_inner(&inner_bytes).unwrap();
        assert_eq!(dec_inner_hdr, inner_hdr);
        assert_eq!(dec_inner_secs.len(), 6);
        assert_eq!(dec_inner_secs[0], b"dsid123456789012");
        assert_eq!(dec_inner_secs[5], b"ts");

        let outer_hdr = OuterVaultHeader::new();
        assert_eq!(outer_hdr.tag, 161);
        assert_eq!(outer_hdr.version, 1);
        assert_eq!(outer_hdr.max_attempts, 10);
        let outer_bytes =
            EscrowVaultFrame::encode_outer(&outer_hdr, &[b"mac", &inner_bytes, b"oaep", b"h1", b"h2"])
                .unwrap();
        let (dec_outer_hdr, dec_outer_secs) = EscrowVaultFrame::decode_outer(&outer_bytes).unwrap();
        assert_eq!(dec_outer_hdr, outer_hdr);
        assert_eq!(dec_outer_secs.len(), 5);
        assert_eq!(dec_outer_secs[1], inner_bytes);
    }

    #[test]
    fn rejects_wrong_header_tags_and_truncated_sections() {
        let bad_inner = OuterVaultHeader::new().encode();
        assert!(EscrowVaultFrame::decode_inner(&bad_inner).is_err());

        let bad_outer = InnerVaultHeader::new(1000).encode();
        assert!(EscrowVaultFrame::decode_outer(&bad_outer).is_err());

        // Length declares 100 bytes but only 3 follow.
        let mut truncated = InnerVaultHeader::new(1000).encode().to_vec();
        truncated.extend_from_slice(&100u32.to_be_bytes());
        truncated.extend_from_slice(&[1, 2, 3]);
        assert!(EscrowVaultFrame::decode_inner(&truncated).is_err());
    }

    #[test]
    fn keyvault_offset_message_roundtrip_and_padded_footprint() {
        let mut header = vec![0u8; SRP_INIT_RESP_HEADER_LEN];
        header[0..4].copy_from_slice(&KEYVAULT_MAGIC_RECOVER_REQ.to_be_bytes());
        header[4..8].copy_from_slice(&2u32.to_be_bytes());
        header[8..24].copy_from_slice(&[0x5Au8; 16]);

        let token = b"short-tok".to_vec(); // 9 bytes -> 4 + 9 = 13 <= 20
        let m1 = vec![0xABu8; 32];
        let packed = pack_keyvault_message(
            &header,
            &[
                KeyVaultSection::with_footprint(token.clone(), RECOVER_REQ_TOKEN_FOOTPRINT),
                KeyVaultSection::new(m1.clone()),
            ],
        )
        .unwrap();

        // Total length: 4 + 24 + (2+1)*4 + 20 + (4+32) = 96 bytes
        assert_eq!(packed.len(), 96);
        assert_eq!(read_u32_be(&packed[0..4]) as usize, packed.len());
        // Offset table: [0, 20, 56]
        assert_eq!(read_u32_be(&packed[28..32]), 0);
        assert_eq!(read_u32_be(&packed[32..36]), 20);
        assert_eq!(read_u32_be(&packed[36..40]), 56);

        let (dec_hdr, dec_secs) = unpack_keyvault_message(&packed, 24, 2).unwrap();
        assert_eq!(dec_hdr, header);
        assert_eq!(dec_secs[0], token);
        assert_eq!(dec_secs[1], m1);

        // Footprint too small must be rejected.
        assert!(pack_keyvault_message(
            &header,
            &[KeyVaultSection::with_footprint(vec![1u8; 17], 20)],
        )
        .is_err());

        // Truncated total length must be rejected.
        assert!(unpack_keyvault_message(&packed[..packed.len() - 1], 24, 2).is_err());
    }
}
