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
}
