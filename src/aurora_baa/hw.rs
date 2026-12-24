//! Apple Silicon hardware identity discovery from SEP DAK attestation (`oska(9, 2)`)
//! and Linux Device Tree (`/sys/firmware/devicetree/base`).
//!
//! Works across Apple Silicon Macs (M1, M2, M3, M4, M5, M6) running Linux with zero
//! hardcoded hardware identifiers.

use crate::aurora_baa::sep::{SepKeyBackend, ATTEST_GEN_COMMITTED, SYSKEY_DAK};
use crate::error::{IMessageError, Result};
use std::collections::BTreeMap;
use std::path::Path;

/// Hardware identifiers parsed from a cleartext SEP DAK (`oska(9, 2)`) DER blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SepHardwareIds {
    /// Silicon chip identifier (e.g. `0x6041`, `0x8103`, etc.) from PKA slot `[3][0..4]` BE u32.
    pub chip_id: u32,
    /// Unique chip identifier (ECID) from PKA slot `[3][12..20]` BE u64.
    pub ecid: u64,
    /// Board identifier from `meta[18]` or PKA slot `[12]` LE u32.
    pub board_id: u32,
    /// AONSecurity fuse/boot-policy bitmask from PKA slot `[8]` LE u32.
    pub aon_security: u32,
}

/// Complete device hardware information required for Apple Humbug BAA minting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceHardwareInfo {
    pub chip_id: u32,
    pub ecid: u64,
    pub board_id: u32,
    pub aon_security: u32,
    pub serial_number: String,
    pub model: String,
    pub compatible: Vec<String>,
}

impl DeviceHardwareInfo {
    /// Format the Apple `x-jmet-deviceid` UDID (`{chip_id:08X}-{ecid:016X}`).
    pub fn udid(&self) -> String {
        format!("{:08X}-{:016X}", self.chip_id, self.ecid)
    }
}

// ---------------------------------------------------------------------------
// Minimal strict ASN.1 DER parser for SEP attestation blobs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Asn1Node<'a> {
    tag_class: u8, // 0=UNIVERSAL, 1=APPLICATION, 2=CONTEXT, 3=PRIVATE
    constructed: bool,
    tag: u32,
    value: &'a [u8],
}

fn parse_der_at(buf: &[u8], pos: usize) -> Result<(Asn1Node<'_>, usize)> {
    if pos >= buf.len() {
        return Err(IMessageError::Crypto("DER: unexpected EOF reading tag".into()));
    }
    let b0 = buf[pos];
    let mut p = pos + 1;
    let tag_class = (b0 >> 6) & 0x03;
    let constructed = (b0 & 0x20) != 0;
    let mut tag = (b0 & 0x1F) as u32;
    if tag == 0x1F {
        tag = 0;
        let mut count = 0usize;
        loop {
            if p >= buf.len() {
                return Err(IMessageError::Crypto(
                    "DER: truncated high-tag-number".into(),
                ));
            }
            let b = buf[p];
            p += 1;
            count += 1;
            if count == 1 && (b & 0x7F) == 0 {
                return Err(IMessageError::Crypto(
                    "DER: non-minimal high-tag encoding".into(),
                ));
            }
            if count > 4 {
                return Err(IMessageError::Crypto("DER: ASN.1 tag too large".into()));
            }
            tag = (tag << 7) | ((b & 0x7F) as u32);
            if (b & 0x80) == 0 {
                break;
            }
        }
        if tag < 0x1F {
            return Err(IMessageError::Crypto(
                "DER: non-minimal high-tag number (< 31)".into(),
            ));
        }
    }

    if p >= buf.len() {
        return Err(IMessageError::Crypto(
            "DER: unexpected EOF reading length".into(),
        ));
    }
    let lb = buf[p];
    p += 1;
    let len = if lb < 0x80 {
        lb as usize
    } else if lb == 0x80 {
        return Err(IMessageError::Crypto(
            "DER: indefinite length not permitted".into(),
        ));
    } else {
        let num = (lb & 0x7F) as usize;
        if num == 0 || num > 4 || p + num > buf.len() {
            return Err(IMessageError::Crypto("DER: invalid length octets".into()));
        }
        if buf[p] == 0x00 {
            return Err(IMessageError::Crypto(
                "DER: non-minimal length encoding".into(),
            ));
        }
        let mut acc = 0usize;
        for &b in &buf[p..p + num] {
            acc = (acc << 8) | (b as usize);
        }
        if acc < 0x80 {
            return Err(IMessageError::Crypto(
                "DER: non-minimal long-form length".into(),
            ));
        }
        p += num;
        acc
    };

    let end = p
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("DER: length overflow".into()))?;
    if end > buf.len() {
        return Err(IMessageError::Crypto(
            "DER: element extends past buffer".into(),
        ));
    }
    Ok((
        Asn1Node {
            tag_class,
            constructed,
            tag,
            value: &buf[p..end],
        },
        end,
    ))
}

fn parse_der(buf: &[u8]) -> Result<Asn1Node<'_>> {
    let (node, end) = parse_der_at(buf, 0)?;
    if end != buf.len() {
        return Err(IMessageError::Crypto(format!(
            "DER: {} trailing byte(s)",
            buf.len() - end
        )));
    }
    Ok(node)
}

fn parse_children(node: Asn1Node<'_>) -> Result<Vec<Asn1Node<'_>>> {
    if !node.constructed {
        return Err(IMessageError::Crypto(
            "DER: cannot iterate children of primitive node".into(),
        ));
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < node.value.len() {
        let (child, next) = parse_der_at(node.value, pos)?;
        out.push(child);
        pos = next;
    }
    Ok(out)
}

fn parse_der_uint(node: Asn1Node<'_>) -> Result<u64> {
    if node.value.is_empty() {
        return Err(IMessageError::Crypto("DER: empty INTEGER".into()));
    }
    if node.value.len() > 1 {
        if node.value[0] == 0x00 && (node.value[1] & 0x80) == 0 {
            return Err(IMessageError::Crypto("DER: non-minimal INTEGER".into()));
        }
        if node.value[0] == 0xFF && (node.value[1] & 0x80) != 0 {
            return Err(IMessageError::Crypto("DER: non-minimal negative INTEGER".into()));
        }
    }
    if (node.value[0] & 0x80) != 0 {
        return Err(IMessageError::Crypto(
            "DER: expected non-negative INTEGER".into(),
        ));
    }
    let bytes = if node.value[0] == 0x00 {
        &node.value[1..]
    } else {
        node.value
    };
    if bytes.len() > 8 {
        return Err(IMessageError::Crypto("DER: INTEGER overflows u64".into()));
    }
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | (b as u64);
    }
    Ok(v)
}

fn parse_pka_slots(blob: Asn1Node<'_>) -> Result<BTreeMap<u32, &[u8]>> {
    if blob.tag_class != 0 || !blob.constructed || blob.tag != 0x10 {
        return Err(IMessageError::Crypto(
            "SEP attest blob is not an ASN.1 SEQUENCE".into(),
        ));
    }
    let ch = parse_children(blob)?;
    if ch.len() < 3 {
        return Err(IMessageError::Crypto(format!(
            "SEP attest blob too short ({} elements)",
            ch.len()
        )));
    }
    // Skip version [0], sigAlg [1], optional BIT STRING signature, optional SEQUENCE SPKI.
    let mut idx = 2;
    if idx < ch.len() && ch[idx].tag_class == 0 && ch[idx].tag == 0x03 {
        idx += 1;
    }
    if idx < ch.len() && ch[idx].tag_class == 0 && ch[idx].constructed && ch[idx].tag == 0x10 {
        idx += 1;
    }

    let mut slots = BTreeMap::new();
    for item in &ch[idx..] {
        if item.tag_class != 2 {
            return Err(IMessageError::Crypto(format!(
                "SEP attest blob has unexpected non-context tag (class={}, tag={})",
                item.tag_class, item.tag
            )));
        }
        if item.tag > 14 {
            return Err(IMessageError::Crypto(format!(
                "SEP attest blob has unknown context tag [{}]",
                item.tag
            )));
        }
        let val = if item.constructed {
            let inner = parse_children(*item)?;
            if inner.len() != 1
                || inner[0].tag_class != 0
                || inner[0].constructed
                || inner[0].tag != 0x04
            {
                return Err(IMessageError::Crypto(format!(
                    "SEP attest blob tag [{}] must wrap a primitive OCTET STRING",
                    item.tag
                )));
            }
            inner[0].value
        } else {
            item.value
        };
        if slots.insert(item.tag, val).is_some() {
            return Err(IMessageError::Crypto(format!(
                "SEP attest blob contains duplicate context tag [{}]",
                item.tag
            )));
        }
    }
    Ok(slots)
}

fn extract_meta_board_id(nodes: &[Asn1Node<'_>]) -> Result<Option<u32>> {
    for &item in nodes {
        if item.tag_class == 2 && item.tag == 18 {
            let inner = if item.constructed {
                let ch = parse_children(item)?;
                if ch.len() != 1 {
                    return Err(IMessageError::Crypto(
                        "SEP attest meta[18] boardID wrapper must have 1 element".into(),
                    ));
                }
                ch[0]
            } else {
                item
            };
            let v = if inner.tag_class == 0 && !inner.constructed && inner.tag == 0x02 {
                parse_der_uint(inner)?
            } else if !inner.value.is_empty() && inner.value.len() <= 8 {
                let mut acc = 0u64;
                for &b in inner.value {
                    acc = (acc << 8) | (b as u64);
                }
                acc
            } else {
                return Err(IMessageError::Crypto(
                    "SEP attest meta[18] boardID has invalid encoding".into(),
                ));
            };
            let board_id = u32::try_from(v).map_err(|_| {
                IMessageError::Crypto(format!("SEP attest boardID 0x{v:x} exceeds u32"))
            })?;
            return Ok(Some(board_id));
        }
    }
    Ok(None)
}

/// Parse hardware identifiers (`chip_id`, `ecid`, `board_id`, `aon_security`) from
/// a cleartext SEP DAK (`oska(9, 2)`) DER attestation response.
///
/// Supports both Header v0 (`oskBlob` + `meta[18]`) and Header v3 (`aaBlob` +
/// context params), covering all Apple Silicon generations (M1 through M6).
pub fn parse_dak_attestation_hw(der: &[u8]) -> Result<SepHardwareIds> {
    let root = parse_der(der)?;
    if root.tag_class != 0 || !root.constructed || root.tag != 0x10 {
        return Err(IMessageError::Crypto(
            "SEP attestation is not an ASN.1 SEQUENCE".into(),
        ));
    }
    let ch = parse_children(root)?;
    if ch.len() < 2 {
        return Err(IMessageError::Crypto(
            "SEP attestation SEQUENCE too short".into(),
        ));
    }

    let (hw_blob, meta_board_id) =
        if ch[0].tag_class == 0 && !ch[0].constructed && ch[0].tag == 0x02 && parse_der_uint(ch[0])? == 3 {
            // Header v3: SEQUENCE { INTEGER(3), body SEQUENCE { INTEGER(3), digest, items... } }
            let body_ch = parse_children(ch[1])?;
            if body_ch.len() < 3 {
                return Err(IMessageError::Crypto(
                    "SEP Header v3 attestation body too short".into(),
                ));
            }
            let items = &body_ch[2..];
            let mut aa_blob = None;
            let mut board_id = None;
            for &it in items {
                if it.tag_class == 2 && it.tag == 0 && it.constructed {
                    let inner = parse_children(it)?;
                    if inner.len() == 1
                        && inner[0].tag_class == 0
                        && inner[0].constructed
                        && inner[0].tag == 0x10
                    {
                        let sub = parse_children(inner[0])?;
                        if sub.len() >= 3 && sub[0].tag_class == 0 && sub[0].tag == 0x02 {
                            if aa_blob.is_some() {
                                return Err(IMessageError::Crypto(
                                    "DAK attestation Header v3 contains duplicate [0] aaBlob".into(),
                                ));
                            }
                            aa_blob = Some(sub[2]);
                            if board_id.is_none() && sub[1].constructed {
                                board_id = extract_meta_board_id(&parse_children(sub[1])?)?;
                            }
                            if board_id.is_none() && sub.len() > 3 {
                                board_id = extract_meta_board_id(&sub[3..])?;
                            }
                            continue;
                        }
                    }
                }
                if board_id.is_none() {
                    board_id = extract_meta_board_id(&[it])?;
                }
            }
            let blob = aa_blob.ok_or_else(|| {
                IMessageError::Crypto("SEP Header v3 attestation missing aaBlob".into())
            })?;
            (blob, board_id)
        } else {
            // Header v0: SEQUENCE { tbsRequest, sigAlg, signature }
            if ch.len() != 3 {
                return Err(IMessageError::Crypto(format!(
                    "SEP Header v0 attestation expected 3 elements, got {}",
                    ch.len()
                )));
            }
            let tbs_ch = parse_children(ch[0])?;
            if tbs_ch.len() < 4 {
                return Err(IMessageError::Crypto(format!(
                    "SEP Header v0 tbsRequest too short ({} elements)",
                    tbs_ch.len()
                )));
            }
            let req_ver = parse_der_uint(tbs_ch[0])?;
            if req_ver != 1 {
                return Err(IMessageError::Crypto(format!(
                    "SEP Header v0 expected tbsRequest version 1, got {req_ver}"
                )));
            }
            let mut board_id = None;
            if tbs_ch[1].constructed {
                board_id = extract_meta_board_id(&parse_children(tbs_ch[1])?)?;
            }
            if board_id.is_none() && tbs_ch.len() > 4 {
                board_id = extract_meta_board_id(&tbs_ch[4..])?;
            }
            // Authoritative hardware measurements in Header v0 are strictly in `oskBlob` (`tbs_ch[2]`).
            (tbs_ch[2], board_id)
        };

    let slots = parse_pka_slots(hw_blob)?;

    let slot3 = slots
        .get(&3)
        .ok_or_else(|| IMessageError::Crypto("SEP attestation missing PKA slot [3] (ChipID/ECID)".into()))?;
    if slot3.len() != 20 {
        return Err(IMessageError::Crypto(format!(
            "SEP attestation PKA slot [3] expected 20 bytes, got {}",
            slot3.len()
        )));
    }
    let chip_id = u32::from_be_bytes([slot3[0], slot3[1], slot3[2], slot3[3]]);
    let ecid = u64::from_be_bytes([
        slot3[12], slot3[13], slot3[14], slot3[15], slot3[16], slot3[17], slot3[18], slot3[19],
    ]);

    let slot8 = slots
        .get(&8)
        .ok_or_else(|| IMessageError::Crypto("SEP attestation missing PKA slot [8] (AONSecurity)".into()))?;
    if slot8.len() != 4 {
        return Err(IMessageError::Crypto(format!(
            "SEP attestation PKA slot [8] expected 4 bytes, got {}",
            slot8.len()
        )));
    }
    let aon_security = u32::from_le_bytes([slot8[0], slot8[1], slot8[2], slot8[3]]);

    let slot12_board_id = match slots.get(&12) {
        Some(s12) => {
            if s12.len() != 4 {
                return Err(IMessageError::Crypto(format!(
                    "SEP attestation PKA slot [12] expected 4 bytes, got {}",
                    s12.len()
                )));
            }
            Some(u32::from_le_bytes([s12[0], s12[1], s12[2], s12[3]]))
        }
        None => None,
    };

    let board_id = match (slot12_board_id, meta_board_id) {
        (Some(s), Some(m)) => {
            if s != m {
                return Err(IMessageError::Crypto(format!(
                    "SEP attestation BoardId mismatch: slot[12]=0x{s:x} != meta[18]=0x{m:x}"
                )));
            }
            s
        }
        (Some(s), None) => s,
        (None, Some(m)) => m,
        (None, None) => {
            return Err(IMessageError::Crypto(
                "SEP attestation missing BoardId (neither PKA slot [12] nor meta[18] present)"
                    .into(),
            ));
        }
    };

    Ok(SepHardwareIds {
        chip_id,
        ecid,
        board_id,
        aon_security,
    })
}

const DT_BASES: [&str; 2] = ["/sys/firmware/devicetree/base", "/proc/device-tree"];

fn read_dt_bytes_from_bases(bases: &[&Path], rel: &str) -> Option<Vec<u8>> {
    for base in bases {
        let p = base.join(rel);
        if let Ok(bytes) = std::fs::read(&p) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    None
}

fn trim_dt_string(bytes: &[u8]) -> String {
    let stripped = bytes
        .iter()
        .take_while(|&&b| b != 0)
        .copied()
        .collect::<Vec<u8>>();
    String::from_utf8_lossy(&stripped).trim().to_owned()
}

fn split_dt_string_list(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Discover full device hardware info by creating an ephemeral SEP key, running
/// DAK attestation (`oska(9, 2)`), and reading Device Tree properties.
pub fn discover_hardware(sep: &dyn SepKeyBackend) -> Result<DeviceHardwareInfo> {
    let dt_paths = [Path::new(DT_BASES[0]), Path::new(DT_BASES[1])];
    discover_hardware_with_dt(sep, &dt_paths)
}

/// Same as [`discover_hardware`], with explicit Device Tree root paths (for testing).
pub fn discover_hardware_with_dt(
    sep: &dyn SepKeyBackend,
    dt_bases: &[&Path],
) -> Result<DeviceHardwareInfo> {
    let (handle, _pub_key) = sep.create()?;
    let dak_der = sep.attest(SYSKEY_DAK, ATTEST_GEN_COMMITTED, &handle, &[], &[])?;
    let sep_ids = parse_dak_attestation_hw(&dak_der)?;

    let serial_bytes = read_dt_bytes_from_bases(dt_bases, "serial-number").ok_or_else(|| {
        IMessageError::Storage(
            "failed to read Device Tree serial-number from /sys/firmware/devicetree/base or /proc/device-tree".into(),
        )
    })?;
    let serial_number = trim_dt_string(&serial_bytes);
    if serial_number.is_empty() {
        return Err(IMessageError::Storage(
            "Device Tree serial-number is empty".into(),
        ));
    }

    let model = read_dt_bytes_from_bases(dt_bases, "model")
        .map(|b| trim_dt_string(&b))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Apple Silicon".to_owned());

    let compatible = read_dt_bytes_from_bases(dt_bases, "compatible")
        .map(|b| split_dt_string_list(&b))
        .unwrap_or_default();

    Ok(DeviceHardwareInfo {
        chip_id: sep_ids.chip_id,
        ecid: sep_ids.ecid,
        board_id: sep_ids.board_id,
        aon_security: sep_ids.aon_security,
        serial_number,
        model,
        compatible,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n < 0x100 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, (n & 0xff) as u8]
        }
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&der_len(val.len()));
        out.extend_from_slice(val);
        out
    }

    fn der_ctx_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
        assert!(tag_num < 31);
        der_tlv(0xA0 | tag_num, inner)
    }

    fn der_uint(v: u64) -> Vec<u8> {
        if v == 0 {
            return der_tlv(0x02, &[0x00]);
        }
        let be = v.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap();
        let mut bytes = Vec::new();
        if (be[first_nz] & 0x80) != 0 {
            bytes.push(0x00);
        }
        bytes.extend_from_slice(&be[first_nz..]);
        der_tlv(0x02, &bytes)
    }

    fn build_synthetic_osk_blob(
        chip_id: u32,
        ecid: u64,
        aon_security: u32,
        slot12_board_id: Option<u32>,
    ) -> Vec<u8> {
        // Synthetic PKA slot [3]: BE u32 chip_id || 8B zero || BE u64 ecid
        let mut slot3 = [0u8; 20];
        slot3[0..4].copy_from_slice(&chip_id.to_be_bytes());
        slot3[12..20].copy_from_slice(&ecid.to_be_bytes());

        let slot8 = aon_security.to_le_bytes();
        let pka_hdr = [b's', b's', b'c', b'a', 0xd8, 0x78, 0x00, 0x00];

        let mut body = Vec::new();
        body.extend_from_slice(&der_uint(2)); // blob version 2
        // sigAlg OID: 1.2.840.10045.4.3.3 (ecdsa-with-SHA384)
        body.extend_from_slice(&der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]));
        // dummy signature BIT STRING
        body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]));
        // dummy SPKI SEQUENCE
        body.extend_from_slice(&der_tlv(0x30, &[]));
        // [0] pka header
        body.extend_from_slice(&der_ctx_explicit(0, &der_tlv(0x04, &pka_hdr)));
        // [3] ChipID + ECID
        body.extend_from_slice(&der_ctx_explicit(3, &der_tlv(0x04, &slot3)));
        // [8] AONSecurity
        body.extend_from_slice(&der_ctx_explicit(8, &der_tlv(0x04, &slot8)));
        if let Some(bid) = slot12_board_id {
            body.extend_from_slice(&der_ctx_explicit(12, &der_tlv(0x04, &bid.to_le_bytes())));
        }
        der_tlv(0x30, &body)
    }

    fn build_synthetic_header_v0_dak(
        chip_id: u32,
        ecid: u64,
        aon_security: u32,
        meta_board_id: Option<u32>,
        slot12_board_id: Option<u32>,
    ) -> Vec<u8> {
        let mut meta_body = Vec::new();
        // [10] purpose = 4 (dak)
        meta_body.extend_from_slice(&der_ctx_explicit(10, &der_uint(4)));
        if let Some(bid) = meta_board_id {
            // [18] boardID
            meta_body.extend_from_slice(&der_ctx_explicit(18, &der_uint(bid as u64)));
        }
        let meta = der_tlv(0x30, &meta_body);
        let osk_blob = build_synthetic_osk_blob(chip_id, ecid, aon_security, slot12_board_id);
        let self_blob = build_synthetic_osk_blob(0xdeadbeef, 0x1111, 0x0, None);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_uint(1)); // req_ver = 1
        tbs_body.extend_from_slice(&meta);
        tbs_body.extend_from_slice(&osk_blob);
        tbs_body.extend_from_slice(&self_blob);
        let tbs = der_tlv(0x30, &tbs_body);

        let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
        let sig = der_tlv(0x03, &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);

        let mut root_body = Vec::new();
        root_body.extend_from_slice(&tbs);
        root_body.extend_from_slice(&sig_alg);
        root_body.extend_from_slice(&sig);
        der_tlv(0x30, &root_body)
    }

    fn build_synthetic_header_v3_dak(
        chip_id: u32,
        ecid: u64,
        aon_security: u32,
        board_id: u32,
    ) -> Vec<u8> {
        let aa_blob = build_synthetic_osk_blob(chip_id, ecid, aon_security, Some(board_id));
        let meta = der_tlv(0x30, &der_ctx_explicit(18, &der_uint(board_id as u64)));
        let mut sub_body = Vec::new();
        sub_body.extend_from_slice(&der_uint(1));
        sub_body.extend_from_slice(&meta);
        sub_body.extend_from_slice(&aa_blob);
        let ctx0 = der_ctx_explicit(0, &der_tlv(0x30, &sub_body));

        let mut body = Vec::new();
        body.extend_from_slice(&der_uint(3));
        body.extend_from_slice(&der_tlv(0x04, &[0xAA; 32]));
        body.extend_from_slice(&ctx0);

        let mut root = Vec::new();
        root.extend_from_slice(&der_uint(3));
        root.extend_from_slice(&der_tlv(0x30, &body));
        der_tlv(0x30, &root)
    }

    #[test]
    fn parse_header_v0_dak_extracts_all_ids() {
        // Synthetic dummy values (no real machine IDs)
        let der = build_synthetic_header_v0_dak(
            0x0000_8103,
            0x0011_2233_4455_6677,
            0x0800_002F,
            Some(0x0000_0024),
            None,
        );
        let ids = parse_dak_attestation_hw(&der).unwrap();
        assert_eq!(ids.chip_id, 0x0000_8103);
        assert_eq!(ids.ecid, 0x0011_2233_4455_6677);
        assert_eq!(ids.board_id, 0x0000_0024);
        assert_eq!(ids.aon_security, 0x0800_002F);
    }

    #[test]
    fn parse_header_v3_dak_extracts_all_ids() {
        let der = build_synthetic_header_v3_dak(
            0x0000_6000,
            0x00AA_BBCC_DDEE_FF01,
            0x0800_002F,
            0x0000_0010,
        );
        let ids = parse_dak_attestation_hw(&der).unwrap();
        assert_eq!(ids.chip_id, 0x0000_6000);
        assert_eq!(ids.ecid, 0x00AA_BBCC_DDEE_FF01);
        assert_eq!(ids.board_id, 0x0000_0010);
        assert_eq!(ids.aon_security, 0x0800_002F);
    }

    #[test]
    fn parse_dak_rejects_mismatched_board_ids() {
        let der = build_synthetic_header_v0_dak(
            0x0000_8103,
            0x0011_2233_4455_6677,
            0x0800_002F,
            Some(0x24),
            Some(0x25),
        );
        assert!(parse_dak_attestation_hw(&der).is_err());
    }

    #[test]
    fn udid_formats_uppercase_hex_padded() {
        let hw = DeviceHardwareInfo {
            chip_id: 0x0000_8103,
            ecid: 0x0001_0203_0405_0607,
            board_id: 0x24,
            aon_security: 0x0800_002F,
            serial_number: "TESTSERIAL00".into(),
            model: "Synthetic Apple Silicon".into(),
            compatible: vec!["apple,synthetic".into()],
        };
        assert_eq!(hw.udid(), "00008103-0001020304050607");
    }
}
