//! Classical Apple `MessageProtection` NGM-EC (`E = "pair-ec"`) encryption (`src/ngm_ec.rs`).
//!
//! Implements classical elliptic-curve NGM sealing and opening for devices that
//! support NGM (`pair-ec`) without PQ3/Tetra:
//!
//! 1. Generate a fresh ephemeral P-256 keypair `(eph_sk, eph_pub)` normalized to
//!    Apple's `y <= p - y` compact convention.
//! 2. Compute `dh = ECDH-P256(eph_sk, peer_prekey_pub)` (32 bytes).
//! 3. Derive `(aes_key, aes_iv)` via HKDF-SHA256 and encrypt the serialized
//!    `NGMPBInnerMessage` (`{ message=1, counter=2, kt_gossip_data=3 }`) with
//!    AES-256-CTR.
//! 4. Sign `dh || peer_prekey_pub || eph_pub || peer_device_pub || ciphertext`
//!    with our long-term P-256 device key (`ECDSA-P256-SHA256`, raw 64-byte `r || s`).
//! 5. Wrap in `NGMPBOuterMessage { encrypted_payload=1, ephemeral_pub=2, signature=3 }`.
//!
//! On receive, signature verification runs **before** decryption so tampered
//! ciphertexts never reach AES-CTR or protobuf parsing.

use crate::error::{IMessageError, Result};
use crate::messages::p256;
use crate::ngm::NgmIdentity;
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

/// HKDF info label for NGM-EC AES-256-CTR key/IV derivation.
const NGM_EC_KDF_INFO: &[u8] = b"com.apple.MessageProtection.NGM.EC.AES256CTR";

/// Plaintext payload carried inside `NGMPBInnerMessage`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NgmInnerMessage {
    /// Inner iMessage payload bytes (usually gzipped bplist, or raw bplist when XML present).
    pub message: Vec<u8>,
    /// Per-sender-device monotonic counter for replay protection.
    pub counter: u32,
    /// Optional Key Transparency gossip payload (field 3).
    pub kt_gossip_data: Option<Vec<u8>>,
}

impl NgmInnerMessage {
    /// Serialize into `NGMPBInnerMessage` protobuf wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.message.len() + 16);
        write_proto_bytes(&mut out, 1, &self.message);
        write_proto_varint_field(&mut out, 2, u64::from(self.counter));
        if let Some(gossip) = &self.kt_gossip_data {
            write_proto_bytes(&mut out, 3, gossip);
        }
        out
    }

    /// Parse `NGMPBInnerMessage` from protobuf wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let mut message = None;
        let mut counter = 0u32;
        let mut kt_gossip_data = None;
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            let field = tag >> 3;
            let wire = (tag & 7) as u8;
            match (field, wire) {
                (1, 2) => message = Some(read_bytes(data, &mut pos)?.to_vec()),
                (2, 0) => {
                    let v = read_varint(data, &mut pos)?;
                    counter = u32::try_from(v)
                        .map_err(|_| IMessageError::Crypto("NGM inner counter overflow".into()))?;
                }
                (3, 2) => kt_gossip_data = Some(read_bytes(data, &mut pos)?.to_vec()),
                _ => skip_wire(data, &mut pos, wire)?,
            }
        }
        let message = message
            .ok_or_else(|| IMessageError::Crypto("NGMPBInnerMessage missing message".into()))?;
        Ok(Self {
            message,
            counter,
            kt_gossip_data,
        })
    }
}

/// Wire container `NGMPBOuterMessage` (`E = "pair-ec"` or `E = "pair-tetra"`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NgmOuterMessage {
    /// Field 1: AES-256-CTR ciphertext of `NGMPBInnerMessage`.
    pub encrypted_payload: Vec<u8>,
    /// Field 2: Sender's 32-byte compact ephemeral P-256 public key.
    pub ephemeral_public_key: Vec<u8>,
    /// Field 3: 64-byte raw `r || s` ECDSA-P256-SHA256 signature.
    pub signature: Vec<u8>,
    /// Field 4: Optional PQ3/Tetra `TetraPB_TetraMessage` payload.
    pub tetra_message: Option<Vec<u8>>,
}

impl NgmOuterMessage {
    /// Serialize into `NGMPBOuterMessage` protobuf wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.encrypted_payload.len()
                + self.ephemeral_public_key.len()
                + self.signature.len()
                + 16,
        );
        if !self.encrypted_payload.is_empty() {
            write_proto_bytes(&mut out, 1, &self.encrypted_payload);
        }
        if !self.ephemeral_public_key.is_empty() {
            write_proto_bytes(&mut out, 2, &self.ephemeral_public_key);
        }
        if !self.signature.is_empty() {
            write_proto_bytes(&mut out, 3, &self.signature);
        }
        if let Some(tetra) = &self.tetra_message {
            write_proto_bytes(&mut out, 4, tetra);
        }
        out
    }

    /// Decode `NGMPBOuterMessage` from protobuf wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let mut msg = Self::default();
        while pos < data.len() {
            let tag = read_varint(data, &mut pos)?;
            let field = tag >> 3;
            let wire = (tag & 7) as u8;
            match (field, wire) {
                (1, 2) => msg.encrypted_payload = read_bytes(data, &mut pos)?.to_vec(),
                (2, 2) => msg.ephemeral_public_key = read_bytes(data, &mut pos)?.to_vec(),
                (3, 2) => msg.signature = read_bytes(data, &mut pos)?.to_vec(),
                (4, 2) => msg.tetra_message = Some(read_bytes(data, &mut pos)?.to_vec()),
                _ => skip_wire(data, &mut pos, wire)?,
            }
        }
        Ok(msg)
    }
}

/// Sliding 64-entry replay-protection window for incoming classical NGM-EC counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecvCounterWindow {
    initialized: bool,
    max_seen: u32,
    bitmap: u64,
}

impl RecvCounterWindow {
    /// Create an empty counter window.
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `counter` is fresh and mark it seen. Rejects duplicates
    /// and counters that fall behind the 64-entry sliding window.
    pub fn check_and_accept(&mut self, counter: u32) -> Result<()> {
        if !self.initialized {
            self.initialized = true;
            self.max_seen = counter;
            self.bitmap = 1;
            return Ok(());
        }
        if counter > self.max_seen {
            let shift = counter - self.max_seen;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_seen = counter;
            Ok(())
        } else {
            let diff = self.max_seen - counter;
            if diff >= 64 {
                return Err(IMessageError::Crypto(format!(
                    "NGM-EC counter {counter} below replay window (max={})",
                    self.max_seen
                )));
            }
            let mask = 1u64 << diff;
            if self.bitmap & mask != 0 {
                return Err(IMessageError::Crypto(format!(
                    "replayed NGM-EC counter {counter}"
                )));
            }
            self.bitmap |= mask;
            Ok(())
        }
    }
}

/// Derive `(aes_key_32b, aes_iv_16b)` from the 32-byte P-256 ECDH shared secret
/// using HKDF-SHA256 bound to `(ephemeral_pub, recipient_prekey_pub)`.
fn derive_ec_key_and_iv(
    dh: &[u8; 32],
    eph_pub: &[u8; 32],
    recipient_prekey_pub: &[u8; 32],
) -> ([u8; 32], [u8; 16]) {
    // HKDF-Extract(salt = eph_pub || recipient_prekey_pub, IKM = dh)
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pub);
    salt[32..].copy_from_slice(recipient_prekey_pub);
    let mut ext = <HmacSha256 as Mac>::new_from_slice(&salt).expect("hmac key");
    ext.update(dh);
    let mut prk: [u8; 32] = ext.finalize().into_bytes().into();

    // HKDF-Expand(PRK, info = NGM_EC_KDF_INFO, L = 48)
    let mut t1_mac = <HmacSha256 as Mac>::new_from_slice(&prk).expect("hmac key");
    t1_mac.update(NGM_EC_KDF_INFO);
    t1_mac.update(&[1u8]);
    let mut t1: [u8; 32] = t1_mac.finalize().into_bytes().into();

    let mut t2_mac = <HmacSha256 as Mac>::new_from_slice(&prk).expect("hmac key");
    t2_mac.update(&t1);
    t2_mac.update(NGM_EC_KDF_INFO);
    t2_mac.update(&[2u8]);
    let mut t2: [u8; 32] = t2_mac.finalize().into_bytes().into();

    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&t1);
    iv.copy_from_slice(&t2[..16]);

    prk.zeroize();
    t1.zeroize();
    t2.zeroize();
    (key, iv)
}

/// Build Apple's `NGMMessageSignatureFormatter` signed byte buffer:
/// `dh || recipient_prekey_pub || ephemeral_pub || recipient_device_pub || ciphertext`.
pub fn format_signature_blob(
    dh: &[u8; 32],
    recipient_prekey_pub: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_device_pub: &[u8; 32],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + ciphertext.len());
    out.extend_from_slice(dh);
    out.extend_from_slice(recipient_prekey_pub);
    out.extend_from_slice(ephemeral_pub);
    out.extend_from_slice(recipient_device_pub);
    out.extend_from_slice(ciphertext);
    out
}

/// AES-256-CTR keystream XOR (16-byte big-endian incrementing counter).
fn aes256_ctr_xor(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = aes::Aes256::new(GenericArray::from_slice(key));
    let mut out = Vec::with_capacity(data.len());
    let mut counter = u128::from_be_bytes(*iv);
    for chunk in data.chunks(16) {
        let mut block = GenericArray::clone_from_slice(&counter.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// Seal `plaintext` for a peer device using classical NGM-EC (`E = "pair-ec"`),
/// returning serialized `NGMPBOuterMessage` bytes.
pub fn seal_ec(
    our_identity: &NgmIdentity,
    peer_device_pub: &[u8; 32],
    peer_prekey_pub: &[u8; 32],
    plaintext: &[u8],
    counter: u32,
) -> Result<Vec<u8>> {
    seal_ec_with_gossip(
        our_identity,
        peer_device_pub,
        peer_prekey_pub,
        plaintext,
        counter,
        None,
    )
}

/// Seal `plaintext` with optional Key Transparency gossip bytes using classical
/// NGM-EC (`E = "pair-ec"`), returning serialized `NGMPBOuterMessage` bytes.
pub fn seal_ec_with_gossip(
    our_identity: &NgmIdentity,
    peer_device_pub: &[u8; 32],
    peer_prekey_pub: &[u8; 32],
    plaintext: &[u8],
    counter: u32,
    kt_gossip_data: Option<Vec<u8>>,
) -> Result<Vec<u8>> {
    let raw_eph = p256::random_scalar();
    let (mut eph_sk, eph_pub) = NgmIdentity::normalize_scalar(&raw_eph)?;

    let mut dh = p256::ecdh(&eph_sk, peer_prekey_pub)?;
    eph_sk.zeroize();

    let inner = NgmInnerMessage {
        message: plaintext.to_vec(),
        counter,
        kt_gossip_data,
    };
    let mut inner_bytes = inner.encode();
    let (mut aes_key, mut aes_iv) = derive_ec_key_and_iv(&dh, &eph_pub, peer_prekey_pub);
    let ct = aes256_ctr_xor(&aes_key, &aes_iv, &inner_bytes);
    inner_bytes.zeroize();
    aes_key.zeroize();
    aes_iv.zeroize();

    let mut sig_blob = format_signature_blob(&dh, peer_prekey_pub, &eph_pub, peer_device_pub, &ct);
    dh.zeroize();

    let digest: [u8; 32] = Sha256::digest(&sig_blob).into();
    sig_blob.zeroize();
    let sig = p256::ecdsa_sign_raw(our_identity.device_scalar(), &digest)?;

    let outer = NgmOuterMessage {
        encrypted_payload: ct,
        ephemeral_public_key: eph_pub.to_vec(),
        signature: sig.to_vec(),
        tetra_message: None,
    };
    Ok(outer.encode())
}

/// Verify and decrypt an incoming classical NGM-EC (`E = "pair-ec"`)
/// `NGMPBOuterMessage` blob.
///
/// The ECDSA-P256-SHA256 signature over
/// `dh || our_prekey_pub || eph_pub || our_device_pub || ct` is verified
/// against `sender_device_pub` before decryption runs.
pub fn open_ec(
    our_identity: &NgmIdentity,
    sender_device_pub: &[u8; 32],
    outer_bytes: &[u8],
) -> Result<NgmInnerMessage> {
    let outer = NgmOuterMessage::decode(outer_bytes)?;
    let eph_pub: [u8; 32] = outer
        .ephemeral_public_key
        .as_slice()
        .try_into()
        .map_err(|_| IMessageError::Crypto("NGM-EC ephemeral key must be 32 bytes".into()))?;
    let sig: [u8; 64] = outer
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| IMessageError::Crypto("NGM-EC signature must be 64 bytes".into()))?;

    let mut dh = p256::ecdh(our_identity.prekey_scalar(), &eph_pub)?;
    let our_prekey = our_identity.prekey_public_compact();
    let our_device = our_identity.device_public_compact();

    let mut sig_blob = format_signature_blob(
        &dh,
        &our_prekey,
        &eph_pub,
        &our_device,
        &outer.encrypted_payload,
    );
    let digest: [u8; 32] = Sha256::digest(&sig_blob).into();
    sig_blob.zeroize();

    let valid = p256::ecdsa_verify_raw(sender_device_pub, &digest, &sig)?;
    if !valid {
        dh.zeroize();
        return Err(IMessageError::Crypto(
            "NGM-EC signature verification failed".into(),
        ));
    }

    let (mut aes_key, mut aes_iv) = derive_ec_key_and_iv(&dh, &eph_pub, &our_prekey);
    dh.zeroize();
    let mut pt = aes256_ctr_xor(&aes_key, &aes_iv, &outer.encrypted_payload);
    aes_key.zeroize();
    aes_iv.zeroize();

    let inner = NgmInnerMessage::decode(&pt);
    pt.zeroize();
    inner
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return;
        }
    }
}

fn write_proto_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    write_varint(out, u64::from(field << 3));
    write_varint(out, value);
}

fn write_proto_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    write_varint(out, u64::from((field << 3) | 2));
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut out = 0u64;
    for i in 0..10 {
        let b = *data
            .get(*pos)
            .ok_or_else(|| IMessageError::Crypto("NGM-EC protobuf truncated varint".into()))?;
        *pos += 1;
        if i == 9 && b > 1 {
            return Err(IMessageError::Crypto(
                "NGM-EC protobuf varint overflow".into(),
            ));
        }
        out |= u64::from(b & 0x7f) << (i * 7);
        if b & 0x80 == 0 {
            return Ok(out);
        }
    }
    Err(IMessageError::Crypto(
        "NGM-EC protobuf varint overflow".into(),
    ))
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = usize::try_from(read_varint(data, pos)?)
        .map_err(|_| IMessageError::Crypto("NGM-EC protobuf length overflow".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("NGM-EC protobuf length overflow".into()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| IMessageError::Crypto("NGM-EC protobuf truncated bytes".into()))?;
    *pos = end;
    Ok(slice)
}

fn skip_wire(data: &[u8], pos: &mut usize, wire: u8) -> Result<()> {
    match wire {
        0 => {
            read_varint(data, pos)?;
        }
        1 => {
            let end = pos
                .checked_add(8)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| IMessageError::Crypto("NGM-EC truncated fixed64".into()))?;
            *pos = end;
        }
        2 => {
            read_bytes(data, pos)?;
        }
        5 => {
            let end = pos
                .checked_add(4)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| IMessageError::Crypto("NGM-EC truncated fixed32".into()))?;
            *pos = end;
        }
        _ => {
            return Err(IMessageError::Crypto(format!(
                "NGM-EC unsupported wire type {wire}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ngm_ec_seal_open_roundtrip_and_tamper_rejection() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let mallory = NgmIdentity::generate().unwrap();

        let sealed = seal_ec_with_gossip(
            &alice,
            &bob.device_public_compact(),
            &bob.prekey_public_compact(),
            b"classical ngm-ec payload",
            42,
            Some(b"kt-gossip".to_vec()),
        )
        .unwrap();

        let opened = open_ec(&bob, &alice.device_public_compact(), &sealed).unwrap();
        assert_eq!(opened.message, b"classical ngm-ec payload");
        assert_eq!(opened.counter, 42);
        assert_eq!(opened.kt_gossip_data.as_deref(), Some(&b"kt-gossip"[..]));

        // Wrong sender device public key fails signature verification.
        assert!(open_ec(&bob, &mallory.device_public_compact(), &sealed).is_err());

        // Wrong recipient fails ECDH + signature verification.
        assert!(open_ec(&mallory, &alice.device_public_compact(), &sealed).is_err());

        // Tampering with ciphertext fails signature check before decryption.
        let mut outer = NgmOuterMessage::decode(&sealed).unwrap();
        outer.encrypted_payload[0] ^= 0xff;
        assert!(open_ec(&bob, &alice.device_public_compact(), &outer.encode()).is_err());
    }

    #[test]
    fn recv_counter_window_allows_out_of_order_and_blocks_replays() {
        let mut win = RecvCounterWindow::new();
        win.check_and_accept(10).unwrap();
        win.check_and_accept(12).unwrap();
        win.check_and_accept(11).unwrap();
        // Replays must fail.
        assert!(win.check_and_accept(10).is_err());
        assert!(win.check_and_accept(11).is_err());
        assert!(win.check_and_accept(12).is_err());
        // Advancing past 64 evicts old counters.
        win.check_and_accept(100).unwrap();
        assert!(win.check_and_accept(35).is_err());
        win.check_and_accept(37).unwrap();
    }
}
