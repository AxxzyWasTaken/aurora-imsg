//! Group Sender-Key Cryptography (`IDSGroupEncryptionKeyMaterial` /
//! `IDSGroupEncryptionKeyManager`, `src/sender_key.rs`).
//!
//! # Purpose
//!
//! Implements scalable symmetric-ratchet group encryption modeled on macOS
//! 26.5.2 `IDSFoundation` (`IDSGroupEncryptionKeyMaterial` and
//! `IDSGroupEncryptionKeyManager`):
//!
//! - Each sender in a group generates a `SenderKeyMaterial` (`keyIndex` UUID,
//!   32-byte `keyMaterial` chain key, 16-byte `keySalt`, `generationCounter`,
//!   `ratchetIndex`, `groupID`, `participantID`) and distributes it once to
//!   every group member's devices over their pairwise PQ3/Tetra (or NGM)
//!   channels, tracking delivery in `sent_to_devices`.
//! - Subsequent group messages encrypt **once** with AES-256-GCM under a
//!   forward-secret HKDF-SHA256 ratcheted message key and authenticate the
//!   sender via ECDSA P-256 over `(group_id, key_index, generation_counter,
//!   ratchet_index, ciphertext)`.
//! - Membership changes (`on_membership_changed`) rotate the local sender key,
//!   increment `generation_counter`, clear `sent_to_devices`, and invalidate
//!   removed members so removed participants cannot decrypt future messages.

use crate::error::{IMessageError, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum out-of-order ratchet steps cached per sender key (DoS guard).
const MAX_SKIPPED_STEPS: u32 = 256;

/// Group sender-key material matching macOS 26.5.2
/// `IDSGroupEncryptionKeyMaterial.dictionaryRepresentation` (`createdAt`,
/// `generationCounter`, `groupID`, `isGeneratedLocally`, `keyIndex`,
/// `keyMaterial`, `keySalt`, `participantID`, `smkil`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SenderKeyMaterial {
    /// 16-byte UUID identifying this sender-key generation (`keyIndex`).
    pub key_index: [u8; 16],
    /// Group identifier (`groupID`).
    pub group_id: String,
    /// Sender participant identifier (`participantID`).
    pub participant_id: u64,
    /// Monotonic generation counter incremented on rekey (`generationCounter`).
    pub generation_counter: u32,
    /// Current symmetric ratchet index (`ratchetIndex`).
    pub ratchet_index: u32,
    /// 32-byte chain key (`keyMaterial`).
    pub key_material: [u8; 32],
    /// 16-byte HKDF salt (`keySalt`).
    pub key_salt: [u8; 16],
    /// Creation timestamp in Unix seconds (`createdAt`).
    pub created_at_s: u64,
    /// Short key index length (`smkil`).
    pub short_key_index_len: u8,
    /// Whether generated locally (`isGeneratedLocally`).
    pub is_generated_locally: bool,
    /// Sender's 65-byte uncompressed P-256 ECDSA verification key (binds sender auth).
    pub sender_signing_pub: Vec<u8>,
}

impl std::fmt::Debug for SenderKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderKeyMaterial")
            .field("key_index", &crate::messages::uuid_string(&self.key_index))
            .field("group_id", &self.group_id)
            .field("participant_id", &self.participant_id)
            .field("generation_counter", &self.generation_counter)
            .field("ratchet_index", &self.ratchet_index)
            .field("key_material", &"<redacted>")
            .finish()
    }
}

impl SenderKeyMaterial {
    /// Generate fresh random sender-key material for `(group_id, participant_id)`.
    pub fn generate(
        group_id: impl Into<String>,
        participant_id: u64,
        generation_counter: u32,
        sender_signing_pub: Vec<u8>,
    ) -> Self {
        let mut key_index = [0u8; 16];
        let mut key_material = [0u8; 32];
        let mut key_salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut key_index);
        key_index[6] = (key_index[6] & 0x0f) | 0x40;
        key_index[8] = (key_index[8] & 0x3f) | 0x80;
        rand::rngs::OsRng.fill_bytes(&mut key_material);
        rand::rngs::OsRng.fill_bytes(&mut key_salt);
        let created_at_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            key_index,
            group_id: group_id.into(),
            participant_id,
            generation_counter,
            ratchet_index: 0,
            key_material,
            key_salt,
            created_at_s,
            short_key_index_len: 0,
            is_generated_locally: true,
            sender_signing_pub,
        }
    }

    /// Serialize to a binary plist matching `IDSGroupEncryptionKeyMaterial.dictionaryRepresentation`.
    pub fn to_bplist(&self) -> Vec<u8> {
        use crate::messages::BValue;
        let uuid_str = crate::messages::uuid_string(&self.key_index);
        let mut entries = vec![
            ("keyIndex".into(), BValue::str(&uuid_str)),
            ("groupID".into(), BValue::str(&self.group_id)),
            ("participantID".into(), BValue::UInt(self.participant_id)),
            (
                "generationCounter".into(),
                BValue::UInt(self.generation_counter as u64),
            ),
            ("ratchetIndex".into(), BValue::UInt(self.ratchet_index as u64)),
            ("keyMaterial".into(), BValue::data(&self.key_material)),
            ("keySalt".into(), BValue::data(&self.key_salt)),
            ("createdAt".into(), BValue::UInt(self.created_at_s)),
            (
                "smkil".into(),
                BValue::UInt(self.short_key_index_len as u64),
            ),
            (
                "isGeneratedLocally".into(),
                BValue::Bool(self.is_generated_locally),
            ),
        ];
        if !self.sender_signing_pub.is_empty() {
            entries.push(("signingPub".into(), BValue::data(&self.sender_signing_pub)));
        }
        crate::messages::write_bplist(&BValue::Dict(entries))
    }

    /// Deserialize from a binary plist (`IDSGroupEncryptionKeyMaterial`).
    pub fn from_bplist(bytes: &[u8]) -> Result<Self> {
        let v: plist::Value = plist::from_bytes(bytes)
            .map_err(|e| IMessageError::Plist(format!("sender key bplist: {e}")))?;
        let d = v
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("sender key bplist not a dict".into()))?;
        let key_index_str = d
            .get("keyIndex")
            .and_then(plist::Value::as_string)
            .ok_or_else(|| IMessageError::Plist("sender key missing keyIndex".into()))?;
        let key_index = parse_uuid_16(key_index_str)?;
        let km = d
            .get("keyMaterial")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| IMessageError::Plist("sender key missing keyMaterial".into()))?;
        let key_material: [u8; 32] = km
            .try_into()
            .map_err(|_| IMessageError::Plist("sender key keyMaterial not 32 bytes".into()))?;
        let ks = d
            .get("keySalt")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| IMessageError::Plist("sender key missing keySalt".into()))?;
        let key_salt: [u8; 16] = ks
            .try_into()
            .map_err(|_| IMessageError::Plist("sender key keySalt not 16 bytes".into()))?;
        Ok(Self {
            key_index,
            group_id: d
                .get("groupID")
                .and_then(plist::Value::as_string)
                .ok_or_else(|| IMessageError::Plist("sender key missing groupID".into()))?
                .to_owned(),
            participant_id: d
                .get("participantID")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0),
            generation_counter: d
                .get("generationCounter")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0) as u32,
            ratchet_index: d
                .get("ratchetIndex")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0) as u32,
            key_material,
            key_salt,
            created_at_s: d
                .get("createdAt")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0),
            short_key_index_len: d
                .get("smkil")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0) as u8,
            is_generated_locally: d
                .get("isGeneratedLocally")
                .and_then(plist::Value::as_boolean)
                .unwrap_or(false),
            sender_signing_pub: d
                .get("signingPub")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        })
    }
}

fn parse_uuid_16(s: &str) -> Result<[u8; 16]> {
    let hex_str: String = s.chars().filter(|c| *c != '-').collect();
    let bytes = hex::decode(&hex_str)
        .map_err(|e| IMessageError::Plist(format!("sender key uuid {s}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| IMessageError::Plist(format!("sender key uuid {s} not 16 bytes")))
}

/// Derive `(next_chain_key, aes256_key, nonce12)` for one symmetric ratchet step.
fn ratchet_step(chain_key: &[u8; 32], salt: &[u8; 16], index: u32) -> ([u8; 32], [u8; 32], [u8; 12]) {
    let mut info = Vec::with_capacity(28);
    info.extend_from_slice(b"IDSGroupSenderKeyStep");
    info.extend_from_slice(&index.to_be_bytes());
    let okm = crate::pcs::hkdf_sha256(Some(salt), chain_key, &info, 76);
    let mut next_chain = [0u8; 32];
    let mut msg_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    next_chain.copy_from_slice(&okm[0..32]);
    msg_key.copy_from_slice(&okm[32..64]);
    nonce.copy_from_slice(&okm[64..76]);
    (next_chain, msg_key, nonce)
}

/// Encrypted group payload sealed under a sender key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupCiphertext {
    pub group_id: String,
    pub key_index: [u8; 16],
    pub generation_counter: u32,
    pub ratchet_index: u32,
    pub ciphertext: Vec<u8>,
    /// ECDSA P-256 ASN.1 signature over `aad || ciphertext` (if signed).
    pub signature: Vec<u8>,
}

impl GroupCiphertext {
    fn aad(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.group_id.len() + 28);
        out.extend_from_slice(b"IDSGroupSKv1|");
        out.extend_from_slice(self.group_id.as_bytes());
        out.extend_from_slice(&self.key_index);
        out.extend_from_slice(&self.generation_counter.to_be_bytes());
        out.extend_from_slice(&self.ratchet_index.to_be_bytes());
        out
    }

    pub fn to_bplist(&self) -> Vec<u8> {
        use crate::messages::BValue;
        crate::messages::write_bplist(&BValue::Dict(vec![
            ("gid".into(), BValue::str(&self.group_id)),
            ("ki".into(), BValue::data(&self.key_index)),
            ("gc".into(), BValue::UInt(self.generation_counter as u64)),
            ("ri".into(), BValue::UInt(self.ratchet_index as u64)),
            ("ct".into(), BValue::data(&self.ciphertext)),
            ("sig".into(), BValue::data(&self.signature)),
        ]))
    }

    pub fn from_bplist(bytes: &[u8]) -> Result<Self> {
        let v: plist::Value = plist::from_bytes(bytes)
            .map_err(|e| IMessageError::Plist(format!("group ciphertext bplist: {e}")))?;
        let d = v
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("group ciphertext not a dict".into()))?;
        let ki = d
            .get("ki")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| IMessageError::Plist("group ciphertext missing ki".into()))?;
        let key_index: [u8; 16] = ki
            .try_into()
            .map_err(|_| IMessageError::Plist("group ciphertext ki not 16B".into()))?;
        Ok(Self {
            group_id: d
                .get("gid")
                .and_then(plist::Value::as_string)
                .ok_or_else(|| IMessageError::Plist("group ciphertext missing gid".into()))?
                .to_owned(),
            key_index,
            generation_counter: d
                .get("gc")
                .and_then(plist::Value::as_unsigned_integer)
                .ok_or_else(|| IMessageError::Plist("group ciphertext missing gc".into()))?
                as u32,
            ratchet_index: d
                .get("ri")
                .and_then(plist::Value::as_unsigned_integer)
                .ok_or_else(|| IMessageError::Plist("group ciphertext missing ri".into()))?
                as u32,
            ciphertext: d
                .get("ct")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| IMessageError::Plist("group ciphertext missing ct".into()))?,
            signature: d
                .get("sig")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        })
    }
}

struct SenderKeySlot {
    material: SenderKeyMaterial,
    /// Skipped `(aes_key, nonce)` pairs for out-of-order group messages.
    skipped: BTreeMap<u32, ([u8; 32], [u8; 12])>,
    /// Push tokens of peer devices that already received this sender key.
    sent_to: BTreeSet<Vec<u8>>,
}

/// Manages per-group outbound and inbound sender keys, mirroring
/// `IDSGroupEncryptionKeyManager`.
#[derive(Default)]
pub struct GroupSenderKeyManager {
    /// Our active outbound sender key per `group_id`.
    outbound: HashMap<String, SenderKeySlot>,
    /// Received peer sender keys indexed by `(group_id, key_index)`.
    inbound: HashMap<(String, [u8; 16]), SenderKeySlot>,
}

impl GroupSenderKeyManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ensure we have an active outbound sender key for `group_id` and return
    /// a clone suitable for distribution to peers that haven't received it yet.
    pub fn ensure_outbound_key(
        &mut self,
        group_id: &str,
        participant_id: u64,
        sender_signing_pub: &[u8],
    ) -> SenderKeyMaterial {
        let slot = self
            .outbound
            .entry(group_id.to_owned())
            .or_insert_with(|| SenderKeySlot {
                material: SenderKeyMaterial::generate(
                    group_id,
                    participant_id,
                    0,
                    sender_signing_pub.to_vec(),
                ),
                skipped: BTreeMap::new(),
                sent_to: BTreeSet::new(),
            });
        slot.material.clone()
    }

    /// Return the subset of `device_tokens` that have not yet received our
    /// current outbound sender key for `group_id`.
    pub fn pending_distribution_devices(
        &self,
        group_id: &str,
        device_tokens: &[Vec<u8>],
    ) -> Vec<Vec<u8>> {
        let Some(slot) = self.outbound.get(group_id) else {
            return device_tokens.to_vec();
        };
        device_tokens
            .iter()
            .filter(|tok| !slot.sent_to.contains(*tok))
            .cloned()
            .collect()
    }

    /// Record that `device_token` has received our current outbound sender key.
    pub fn mark_sent_to_device(&mut self, group_id: &str, device_token: Vec<u8>) {
        if let Some(slot) = self.outbound.get_mut(group_id) {
            slot.sent_to.insert(device_token);
        }
    }

    /// Rotate our outbound sender key for `group_id` (e.g. when a member leaves
    /// or is removed), bumping `generation_counter` and clearing `sent_to` so
    /// all remaining members receive the new forward-secret key.
    pub fn on_membership_changed(
        &mut self,
        group_id: &str,
        participant_id: u64,
        sender_signing_pub: &[u8],
    ) -> SenderKeyMaterial {
        let next_gen = self
            .outbound
            .get(group_id)
            .map(|s| s.material.generation_counter.saturating_add(1))
            .unwrap_or(1);
        let fresh = SenderKeyMaterial::generate(
            group_id,
            participant_id,
            next_gen,
            sender_signing_pub.to_vec(),
        );
        self.outbound.insert(
            group_id.to_owned(),
            SenderKeySlot {
                material: fresh.clone(),
                skipped: BTreeMap::new(),
                sent_to: BTreeSet::new(),
            },
        );
        fresh
    }

    /// Register a peer's received `SenderKeyMaterial` (`recvKeyMaterial:`).
    pub fn recv_key_material(&mut self, mut material: SenderKeyMaterial) {
        material.is_generated_locally = false;
        let key = (material.group_id.clone(), material.key_index);
        self.inbound.insert(
            key,
            SenderKeySlot {
                material,
                skipped: BTreeMap::new(),
                sent_to: BTreeSet::new(),
            },
        );
    }

    /// Invalidate specific sender keys (`invalidateKeyMaterialByKeyIndexes:`).
    pub fn invalidate_key_indexes(&mut self, group_id: &str, indexes: &[[u8; 16]]) {
        for idx in indexes {
            self.inbound.remove(&(group_id.to_owned(), *idx));
        }
    }

    /// Purge inbound sender keys older than `max_age_s` (`purgeOldKeyMaterial`).
    pub fn purge_old_keys(&mut self, now_s: u64, max_age_s: u64) {
        self.inbound
            .retain(|_, slot| now_s.saturating_sub(slot.material.created_at_s) <= max_age_s);
    }

    /// Encrypt and optionally ECDSA-sign a group message using our current
    /// outbound sender key for `group_id`, ratcheting the chain key forward.
    pub fn seal_group_message(
        &mut self,
        group_id: &str,
        plaintext: &[u8],
        signing_key: Option<&ring::signature::EcdsaKeyPair>,
    ) -> Result<GroupCiphertext> {
        let slot = self.outbound.get_mut(group_id).ok_or_else(|| {
            IMessageError::Crypto(format!("no outbound sender key for group {group_id}"))
        })?;
        let index = slot.material.ratchet_index;
        let (next_chain, msg_key, nonce_bytes) =
            ratchet_step(&slot.material.key_material, &slot.material.key_salt, index);
        slot.material.key_material = next_chain;
        slot.material.ratchet_index = index.checked_add(1).ok_or_else(|| {
            IMessageError::Crypto("sender key ratchet index overflow; rotate key".into())
        })?;

        let mut out = GroupCiphertext {
            group_id: group_id.to_owned(),
            key_index: slot.material.key_index,
            generation_counter: slot.material.generation_counter,
            ratchet_index: index,
            ciphertext: Vec::new(),
            signature: Vec::new(),
        };
        let aad = out.aad();
        let cipher = Aes256Gcm::new_from_slice(&msg_key)
            .map_err(|e| IMessageError::Crypto(format!("sender key cipher: {e}")))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| IMessageError::Crypto("sender key AES-GCM encrypt failed".into()))?;
        out.ciphertext = ct;

        if let Some(kp) = signing_key {
            let mut to_sign = aad;
            to_sign.extend_from_slice(&out.ciphertext);
            let rng = ring::rand::SystemRandom::new();
            let sig = kp
                .sign(&rng, &to_sign)
                .map_err(|_| IMessageError::Crypto("sender key ECDSA sign failed".into()))?;
            out.signature = sig.as_ref().to_vec();
        }
        Ok(out)
    }

    /// Verify sender signature (when `sender_signing_pub` is present) and decrypt
    /// an incoming `GroupCiphertext`, supporting bounded out-of-order delivery
    /// and rejecting replays.
    pub fn open_group_message(&mut self, msg: &GroupCiphertext) -> Result<Vec<u8>> {
        let slot = self
            .inbound
            .get_mut(&(msg.group_id.clone(), msg.key_index))
            .ok_or_else(|| {
                IMessageError::Crypto("unknown sender key index for group message".into())
            })?;
        if msg.generation_counter != slot.material.generation_counter {
            return Err(IMessageError::Crypto(format!(
                "sender key generation mismatch: got {} want {}",
                msg.generation_counter, slot.material.generation_counter
            )));
        }
        let aad = msg.aad();
        if !slot.material.sender_signing_pub.is_empty() {
            if msg.signature.is_empty() {
                return Err(IMessageError::Crypto(
                    "missing sender signature on group message".into(),
                ));
            }
            let mut signed = aad.clone();
            signed.extend_from_slice(&msg.ciphertext);
            let verifier = ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_ASN1,
                &slot.material.sender_signing_pub,
            );
            verifier
                .verify(&signed, &msg.signature)
                .map_err(|_| IMessageError::Crypto("invalid sender signature on group message".into()))?;
        }

        let (msg_key, nonce_bytes) = if let Some(pair) = slot.skipped.remove(&msg.ratchet_index) {
            pair
        } else if msg.ratchet_index < slot.material.ratchet_index {
            return Err(IMessageError::Crypto(format!(
                "replayed or expired sender-key ratchet index {}",
                msg.ratchet_index
            )));
        } else {
            let skip = msg.ratchet_index - slot.material.ratchet_index;
            if skip > MAX_SKIPPED_STEPS {
                return Err(IMessageError::Crypto(format!(
                    "sender-key ratchet gap {skip} exceeds max {MAX_SKIPPED_STEPS}"
                )));
            }
            while slot.material.ratchet_index < msg.ratchet_index {
                let idx = slot.material.ratchet_index;
                let (next_chain, mk, nv) =
                    ratchet_step(&slot.material.key_material, &slot.material.key_salt, idx);
                slot.material.key_material = next_chain;
                slot.material.ratchet_index = idx + 1;
                slot.skipped.insert(idx, (mk, nv));
            }
            let idx = slot.material.ratchet_index;
            let (next_chain, mk, nv) =
                ratchet_step(&slot.material.key_material, &slot.material.key_salt, idx);
            slot.material.key_material = next_chain;
            slot.material.ratchet_index = idx + 1;
            (mk, nv)
        };

        let cipher = Aes256Gcm::new_from_slice(&msg_key)
            .map_err(|e| IMessageError::Crypto(format!("sender key cipher: {e}")))?;
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &msg.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| IMessageError::Crypto("sender key AES-GCM decrypt failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    #[test]
    fn group_sender_key_ratchet_out_of_order_replay_and_rekey() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let alice_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let alice_pub = alice_kp.public_key().as_ref().to_vec();

        let mut alice = GroupSenderKeyManager::new();
        let mut bob = GroupSenderKeyManager::new();
        let mut charlie = GroupSenderKeyManager::new();

        let sk_v0 = alice.ensure_outbound_key("GRP-ALPHA", 1, &alice_pub);
        // Wire bplist round-trip matches IDSGroupEncryptionKeyMaterial.
        let sk_wire = sk_v0.to_bplist();
        let sk_decoded = SenderKeyMaterial::from_bplist(&sk_wire).unwrap();
        assert_eq!(sk_decoded.group_id, "GRP-ALPHA");
        assert_eq!(sk_decoded.key_index, sk_v0.key_index);

        bob.recv_key_material(sk_decoded.clone());
        charlie.recv_key_material(sk_decoded);

        let m0 = alice.seal_group_message("GRP-ALPHA", b"msg 0", Some(&alice_kp)).unwrap();
        let m1 = alice.seal_group_message("GRP-ALPHA", b"msg 1", Some(&alice_kp)).unwrap();
        let m2 = alice.seal_group_message("GRP-ALPHA", b"msg 2", Some(&alice_kp)).unwrap();

        // Wire ciphertext round-trip
        let m2_wire = m2.to_bplist();
        let m2_dec = GroupCiphertext::from_bplist(&m2_wire).unwrap();
        assert_eq!(m2_dec, m2);

        // Out-of-order delivery (m2 -> m0 -> m1) succeeds; replay of m0 fails!
        assert_eq!(bob.open_group_message(&m2_dec).unwrap(), b"msg 2");
        assert_eq!(bob.open_group_message(&m0).unwrap(), b"msg 0");
        assert_eq!(bob.open_group_message(&m1).unwrap(), b"msg 1");
        assert!(bob.open_group_message(&m0).is_err());

        // Charlie leaves the group -> Alice rotates sender key & distributes only to Bob.
        let sk_v1 = alice.on_membership_changed("GRP-ALPHA", 1, &alice_pub);
        assert_eq!(sk_v1.generation_counter, 1);
        bob.recv_key_material(sk_v1);

        let secret = alice.seal_group_message("GRP-ALPHA", b"post-removal", Some(&alice_kp)).unwrap();
        assert_eq!(bob.open_group_message(&secret).unwrap(), b"post-removal");
        assert!(charlie.open_group_message(&secret).is_err());
    }
}
