//! Tetra/PQ3 session integration: prekey parsing, initiation messages,
//! persistent session state, and `tetra` envelope selection.
//!
//! The cryptographic primitives live in `tetra.rs`. This module does not
//! claim genuine-peer parity; that requires a controlled Apple peer.

use crate::error::{IMessageError, Result};
use crate::ngm::NgmIdentity;
use crate::tetra::{
    receiver_init, registration_hash, seal_inner, open_inner,
    SymmetricChain, TetraInitiation, TetraPrekeyBundle,
    TetraWireMessage,
};
use base64::Engine;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TetraConversationIds {
    pub sender_uri: Vec<u8>,
    pub sender_push_token: Vec<u8>,
    pub sender_id_pub: Vec<u8>,
    pub receiver_uri: Vec<u8>,
    pub receiver_push_token: Vec<u8>,
    pub receiver_id_pub: Vec<u8>,
}

fn encode_party_info(uri: &[u8], push_token: &[u8], id_pub: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + uri.len() + push_token.len() + id_pub.len());
    out.extend_from_slice(&(uri.len() as u32).to_be_bytes());
    out.extend_from_slice(uri);
    out.extend_from_slice(&(push_token.len() as u32).to_be_bytes());
    out.extend_from_slice(push_token);
    out.extend_from_slice(id_pub);
    out
}

impl TetraConversationIds {
    /// Apple `TetraAPI.conversationInfo` for `sender -> receiver`:
    /// `party(sender) || party(receiver)`, where each party is
    /// `be32(|uri|) || uri || be32(|push_token|) || push_token || signing_pub_compact32`.
    pub fn conversation_dst(&self) -> Vec<u8> {
        let mut dst = encode_party_info(
            &self.sender_uri,
            &self.sender_push_token,
            &self.sender_id_pub,
        );
        dst.extend_from_slice(&encode_party_info(
            &self.receiver_uri,
            &self.receiver_push_token,
            &self.receiver_id_pub,
        ));
        dst
    }

    /// Apple `TetraAPI.conversationInfo` for the reverse (`receiver -> sender`) direction.
    pub fn reverse_conversation_dst(&self) -> Vec<u8> {
        let mut dst = encode_party_info(
            &self.receiver_uri,
            &self.receiver_push_token,
            &self.receiver_id_pub,
        );
        dst.extend_from_slice(&encode_party_info(
            &self.sender_uri,
            &self.sender_push_token,
            &self.sender_id_pub,
        ));
        dst
    }

    /// Construct the Apple `deriveRootAndChainKeyAsSender` / `AsReceiver`
    /// session-start DST: `conversation_dst || "TetraStart-" || receiver_ecdh32 ||
    /// sender_ephemeral32 || be32(|encap|) || encap || be32(|kyber1024|) || kyber1024`.
    pub fn session_start_dst_for(
        &self,
        receiver_ecdh_pub: &[u8],
        initiation: &TetraInitiation,
    ) -> Vec<u8> {
        crate::tetra::build_init_dst(
            &self.conversation_dst(),
            receiver_ecdh_pub,
            &initiation.ephemeral_pub,
            &initiation.kem_encap,
            &initiation.kem_pre,
        )
    }

    /// Backwards-compatible helper returning `conversation_dst()`.
    pub fn session_start_dst(&self, _initiation: &TetraInitiation) -> Vec<u8> {
        self.conversation_dst()
    }
}

fn crypto_err(message: impl Into<String>) -> IMessageError {
    IMessageError::Crypto(format!("Tetra session: {}", message.into()))
}

fn verify_raw_p256(public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<bool> {
    if signature.len() != 64 || public_key.len() != 32 {
        return Ok(false);
    }
    let digest: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256 length");
    let point = crate::messages::p256::decompress_x(&num_bigint::BigUint::from_bytes_be(public_key))
        .ok_or_else(|| crypto_err("invalid signing key"))?;
    let r = num_bigint::BigUint::from_bytes_be(&signature[..32]);
    let s = num_bigint::BigUint::from_bytes_be(&signature[32..]);
    Ok(crate::messages::p256::verify_sha256(&point, &digest, &r, &s))
}

impl TetraPrekeyBundle {
    /// True when a client-data prekey blob advertises the PQ3 extension
    /// (protobuf field 4). Classical NGM devices carry the same
    /// `public-message-ngm-device-prekey-data-key` with fields 1-3 only.
    pub fn prekey_data_is_tetra(data: &[u8]) -> bool {
        let mut fields = ProtoReader::new(data);
        loop {
            match fields.next_key() {
                Ok(Some((4, 2))) => return true,
                Ok(Some((_, wire))) => {
                    if fields.skip(wire).is_err() {
                        return false;
                    }
                }
                Ok(None) => return false,
                Err(_) => return false,
            }
        }
    }

    /// Parse and verify a PQ3 `PreKeyData` blob against its NGM device key,
    /// accepting supported Tetra protocol versions (13..=15) when `version` is `None`.
    pub fn parse_prekey_data(data: &[u8], device_public: &[u8]) -> Result<Self> {
        Self::parse_prekey_data_with_version(data, device_public, None)
    }

    /// Parse and verify a PQ3 `PreKeyData` blob against its NGM device key and
    /// an optional explicit `tetraVersion` (e.g. from `NGMPBPublicDeviceIdentity`).
    pub fn parse_prekey_data_with_version(
        data: &[u8],
        device_public: &[u8],
        expected_version: Option<u32>,
    ) -> Result<Self> {
        let mut fields = ProtoReader::new(data);
        let mut key = None;
        let mut signature = None;
        let mut timestamp = None;
        let mut kem_pre = None;
        let mut prekey_sig = None;
        while let Some((field, wire)) = fields.next_key()? {
            match (field, wire) {
                (1, 2) => key = Some(fields.bytes()?),
                (2, 2) => signature = Some(fields.bytes()?),
                (3, 1) => timestamp = Some(fields.u64le()?),
                (4, 2) => {
                    let nested_bytes = fields.bytes()?;
                    let mut nested = ProtoReader::new(&nested_bytes);
                    while let Some((nested_field, nested_wire)) = nested.next_key()? {
                        match (nested_field, nested_wire) {
                            (1, 2) => kem_pre = Some(nested.bytes()?),
                            (2, 2) => prekey_sig = Some(nested.bytes()?),
                            _ => nested.skip(nested_wire)?,
                        }
                    }
                }
                _ => fields.skip(wire)?,
            }
        }
        let ecdh_pre: [u8; 32] = key
            .ok_or_else(|| crypto_err("missing ECDH prekey"))?
            .try_into()
            .map_err(|_| crypto_err("ECDH prekey must be 32 bytes"))?;
        let signature = signature.ok_or_else(|| crypto_err("missing classical signature"))?;
        let timestamp = timestamp.ok_or_else(|| crypto_err("missing prekey timestamp"))?;
        let kem_pre = kem_pre.ok_or_else(|| crypto_err("missing ML-KEM prekey"))?;
        let prekey_sig = prekey_sig.ok_or_else(|| crypto_err("missing Tetra registration signature"))?;

        let mut classical = Vec::from(b"NGMPrekeySignature".as_slice());
        classical.extend_from_slice(&ecdh_pre);
        classical.extend_from_slice(&timestamp.to_le_bytes());
        if !verify_raw_p256(device_public, &classical, &signature)? {
            return Err(crypto_err("classical prekey signature rejected"));
        }
        let versions: &[u32] = match expected_version {
            Some(v) => std::slice::from_ref(match v {
                13 => &13,
                14 => &14,
                15 => &15,
                _ => return Err(crypto_err(format!("unsupported Tetra version {v}"))),
            }),
            None => &[13, 15, 14],
        };
        let mut verified_version = None;
        for &ver in versions {
            let mut tetra = Vec::from(b"com.apple.Tetra.Registration".as_slice());
            tetra.extend_from_slice(&kem_pre);
            tetra.extend_from_slice(&ecdh_pre);
            tetra.extend_from_slice(&timestamp.to_le_bytes());
            tetra.extend_from_slice(&ver.to_le_bytes());
            if verify_raw_p256(device_public, &tetra, &prekey_sig)? {
                verified_version = Some(ver);
                break;
            }
        }
        let tetra_version = verified_version
            .ok_or_else(|| crypto_err("Tetra registration signature rejected"))?;
        Ok(Self {
            id_pub: device_public.to_vec(),
            ecdh_pre,
            kem_pre,
            prekey_sig,
            tetra_version,
        })
    }
}

#[derive(Clone, Debug)]
pub struct TetraFullDeviceIdentity {
    pub signing_key: Vec<u8>,
    pub prekeys: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct TetraInitiationMessage {
    pub registered_key_bundle: TetraFullDeviceIdentity,
    pub tetra_message: TetraWireMessage,
}

#[derive(Clone, Debug)]
pub enum TetraOutgoing {
    Initiation(TetraInitiationMessage),
    Message(TetraWireMessage),
}

impl TetraOutgoing {
    pub fn wire(&self) -> &TetraWireMessage {
        match self {
            Self::Initiation(initiation) => &initiation.tetra_message,
            Self::Message(wire) => wire,
        }
    }

    /// Encode in Apple's native `NGMPBOuterMessage` wire format:
    /// `{ tetraMessage(4) = TetraWireMessage }`.
    pub fn encode_outer(&self) -> Vec<u8> {
        self.wire().encode_outer()
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Initiation(initiation) => {
                let mut bundle = Vec::new();
                proto_bytes(&mut bundle, 1, &initiation.registered_key_bundle.signing_key);
                for prekey in &initiation.registered_key_bundle.prekeys {
                    proto_bytes(&mut bundle, 2, prekey);
                }
                let mut out = Vec::new();
                proto_bytes(&mut out, 1, &bundle);
                proto_bytes(&mut out, 2, &initiation.tetra_message.encode());
                out
            }
            Self::Message(message) => message.encode(),
        }
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = ProtoReader::new(data);
        let mut bundle = None;
        let mut message = None;
        let mut has_message_version = false;
        let mut outer_tetra = None;
        while let Some((field, wire)) = reader.next_key()? {
            match (field, wire) {
                (1, 0) => {
                    has_message_version = true;
                    reader.skip(wire)?;
                }
                (1, 2) => bundle = Some(reader.bytes()?),
                (2, 2) => message = Some(reader.bytes()?),
                (4, 2) => outer_tetra = Some(reader.bytes()?),
                _ => reader.skip(wire)?,
            }
        }
        if !has_message_version {
            if let (Some(bundle), Some(message)) = (bundle, message) {
                let mut reader = ProtoReader::new(&bundle);
                let mut signing_key = None;
                let mut prekeys = Vec::new();
                while let Some((field, wire)) = reader.next_key()? {
                    match (field, wire) {
                        (1, 2) => signing_key = Some(reader.bytes()?),
                        (2, 2) => prekeys.push(reader.bytes()?),
                        _ => reader.skip(wire)?,
                    }
                }
                return Ok(Self::Initiation(TetraInitiationMessage {
                    registered_key_bundle: TetraFullDeviceIdentity {
                        signing_key: signing_key.ok_or_else(|| crypto_err("initiation missing signing key"))?,
                        prekeys,
                    },
                    tetra_message: TetraWireMessage::decode(&message)?,
                }));
            }
            if let Some(inner) = outer_tetra {
                if inner.len() > 32 {
                    return Ok(Self::Message(TetraWireMessage::decode(&inner)?));
                }
            }
        }
        Ok(Self::Message(TetraWireMessage::decode(data)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TetraRole {
    Sender,
    Receiver,
}

#[derive(Clone)]
pub struct TetraSessionState {
    pub role: TetraRole,
    /// Conversation DST for the session's initial direction (`party(initiator) || party(responder)`).
    pub conversation_dst: Vec<u8>,
    /// Conversation DST when WE send (`party(us) || party(peer)`).
    send_conversation_dst: Vec<u8>,
    /// Conversation DST when WE receive (`party(peer) || party(us)`).
    recv_conversation_dst: Vec<u8>,
    pub peer_id_pub: Vec<u8>,
    /// The peer's current P-256 DH public key (ratchet generation).
    pub peer_ecdh_public: Vec<u8>,
    /// The peer's published KEM-768 public key for our next ratchet, if any.
    pub peer_kem_public: Option<Vec<u8>>,
    /// Root of the current DH ratchet generation (updated on every ratchet
    /// in either direction).
    root_key: Vec<u8>,
    /// Our current DH secret and its public key (replaced on every ratchet
    /// we initiate).
    my_ecdh_secret: [u8; 32],
    my_ecdh_public: Vec<u8>,
    /// Our KEM-768 keypair published for the peer's next ratchet.
    my_kem768_dk: Option<Vec<u8>>,
    my_kem768_public: Option<Vec<u8>>,
    /// The previously published KEM-768 private key, retained after a
    /// rotation until an incoming encapsulation proves the peer has moved
    /// to the new key. Without it, in-flight encapsulations to the old
    /// key become undecryptable.
    prev_kem768_dk: Option<Vec<u8>>,
    /// Set when the KEM refresh window has passed; consumed by the next
    /// receive-driven ratchet. The DH ratchet is strictly receive-driven
    /// (Signal discipline): a proactive send-side ratchet can cross with
    /// the peer's own ratchet and fork the root chain permanently.
    refresh_pending: bool,
    /// Our pre-ratchet DH secret and ratchet root, retained until an
    /// incoming ratchet resolves against the CURRENT pair. Crossed
    /// ratchets (both sides rotate before seeing the other's message)
    /// derive from the peer's view of our previous state; without the
    /// retained pair those messages desync permanently.
    prev_ecdh_secret: Option<[u8; 32]>,
    prev_root: Option<Vec<u8>>,
    /// Our encapsulation in the current send generation (empty if the peer
    /// has not published a KEM key yet).
    cur_kem_encap: Option<Vec<u8>>,
    /// Directional symmetric chains. Sender role starts with a live send
    /// chain (from the initiation); receiver role with a live recv chain.
    send_chain: Option<SymmetricChain>,
    recv_chain: Option<SymmetricChain>,
    /// Chain-local index of the next outgoing message (resets on ratchet).
    send_index: u64,
    /// Pending first-message initiation material (sender role only),
    /// retained across the entire initial send epoch until the peer
    /// acknowledges our current generation or we ratchet.
    initiation: Option<TetraInitiation>,
    pub kem_counter: u32,
    pub last_rekey: Option<std::time::SystemTime>,
    /// The previous receive generation (peer DH public + its chain),
    /// retained so messages delayed across a peer ratchet still open
    /// instead of forcing a backward re-derivation that would poison the
    /// current root.
    prev_generation: Option<PrevGeneration>,
}

/// One retired receive generation kept for delayed messages.
#[derive(Clone)]
struct PrevGeneration {
    peer_ecdh_public: Vec<u8>,
    recv_chain: SymmetricChain,
}

impl zeroize::Zeroize for TetraSessionState {
    fn zeroize(&mut self) {
        self.root_key.zeroize();
        self.my_ecdh_secret.zeroize();
        if let Some(dk) = &mut self.my_kem768_dk {
            dk.zeroize();
        }
        if let Some(dk) = &mut self.prev_kem768_dk {
            dk.zeroize();
        }
        if let Some(secret) = &mut self.prev_ecdh_secret {
            secret.zeroize();
        }
        if let Some(root) = &mut self.prev_root {
            root.zeroize();
        }
        if let Some(prev) = &mut self.prev_generation {
            prev.recv_chain.zeroize();
        }
    }
}

impl Drop for TetraSessionState {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

impl TetraSessionState {
    /// The prekey hash this session was initiated with (sender role), or
    /// None for receiver-role sessions created from an incoming initiation.
    pub fn prekey_hash(&self) -> Option<&[u8]> {
        self.initiation.as_ref().map(|i| i.prekey_hash.as_slice())
    }

    /// True when this session was created by us from an IDS prekey bundle.
    /// Only then does the stored routing hash describe the *peer's* prekey
    /// (receiver sessions store the hash of our own used prekey instead),
    /// so only sender sessions may be rotated on a bundle-hash mismatch.
    pub fn is_sender_initiated(&self) -> bool {
        self.role == TetraRole::Sender
    }

    /// Initiator side: fresh ephemeral ECDH + ML-KEM-1024 encapsulation to
    /// the peer's registered prekey, plus a KEM-768 keypair we publish so
    /// the peer can ratchet back to us.
    pub fn from_sender(_identity: &NgmIdentity, peer: &TetraPrekeyBundle, ids: &TetraConversationIds) -> Result<Self> {
        use ml_kem::{kem::Encapsulate, EncodedSizeUser, KemCore};
        let mut eph_d = [0u8; 32];
        loop {
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut eph_d);
            let d = num_bigint::BigUint::from_bytes_be(&eph_d);
            if d > num_bigint::BigUint::from(0u32) && d < crate::p256::order() {
                break;
            }
        }
        let ephemeral_pub = crate::tetra::compact_public(&eph_d);
        let ek_arr = ml_kem::array::Array::try_from(&peer.kem_pre[..])
            .map_err(|e| crypto_err(format!("kem prekey length: {e:?}")))?;
        let ek = ml_kem::kem::EncapsulationKey::<ml_kem::MlKem1024Params>::from_bytes(&ek_arr);
        let (kem_encap, kem_ss) = ek
            .encapsulate(&mut rand::rngs::OsRng)
            .map_err(|e| crypto_err(format!("encapsulate: {e:?}")))?;
        let ecdh_ss = crate::tetra::ecdh(&eph_d, &peer.ecdh_pre)?;
        let prekey_hash = registration_hash(&peer.ecdh_pre, &peer.kem_pre, &peer.prekey_sig)?;
        let send_conversation_dst = ids.conversation_dst();
        let recv_conversation_dst = ids.reverse_conversation_dst();
        let init_dst = crate::tetra::build_init_dst(
            &send_conversation_dst,
            &peer.ecdh_pre,
            &ephemeral_pub,
            &kem_encap[..],
            &peer.kem_pre,
        );
        let (root_key, chain_key) = crate::tetra::derive_root_chain(&[0u8; 32], &ecdh_ss, &kem_ss[..], &init_dst);
        let session = crate::tetra::session_from_root(root_key.clone(), chain_key);
        let initiation = TetraInitiation {
            ephemeral_pub: ephemeral_pub.clone(),
            kem_encap: kem_encap[..].to_vec(),
            kem_pre: peer.kem_pre.clone(),
            prekey_hash,
            msg_key_ind: session.msg_key_ind.clone(),
            dst: init_dst,
        };
        // KEM-768 keypair published for the peer's first ratchet back.
        let (kem768_dk, kem768_ek) = ml_kem::MlKem768::generate(&mut rand::rngs::OsRng);
        Ok(Self {
            role: TetraRole::Sender,
            conversation_dst: send_conversation_dst.clone(),
            send_conversation_dst,
            recv_conversation_dst,
            peer_id_pub: peer.id_pub.clone(),
            peer_ecdh_public: peer.ecdh_pre.to_vec(),
            peer_kem_public: None,
            root_key,
            my_ecdh_secret: eph_d,
            my_ecdh_public: ephemeral_pub,
            my_kem768_dk: Some(kem768_dk.as_bytes().to_vec()),
            my_kem768_public: Some(kem768_ek.as_bytes().to_vec()),
            cur_kem_encap: Some(initiation.kem_encap.clone()),
            send_chain: Some(SymmetricChain::new(session.chain_key.clone())),
            recv_chain: None,
            send_index: 0,
            initiation: Some(initiation),
            refresh_pending: false,
            prev_kem768_dk: None,
            prev_ecdh_secret: None,
            prev_root: None,
            kem_counter: 0,
            last_rekey: Some(std::time::SystemTime::now()),
            prev_generation: None,
        })
    }

    /// Answerer side from a raw Apple `TetraWireMessage` (unwrapped from `NGMPBOuterMessage`
    /// field 4) and the directional `TetraConversationIds` (`sender = peer, receiver = us`).
    pub fn from_receiver_wire(
        identity: &NgmIdentity,
        wire: &TetraWireMessage,
        ids: &TetraConversationIds,
        peer_id_pub: &[u8],
    ) -> Result<Self> {
        let peer_eph = wire
            .ecdh_public_key
            .as_deref()
            .ok_or_else(|| crypto_err("initiation missing ephemeral key"))?;
        let kem_encap = wire
            .kem_encap
            .as_deref()
            .ok_or_else(|| crypto_err("initiation missing KEM encapsulation"))?;
        const MLKEM1024_CT_LEN: usize = 1568;
        if kem_encap.len() != MLKEM1024_CT_LEN {
            return Err(IMessageError::Tetra(format!(
                "initiation kem_encap length {} != {MLKEM1024_CT_LEN} (not an ML-KEM-1024 initiation)",
                kem_encap.len()
            )));
        }
        let recv_conversation_dst = ids.conversation_dst();
        let send_conversation_dst = ids.reverse_conversation_dst();
        let init_dst = crate::tetra::build_init_dst(
            &recv_conversation_dst,
            &identity.prekey_public_compact(),
            peer_eph,
            kem_encap,
            identity.kyber_public(),
        );
        let session = receiver_init(
            identity.kyber_dk(),
            identity.prekey_scalar(),
            peer_eph,
            kem_encap,
            &init_dst,
        )?;
        Ok(Self {
            role: TetraRole::Receiver,
            conversation_dst: recv_conversation_dst.clone(),
            send_conversation_dst,
            recv_conversation_dst,
            peer_id_pub: peer_id_pub.to_vec(),
            peer_ecdh_public: peer_eph.to_vec(),
            peer_kem_public: wire.kem_public_key.clone(),
            root_key: session.root_key.clone(),
            my_ecdh_secret: *identity.prekey_scalar(),
            my_ecdh_public: identity.prekey_public_compact().to_vec(),
            my_kem768_dk: None,
            my_kem768_public: None,
            cur_kem_encap: None,
            send_chain: None,
            recv_chain: Some(SymmetricChain::new(session.chain_key.clone())),
            send_index: 0,
            initiation: None,
            refresh_pending: false,
            prev_kem768_dk: None,
            prev_ecdh_secret: None,
            prev_root: None,
            kem_counter: 0,
            last_rekey: Some(std::time::SystemTime::now()),
            prev_generation: None,
        })
    }

    /// Answerer side: receive chain from the initiation; our send chain is
    /// created by the first ratchet we initiate (first reply).
    pub fn from_receiver(identity: &NgmIdentity, initiation: &TetraInitiationMessage, conversation_dst: &[u8], peer_id_pub: &[u8]) -> Result<Self> {
        let peer_eph = initiation
            .tetra_message
            .ecdh_public_key
            .as_deref()
            .ok_or_else(|| crypto_err("initiation missing ephemeral key"))?;
        let kem_encap = initiation
            .tetra_message
            .kem_encap
            .as_deref()
            .ok_or_else(|| crypto_err("initiation missing KEM encapsulation"))?;
        let init_dst = crate::tetra::build_init_dst(
            conversation_dst,
            &identity.prekey_public_compact(),
            peer_eph,
            kem_encap,
            identity.kyber_public(),
        );
        let session = receiver_init(
            identity.kyber_dk(),
            identity.prekey_scalar(),
            peer_eph,
            kem_encap,
            &init_dst,
        )?;
        Ok(Self {
            role: TetraRole::Receiver,
            conversation_dst: conversation_dst.to_vec(),
            send_conversation_dst: conversation_dst.to_vec(),
            recv_conversation_dst: conversation_dst.to_vec(),
            peer_id_pub: peer_id_pub.to_vec(),
            peer_ecdh_public: peer_eph.to_vec(),
            peer_kem_public: initiation.tetra_message.kem_public_key.clone(),
            root_key: session.root_key.clone(),
            my_ecdh_secret: *identity.prekey_scalar(),
            my_ecdh_public: identity.prekey_public_compact().to_vec(),
            my_kem768_dk: None,
            my_kem768_public: None,
            cur_kem_encap: None,
            send_chain: None,
            recv_chain: Some(SymmetricChain::new(session.chain_key.clone())),
            send_index: 0,
            initiation: None,
            refresh_pending: false,
            prev_kem768_dk: None,
            prev_ecdh_secret: None,
            prev_root: None,
            kem_counter: 0,
            last_rekey: Some(std::time::SystemTime::now()),
            prev_generation: None,
        })
    }

    /// Initiate a new send generation: fresh DH secret, optional KEM
    /// encapsulation to the peer's published key, new root and send chain.
    fn ratchet_as_sender(&mut self, now: std::time::SystemTime, rotate_kem: bool) -> Result<()> {
        let generate_kem = self.my_kem768_dk.is_none() || rotate_kem;
        let material = crate::tetra::dh_ratchet_sender(
            &self.root_key,
            &self.peer_ecdh_public,
            self.peer_kem_public.as_deref(),
            &self.send_conversation_dst,
            generate_kem,
        )?;
        self.prev_root = Some(std::mem::replace(
            &mut self.root_key,
            material.session.root_key.clone(),
        ));
        self.prev_ecdh_secret = Some(std::mem::replace(
            &mut self.my_ecdh_secret,
            material.ecdh_secret,
        ));
        self.send_chain = Some(SymmetricChain::new(material.session.chain_key.clone()));
        self.send_index = 0;
        self.my_ecdh_public = material.public.ecdh_public_key.clone();
        self.cur_kem_encap = material.public.kem_encap.clone();
        self.initiation = None;
        if generate_kem {
            // Keep the retired key decapsulatable until the peer proves it
            // has seen the new one (an encapsulation that opens with the
            // new key). Dropping it here would strand in-flight messages.
            self.prev_kem768_dk = self.my_kem768_dk.take();
            self.my_kem768_dk = material.kem_dk.clone();
            self.my_kem768_public = material.public.kem_public_key.clone();
        }
        self.last_rekey = Some(now);
        self.kem_counter = 0;
        Ok(())
    }

    pub fn seal_message(&mut self, identity: &NgmIdentity, plaintext: &[u8]) -> Result<TetraOutgoing> {
        self.seal_message_with_aad(identity, plaintext, &[])
    }

    pub fn seal_message_with_aad(
        &mut self,
        identity: &NgmIdentity,
        plaintext: &[u8],
        authenticated_data: &[u8],
    ) -> Result<TetraOutgoing> {
        self.seal_message_with_aad_and_gossip(identity, plaintext, authenticated_data, None)
    }

    /// Encrypt and sign a PQ3/Tetra message, optionally embedding a
    /// [`crate::kt::KtGossipData`] blob in `TetraInnerMessage.kt_gossip_data`.
    pub fn seal_message_with_aad_and_gossip(
        &mut self,
        identity: &NgmIdentity,
        plaintext: &[u8],
        authenticated_data: &[u8],
        kt_gossip_data: Option<Vec<u8>>,
    ) -> Result<TetraOutgoing> {
        let now = std::time::SystemTime::now();
        let refresh = crate::tetra::should_refresh_kem(self.kem_counter, self.last_rekey, now);
        if self.send_chain.is_none() {
            let rotate_kem = std::mem::replace(&mut self.refresh_pending, false) || refresh;
            self.ratchet_as_sender(now, rotate_kem)?;
        } else if refresh {
            self.refresh_pending = true;
        }
        let chain = self.send_chain.as_mut().expect("send chain");
        let index = self.send_index;
        let message_key = chain.message_key(index, true)?;
        let inner = crate::tetra::TetraInnerMessage {
            plaintext: Some(plaintext.to_vec()),
            kt_gossip_data,
        };
        let ciphertext = seal_inner(&inner, &message_key);
        let indicator = crate::tetra::message_key_indicator(&message_key);
        let index32 = u32::try_from(index).map_err(|_| crypto_err("send index overflow"))?;
        let mut wire = TetraWireMessage {
            message_version: Some(13),
            ciphertext: Some(ciphertext),
            signature: None,
            ecdh_public_key: Some(self.my_ecdh_public.clone()),
            kem_public_key: self.my_kem768_public.clone(),
            kem_encap: if self.initiation.is_some() {
                self.initiation.as_ref().map(|i| i.kem_encap.clone())
            } else {
                self.cur_kem_encap.clone()
            },
            message_index: Some(index32),
            used_registered_keys: self
                .initiation
                .as_ref()
                .map(|i| i.prekey_hash.clone()),
            message_key_indicator: Some(indicator),
            message_counter: None,
        };
        wire.sign(identity, authenticated_data)?;
        self.send_index += 1;
        crate::tetra::increment_kem_counter(&mut self.kem_counter);
        if self.initiation.is_some() && index == 0 {
            let bundle = identity.build_prekey_data()?;
            Ok(TetraOutgoing::Initiation(TetraInitiationMessage {
                registered_key_bundle: TetraFullDeviceIdentity {
                    signing_key: identity.device_public_compact().to_vec(),
                    prekeys: vec![bundle],
                },
                tetra_message: wire,
            }))
        } else {
            Ok(TetraOutgoing::Message(wire))
        }
    }

    pub fn open_message(&mut self, outgoing: &TetraOutgoing) -> Result<Vec<u8>> {
        self.open_message_with_aad(outgoing, &[])
    }

    pub fn open_message_with_aad(
        &mut self,
        outgoing: &TetraOutgoing,
        authenticated_data: &[u8],
    ) -> Result<Vec<u8>> {
        let wire = outgoing.wire();
        if !wire.verify_signature(&self.peer_id_pub, authenticated_data)? {
            return Err(crypto_err("message signature rejected"));
        }
        if let Some(version) = wire.message_version {
            if !(13..=15).contains(&version) {
                return Err(crypto_err(format!("unsupported tetraVersion {version}")));
            }
        }
        let peer_pub = wire
            .ecdh_public_key
            .clone()
            .ok_or_else(|| crypto_err("missing peer DH public key"))?;

        // Pick the receive chain for this message's generation BEFORE any
        // state mutation. An unknown new public key is a genuine peer
        // ratchet (the signature is already verified), but a replayed
        // old-generation key must open against the retained previous
        // generation and must never overwrite the live root.
        let use_prev = peer_pub != self.peer_ecdh_public
            && self
                .prev_generation
                .as_ref()
                .is_some_and(|g| g.peer_ecdh_public == peer_pub);
        let ratchet = peer_pub != self.peer_ecdh_public && !use_prev;

        let chain = if use_prev {
            &mut self
                .prev_generation
                .as_mut()
                .expect("prev generation")
                .recv_chain
        } else {
            if ratchet {
                let dh_public = crate::tetra::TetraDhPublic {
                    ecdh_public_key: peer_pub.clone(),
                    kem_public_key: None,
                    kem_encap: wire.kem_encap.clone(),
                };
                let index_for_probe =
                    wire.message_index.ok_or_else(|| crypto_err("missing message index"))?;
                // Candidate derivations, most likely first: our current
                // (root, DH secret) then, for crossed ratchets, the
                // retained pre-ratchet pair. Each is verified against the
                // wire message-key indicator on a THROWAWAY chain before
                // any state is committed; KEM-768 decapsulation tries the
                // current private key, then the retired one.
                let mut bases: Vec<(&[u8], &[u8; 32], bool)> =
                    vec![(&self.root_key, &self.my_ecdh_secret, true)];
                if let (Some(root), Some(secret)) = (&self.prev_root, &self.prev_ecdh_secret) {
                    bases.push((root, secret, false));
                }
                let mut resolved: Option<(crate::tetra::TetraSession, bool, bool)> = None;
                for (root, secret, current) in bases {
                    let kem_choices: Vec<Option<&[u8]>> = if wire.kem_encap.is_some() {
                        let mut v = vec![self.my_kem768_dk.as_deref()];
                        if let Some(prev_dk) = &self.prev_kem768_dk {
                            v.push(Some(prev_dk));
                        }
                        v
                    } else {
                        vec![None]
                    };
                    for kem_dk in kem_choices {
                        let Ok(material) = crate::tetra::dh_ratchet_receiver(
                            root,
                            secret,
                            kem_dk,
                            &dh_public,
                            &self.recv_conversation_dst,
                        ) else {
                            continue;
                        };
                        let mut probe =
                            SymmetricChain::new(material.chain_key.clone());
                        let Ok(probe_key) =
                            probe.message_key(u64::from(index_for_probe), false)
                        else {
                            continue;
                        };
                        let matches = match &wire.message_key_indicator {
                            Some(indicator) => crate::messages::ct_eq(
                                indicator,
                                &crate::tetra::message_key_indicator(&probe_key),
                            ),
                            // No indicator: accept the primary candidate
                            // only, to keep the disambiguation honest.
                            None => current,
                        };
                        if matches {
                            resolved = Some((material, current, kem_dk.is_some()));
                            break;
                        }
                    }
                    if resolved.is_some() {
                        break;
                    }
                }
                let (material, used_current, used_kem) = resolved
                    .ok_or_else(|| crypto_err("no ratchet candidate matched the indicator"))?;
                if used_current {
                    // The peer based this ratchet on our latest state:
                    // they saw our current generation, so the retained
                    // pre-ratchet pair, initial prekey metadata, and the
                    // repeated encapsulation (plus the peer's consumed
                    // KEM public key) are no longer needed.
                    self.prev_ecdh_secret = None;
                    self.prev_root = None;
                    if self.cur_kem_encap.take().is_some() {
                        self.peer_kem_public = None;
                    }
                    self.initiation = None;
                    if used_kem {
                        self.prev_kem768_dk = None;
                    }
                }
                // Retire the current generation into the delayed-message
                // slot, then install the new one.
                if let Some(old_chain) = self.recv_chain.take() {
                    self.prev_generation = Some(PrevGeneration {
                        peer_ecdh_public: std::mem::take(&mut self.peer_ecdh_public),
                        recv_chain: old_chain,
                    });
                }
                self.root_key = material.root_key.clone();
                self.recv_chain = Some(SymmetricChain::new(material.chain_key.clone()));
                self.peer_ecdh_public = peer_pub;
                if let Some(kem_public) = &wire.kem_public_key {
                    if kem_public.len() == 1184 {
                        self.peer_kem_public = Some(kem_public.clone());
                    }
                }
                // Turn-taking: the peer just ratcheted, so our next send
                // must ratchet too (fresh DH, per-turn forward secrecy).
                self.send_chain = None;
            } else if let Some(kem_public) = &wire.kem_public_key {
                if kem_public.len() == 1184 {
                    self.peer_kem_public = Some(kem_public.clone());
                }
            }
            self.recv_chain
                .as_mut()
                .ok_or_else(|| crypto_err("no receive chain for this session"))?
        };
        let index = wire.message_index.ok_or_else(|| crypto_err("missing message index"))?;
        // Derive WITHOUT discarding first: a forged indicator must not burn
        // the real message key before it is validated.
        let message_key = chain.message_key(u64::from(index), false)?;
        if let Some(indicator) = &wire.message_key_indicator {
            let expected = crate::tetra::message_key_indicator(&message_key);
            if !crate::messages::ct_eq(indicator, &expected) {
                return Err(crypto_err("message key indicator mismatch"));
            }
        }
        chain.discard(u64::from(index));
        let inner = open_inner(wire.ciphertext.as_deref().ok_or_else(|| crypto_err("missing ciphertext"))?, &message_key)?;
        inner.plaintext.ok_or_else(|| crypto_err("missing plaintext"))
    }

    pub fn dump_state(&self) -> Result<String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let role = match self.role {
            TetraRole::Sender => "sender",
            TetraRole::Receiver => "receiver",
        };
        let chain_json = |chain: &SymmetricChain| {
            serde_json::json!({
                "headKey": b64.encode(chain.head_key()),
                "headIndex": chain.head_index(),
                "messageKeys": chain.message_keys().iter().map(|(index, key)| {
                    (index.to_string(), b64.encode(key))
                }).collect::<std::collections::HashMap<_, _>>(),
            })
        };
        let initiation = self.initiation.as_ref().map(|i| {
            serde_json::json!({
                "ephemeralPub": b64.encode(&i.ephemeral_pub),
                "kemEncap": b64.encode(&i.kem_encap),
                "kemPre": b64.encode(&i.kem_pre),
                "prekeyHash": b64.encode(&i.prekey_hash),
                "msgKeyInd": b64.encode(&i.msg_key_ind),
                "dst": b64.encode(&i.dst),
            })
        });
        // Only live chain heads are persisted (never the initial chain key),
        // so a state file cannot recompute retired message keys.
        Ok(serde_json::json!({
            "v": 2,
            "role": role,
            "conversationDst": b64.encode(&self.conversation_dst),
            "sendConversationDst": b64.encode(&self.send_conversation_dst),
            "recvConversationDst": b64.encode(&self.recv_conversation_dst),
            "peerIdPub": b64.encode(&self.peer_id_pub),
            "peerEcdhPublic": b64.encode(&self.peer_ecdh_public),
            "peerKemPublic": self.peer_kem_public.as_ref().map(|k| b64.encode(k)),
            "rootKey": b64.encode(&self.root_key),
            "myEcdhSecret": b64.encode(&self.my_ecdh_secret),
            "myEcdhPublic": b64.encode(&self.my_ecdh_public),
            "myKem768Dk": self.my_kem768_dk.as_ref().map(|k| b64.encode(k)),
            "prevKem768Dk": self.prev_kem768_dk.as_ref().map(|k| b64.encode(k)),
            "prevEcdhSecret": self.prev_ecdh_secret.as_ref().map(|k| b64.encode(k)),
            "prevRoot": self.prev_root.as_ref().map(|k| b64.encode(k)),
            "myKem768Public": self.my_kem768_public.as_ref().map(|k| b64.encode(k)),
            "curKemEncap": self.cur_kem_encap.as_ref().map(|k| b64.encode(k)),
            "sendChain": self.send_chain.as_ref().map(chain_json),
            "recvChain": self.recv_chain.as_ref().map(chain_json),
            "sendIndex": self.send_index,
            "initiation": initiation,
            "kemCounter": self.kem_counter,
            "refreshPending": self.refresh_pending,
            "lastRekey": self.last_rekey.and_then(|t| {
                t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
            }),
            "prevGeneration": self.prev_generation.as_ref().map(|g| {
                serde_json::json!({
                    "peerEcdhPublic": b64.encode(&g.peer_ecdh_public),
                    "recvChain": chain_json(&g.recv_chain),
                })
            }),
        }).to_string())
    }

    pub fn load_state(text: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| crypto_err(format!("state JSON: {e}")))?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let at = |obj: &serde_json::Value, key: &str| -> Result<Vec<u8>> {
            let text = obj[key].as_str().ok_or_else(|| crypto_err(format!("state missing {key}")))?;
            b64.decode(text).map_err(|e| crypto_err(format!("state {key}: {e}")))
        };
        let opt_at = |obj: &serde_json::Value, key: &str| -> Result<Option<Vec<u8>>> {
            obj[key].as_str().map(b64_decode).transpose()
                .map_err(|e| crypto_err(format!("state {key}: {e}")))
        };
        let chain_at = |key: &str| -> Result<Option<SymmetricChain>> {
            let Some(obj) = value.get(key) else { return Ok(None) };
            if obj.is_null() {
                return Ok(None);
            }
            let head_key = at(obj, "headKey")?;
            let head_index = obj["headIndex"].as_u64().ok_or_else(|| crypto_err("headIndex"))?;
            let mut keys = std::collections::HashMap::new();
            if let serde_json::Value::Object(entries) = &obj["messageKeys"] {
                if entries.len() > 2 * crate::tetra::MAX_SKIP as usize {
                    return Err(crypto_err("messageKeys exceeds the skip cap"));
                }
                for (index, key) in entries {
                    let index = index.parse::<u64>().map_err(|_| crypto_err("message key index"))?;
                    let bytes = b64.decode(key.as_str().ok_or_else(|| crypto_err("message key value"))?)
                        .map_err(|e| crypto_err(format!("message key: {e}")))?;
                    if bytes.len() != 32 {
                        return Err(crypto_err("message key must be 32 bytes"));
                    }
                    keys.insert(index, bytes);
                }
            }
            Ok(Some(SymmetricChain::from_state(head_key, head_index, keys)?))
        };
        if value["v"].as_u64() != Some(2) {
            return Err(crypto_err("unsupported state version"));
        }
        let role = match value["role"].as_str() {
            Some("sender") => TetraRole::Sender,
            Some("receiver") => TetraRole::Receiver,
            _ => return Err(crypto_err("invalid session role")),
        };
        let len32 = |name: &str, v: Vec<u8>| -> Result<Vec<u8>> {
            if v.len() != 32 {
                return Err(crypto_err(format!("state {name} must be 32 bytes")));
            }
            Ok(v)
        };
        let my_ecdh_secret: [u8; 32] = at(&value, "myEcdhSecret")?
            .try_into()
            .map_err(|_| crypto_err("myEcdhSecret must be 32 bytes"))?;
        let d = num_bigint::BigUint::from_bytes_be(&my_ecdh_secret);
        if d == num_bigint::BigUint::from(0u32) || d >= crate::p256::order() {
            return Err(crypto_err("myEcdhSecret out of scalar range"));
        }
        let initiation = match value.get("initiation") {
            Some(obj) if obj.is_object() => Some(TetraInitiation {
                ephemeral_pub: at(obj, "ephemeralPub")?,
                kem_encap: at(obj, "kemEncap")?,
                kem_pre: at(obj, "kemPre")?,
                prekey_hash: at(obj, "prekeyHash")?,
                msg_key_ind: at(obj, "msgKeyInd")?,
                dst: at(obj, "dst")?,
            }),
            _ => None,
        };
        let conversation_dst = at(&value, "conversationDst")?;
        let send_conversation_dst = opt_at(&value, "sendConversationDst")?
            .unwrap_or_else(|| conversation_dst.clone());
        let recv_conversation_dst = opt_at(&value, "recvConversationDst")?
            .unwrap_or_else(|| conversation_dst.clone());
        Ok(Self {
            role,
            conversation_dst,
            send_conversation_dst,
            recv_conversation_dst,
            peer_id_pub: len32("peerIdPub", at(&value, "peerIdPub")?)?,
            peer_ecdh_public: len32("peerEcdhPublic", at(&value, "peerEcdhPublic")?)?,
            peer_kem_public: opt_at(&value, "peerKemPublic")?,
            root_key: len32("rootKey", at(&value, "rootKey")?)?,
            my_ecdh_secret,
            my_ecdh_public: at(&value, "myEcdhPublic")?,
            my_kem768_dk: opt_at(&value, "myKem768Dk")?,
            prev_kem768_dk: opt_at(&value, "prevKem768Dk")?,
            prev_ecdh_secret: match opt_at(&value, "prevEcdhSecret")? {
                Some(v) => Some(<[u8; 32]>::try_from(v.as_slice())
                    .map_err(|_| crypto_err("prevEcdhSecret must be 32 bytes"))?),
                None => None,
            },
            prev_root: opt_at(&value, "prevRoot")?,
            refresh_pending: value["refreshPending"].as_bool().unwrap_or(false),
            my_kem768_public: opt_at(&value, "myKem768Public")?,
            cur_kem_encap: opt_at(&value, "curKemEncap")?,
            send_chain: chain_at("sendChain")?,
            recv_chain: chain_at("recvChain")?,
            send_index: value["sendIndex"].as_u64().ok_or_else(|| crypto_err("sendIndex"))?,
            initiation,
            kem_counter: u32::try_from(
                value["kemCounter"].as_u64().ok_or_else(|| crypto_err("kemCounter"))?,
            )
            .map_err(|_| crypto_err("kemCounter exceeds u32"))?,
            last_rekey: value["lastRekey"].as_u64()
                .map(|secs| std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)),
            prev_generation: match value.get("prevGeneration") {
                Some(obj) if obj.is_object() => {
                    let chain = match obj.get("recvChain") {
                        Some(c) if c.is_object() => {
                            let head_key = at(c, "headKey")?;
                            let head_index = c["headIndex"]
                                .as_u64()
                                .ok_or_else(|| crypto_err("prev headIndex"))?;
                            let mut keys = std::collections::HashMap::new();
                            if let serde_json::Value::Object(entries) = &c["messageKeys"] {
                                if entries.len() > 2 * crate::tetra::MAX_SKIP as usize {
                                    return Err(crypto_err("prev messageKeys exceeds cap"));
                                }
                                for (index, key) in entries {
                                    let index = index
                                        .parse::<u64>()
                                        .map_err(|_| crypto_err("prev message key index"))?;
                                    let bytes = b64
                                        .decode(
                                            key.as_str()
                                                .ok_or_else(|| crypto_err("prev message key"))?,
                                        )
                                        .map_err(|e| crypto_err(format!("prev key: {e}")))?;
                                    keys.insert(index, bytes);
                                }
                            }
                            SymmetricChain::from_state(head_key, head_index, keys)?
                        }
                        _ => return Err(crypto_err("prevGeneration missing recvChain")),
                    };
                    Some(PrevGeneration {
                        peer_ecdh_public: len32(
                            "prevGeneration.peerEcdhPublic",
                            at(obj, "peerEcdhPublic")?,
                        )?,
                        recv_chain: chain,
                    })
                }
                _ => None,
            },
        })
    }
}

fn b64_decode(value: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    base64::engine::general_purpose::STANDARD.decode(value)
}

fn proto_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    out.push(((field << 3) | 2) as u8);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *self.data.get(self.pos).ok_or_else(|| crypto_err("truncated varint"))?;
            self.pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift > 63 {
                return Err(crypto_err("varint overflow"));
            }
        }
    }

    fn next_key(&mut self) -> Result<Option<(u32, u8)>> {
        if self.pos == self.data.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        Ok(Some(((key >> 3) as u32, (key & 7) as u8)))
    }

    fn bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.varint()? as usize;
        let end = self.pos.checked_add(len).ok_or_else(|| crypto_err("length overflow"))?;
        if end > self.data.len() {
            return Err(crypto_err("truncated bytes"));
        }
        let out = self.data[self.pos..end].to_vec();
        self.pos = end;
        Ok(out)
    }

    fn u64le(&mut self) -> Result<u64> {
        let end = self.pos + 8;
        if end > self.data.len() {
            return Err(crypto_err("truncated fixed64"));
        }
        let value = u64::from_le_bytes(self.data[self.pos..end].try_into().expect("fixed64"));
        self.pos = end;
        Ok(value)
    }

    fn skip(&mut self, wire: u8) -> Result<()> {
        match wire {
            0 => { self.varint()?; }
            1 => { self.u64le()?; }
            2 => { self.bytes()?; }
            5 => {
                if self.pos + 4 > self.data.len() {
                    return Err(crypto_err("truncated fixed32"));
                }
                self.pos += 4;
            }
            _ => return Err(crypto_err(format!("unsupported wire type {wire}"))),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prekey_parse_verifies_and_rejects_tamper() {
        let identity = NgmIdentity::generate().unwrap();
        let device = identity.device_public_compact();
        let blob = identity.build_prekey_data().unwrap();
        let parsed = TetraPrekeyBundle::parse_prekey_data(&blob, &device).unwrap();
        assert_eq!(parsed.ecdh_pre, identity.prekey_public_compact());
        assert_eq!(parsed.kem_pre, identity.kyber_public());
        let mut tampered = blob;
        tampered[45] ^= 1;
        assert!(TetraPrekeyBundle::parse_prekey_data(&tampered, &device).is_err());
    }

    #[test]
    fn bidirectional_reply_and_ratchet_refresh() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let bob_pub = bob.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob, &bob_pub).unwrap();
        let alice_pub = alice.device_public_compact();
        let ids_ab = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: vec![0x11; 32],
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: vec![0x22; 32],
            receiver_id_pub: bob_pub.to_vec(),
        };
        // Alice initiates to Bob.
        let mut alice_state = TetraSessionState::from_sender(&alice, &bob_bundle, &ids_ab).unwrap();
        let first = alice_state.seal_message(&alice, b"one").unwrap();
        let initiation = match &first {
            TetraOutgoing::Initiation(initiation) => initiation.clone(),
            _ => panic!("first message must be an initiation"),
        };
        let mut bob_state = TetraSessionState::from_receiver_wire(
            &bob,
            &initiation.tetra_message,
            &ids_ab,
            &alice_pub,
        )
        .unwrap();
        assert_eq!(
            bob_state.open_message(&first).unwrap(),
            b"one"
        );
        // Bob replies: his first seal creates a ratchet (no send chain).
        let reply = bob_state.seal_message(&bob, b"two").unwrap();
        assert_eq!(alice_state.open_message(&reply).unwrap(), b"two");
        // Continue both directions.
        let third = alice_state.seal_message(&alice, b"three").unwrap();
        assert_eq!(bob_state.open_message(&third).unwrap(), b"three");
        // The refresh window arms a pending rotation; the ratchet itself
        // stays receive-driven (a proactive send-side ratchet can cross
        // the peer's own ratchet and fork the root chain).
        alice_state.kem_counter = 100;
        let old_alice_pub = alice_state.my_ecdh_public.clone();
        let fourth = alice_state.seal_message(&alice, b"four").unwrap();
        let wire = match &fourth {
            TetraOutgoing::Message(w) => w,
            _ => panic!("fourth is a plain message"),
        };
        assert_eq!(
            wire.ecdh_public_key.as_ref().unwrap(),
            &old_alice_pub,
            "no proactive ratchet: the send chain continues"
        );
        assert_eq!(bob_state.open_message(&fourth).unwrap(), b"four");
        // Bob's reply triggers HIS ratchet; Alice opening it clears her
        // send chain, so her next seal ratchets WITH the armed refresh:
        // new DH public AND a rotated KEM-768 keypair.
        let fifth_reply = bob_state.seal_message(&bob, b"five").unwrap();
        assert_eq!(alice_state.open_message(&fifth_reply).unwrap(), b"five");
        let old_kem_public = alice_state.my_kem768_public.clone();
        let sixth = alice_state.seal_message(&alice, b"six").unwrap();
        let wire = match &sixth {
            TetraOutgoing::Message(w) => w,
            _ => panic!("sixth is a plain message"),
        };
        assert_ne!(
            wire.ecdh_public_key.as_ref().unwrap(),
            &old_alice_pub,
            "receive-driven ratchet rotates the DH public key"
        );
        assert_ne!(
            wire.kem_public_key.as_deref(),
            old_kem_public.as_deref(),
            "armed refresh rotates the KEM-768 keypair"
        );
        // Bob opens the ratcheted message; his reply proves his
        // encapsulation to Alice's NEW KEM key decrypts (prev-key
        // retention only matters for in-flight overlap).
        assert_eq!(bob_state.open_message(&sixth).unwrap(), b"six");
        let seventh = bob_state.seal_message(&bob, b"seven").unwrap();
        assert_eq!(alice_state.open_message(&seventh).unwrap(), b"seven");
    }

    #[test]
    fn delayed_previous_generation_message_opens_after_ratchet() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let bob_pub = bob.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob, &bob_pub).unwrap();
        let alice_pub = alice.device_public_compact();
        let ids_ab = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: vec![0x11; 32],
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: vec![0x22; 32],
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mut alice_state = TetraSessionState::from_sender(&alice, &bob_bundle, &ids_ab).unwrap();
        let first = alice_state.seal_message(&alice, b"one").unwrap();
        let initiation = match &first {
            TetraOutgoing::Initiation(i) => i.clone(),
            _ => panic!("initiation"),
        };
        let mut bob_state = TetraSessionState::from_receiver_wire(
            &bob,
            &initiation.tetra_message,
            &ids_ab,
            &alice_pub,
        )
        .unwrap();
        bob_state.open_message(&first).unwrap();
        let reply = bob_state.seal_message(&bob, b"two").unwrap();
        alice_state.open_message(&reply).unwrap();

        // Alice sends a second generation-0 message; it is delayed past
        // the ratchet and must open from the retained previous generation.
        let delayed = alice_state.seal_message(&alice, b"gen0-second").unwrap();
        // Bob's reply ratchets; Alice opens it, which clears her send
        // chain. Her next seal therefore ratchets to a new generation.
        let third = alice_state.seal_message(&alice, b"three").unwrap();
        assert_eq!(bob_state.open_message(&third).unwrap(), b"three");
        // The delayed generation-0 message arrives at Bob AFTER his recv
        // chain moved to Alice's new generation: the previous-generation
        // slot must open it.
        assert_eq!(bob_state.open_message(&delayed).unwrap(), b"gen0-second");
        // Re-delivery of an opened message is still rejected.
        assert!(bob_state.open_message(&delayed).is_err());
        // New-generation traffic keeps working afterwards.
        let reply2 = bob_state.seal_message(&bob, b"four").unwrap();
        assert_eq!(alice_state.open_message(&reply2).unwrap(), b"four");
    }

    #[test]
    fn persistence_roundtrip_keeps_conversation() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let bob_pub = bob.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob, &bob_pub).unwrap();
        let alice_pub = alice.device_public_compact();
        let ids_ab = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: vec![0x11; 32],
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: vec![0x22; 32],
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mut alice_state = TetraSessionState::from_sender(&alice, &bob_bundle, &ids_ab).unwrap();
        let first = alice_state.seal_message(&alice, b"one").unwrap();
        let initiation = match &first {
            TetraOutgoing::Initiation(i) => i.clone(),
            _ => panic!("initiation"),
        };
        let mut bob_state = TetraSessionState::from_receiver_wire(
            &bob,
            &initiation.tetra_message,
            &ids_ab,
            &alice_pub,
        )
        .unwrap();
        bob_state.open_message(&first).unwrap();
        let reply = bob_state.seal_message(&bob, b"two").unwrap();
        alice_state.open_message(&reply).unwrap();

        // Persist + restore BOTH sides mid-conversation.
        let alice_dump = alice_state.dump_state().unwrap();
        let bob_dump = bob_state.dump_state().unwrap();
        let mut alice2 = TetraSessionState::load_state(&alice_dump).unwrap();
        let mut bob2 = TetraSessionState::load_state(&bob_dump).unwrap();
        let third = alice2.seal_message(&alice, b"three").unwrap();
        assert_eq!(bob2.open_message(&third).unwrap(), b"three");
        let fourth = bob2.seal_message(&bob, b"four").unwrap();
        assert_eq!(alice2.open_message(&fourth).unwrap(), b"four");
    }

    #[test]
    fn session_seal_open_persist_and_replay_reject() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let bob_pub = bob.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob, &bob_pub).unwrap();
        let alice_pub = alice.device_public_compact();
        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: vec![0x11; 32],
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: vec![0x22; 32],
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mut alice_state = TetraSessionState::from_sender(&alice, &bob_bundle, &ids).unwrap();
        let outgoing = alice_state.seal_message(&alice, b"hello tetra").unwrap();
        let encoded = outgoing.encode();
        let decoded = TetraOutgoing::decode(&encoded).unwrap();
        let initiation = match decoded {
            TetraOutgoing::Initiation(initiation) => initiation,
            _ => panic!("first message must be an initiation"),
        };
        let mut bob_state = TetraSessionState::from_receiver_wire(
            &bob,
            &initiation.tetra_message,
            &ids,
            &alice_pub,
        )
        .unwrap();
        assert_eq!(bob_state.open_message(&TetraOutgoing::Initiation(initiation.clone())).unwrap(), b"hello tetra");
        let dumped = bob_state.dump_state().unwrap();
        let mut restored = TetraSessionState::load_state(&dumped).unwrap();
        assert!(restored.open_message(&TetraOutgoing::Initiation(initiation.clone())).is_err());
    }

    #[test]
    fn outer_message_field4_and_conversation_info_layout() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let alice_pub = alice.device_public_compact();
        let bob_pub = bob.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob, &bob_pub).unwrap();
        let ids = TetraConversationIds {
            sender_uri: b"mailto:a@example.com".to_vec(),
            sender_push_token: vec![0x11; 32],
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:b@example.com".to_vec(),
            receiver_push_token: vec![0x22; 32],
            receiver_id_pub: bob_pub.to_vec(),
        };
        let dst = ids.conversation_dst();
        // 4 + 20 + 4 + 32 + 32 = 92 per party, 184 total
        assert_eq!(dst.len(), 184);
        assert_eq!(&dst[0..4], &20u32.to_be_bytes());
        assert_eq!(&dst[4..24], b"mailto:a@example.com");
        assert_eq!(&dst[24..28], &32u32.to_be_bytes());
        assert_eq!(&dst[28..60], &[0x11; 32]);
        assert_eq!(&dst[60..92], &alice_pub);

        let mut a = TetraSessionState::from_sender(&alice, &bob_bundle, &ids).unwrap();
        let out = a.seal_message_with_aad(&alice, b"outer-wire-test", b"aad-bytes").unwrap();
        let outer_bytes = out.encode_outer();
        assert_eq!(outer_bytes[0], 0x22, "NGMPBOuterMessage field 4 tag");
        let decoded = TetraOutgoing::decode(&outer_bytes).unwrap();
        let mut b = TetraSessionState::from_receiver_wire(&bob, decoded.wire(), &ids, &alice_pub).unwrap();
        assert_eq!(
            b.open_message_with_aad(&decoded, b"aad-bytes").unwrap(),
            b"outer-wire-test"
        );
        // Wrong AAD must reject signature.
        let out2 = a.seal_message_with_aad(&alice, b"second", b"aad-bytes").unwrap();
        assert!(b.open_message_with_aad(&out2, b"wrong-aad").is_err());
        assert_eq!(b.open_message_with_aad(&out2, b"aad-bytes").unwrap(), b"second");
    }

    #[test]
    fn double_text_initiation_preserves_prekey_hash_and_kem_encap_until_reply() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let alice_pub = alice.device_public_compact();
        let bob_pub = bob.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob, &bob_pub).unwrap();
        let expected_hash =
            registration_hash(&bob_bundle.ecdh_pre, &bob_bundle.kem_pre, &bob_bundle.prekey_sig)
                .unwrap();
        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: vec![0x11; 32],
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: vec![0x22; 32],
            receiver_id_pub: bob_pub.to_vec(),
        };

        let mut alice_state = TetraSessionState::from_sender(&alice, &bob_bundle, &ids).unwrap();
        let m0 = alice_state
            .seal_message_with_aad(&alice, b"first", b"com.apple.madrid")
            .unwrap();
        let m1 = alice_state
            .seal_message_with_aad(&alice, b"second", b"com.apple.madrid")
            .unwrap();
        let m2 = alice_state
            .seal_message_with_aad(&alice, b"third", b"com.apple.madrid")
            .unwrap();

        assert!(matches!(m0, TetraOutgoing::Initiation(_)));
        assert!(matches!(m1, TetraOutgoing::Message(_)));
        assert!(matches!(m2, TetraOutgoing::Message(_)));

        for (idx, msg) in [(0u32, &m0), (1u32, &m1), (2u32, &m2)] {
            let w = msg.wire();
            assert_eq!(w.message_index, Some(idx));
            assert_eq!(
                w.used_registered_keys.as_deref(),
                Some(expected_hash.as_slice()),
                "index={idx} must carry used_registered_keys during initiation epoch"
            );
            assert_eq!(
                w.kem_encap.as_ref().map(Vec::len),
                Some(1568),
                "index={idx} must carry 1568-byte ML-KEM-1024 kem_encap during initiation epoch"
            );
        }

        // Bob opens m0, m1, m2 in sequence.
        let mut bob_state =
            TetraSessionState::from_receiver_wire(&bob, m0.wire(), &ids, &alice_pub).unwrap();
        assert_eq!(
            bob_state
                .open_message_with_aad(&m0, b"com.apple.madrid")
                .unwrap(),
            b"first"
        );
        assert_eq!(
            bob_state
                .open_message_with_aad(&m1, b"com.apple.madrid")
                .unwrap(),
            b"second"
        );
        assert_eq!(
            bob_state
                .open_message_with_aad(&m2, b"com.apple.madrid")
                .unwrap(),
            b"third"
        );

        // Even if m0 were lost in transit, Bob can still initialize directly from m1!
        let mut bob_from_m1 =
            TetraSessionState::from_receiver_wire(&bob, m1.wire(), &ids, &alice_pub).unwrap();
        assert_eq!(
            bob_from_m1
                .open_message_with_aad(&m1, b"com.apple.madrid")
                .unwrap(),
            b"second"
        );

        // Bob replies -> Alice opens with used_current=true -> initiation & cur_kem_encap clear.
        let reply = bob_state
            .seal_message_with_aad(&bob, b"reply", b"com.apple.madrid")
            .unwrap();
        assert_eq!(
            alice_state
                .open_message_with_aad(&reply, b"com.apple.madrid")
                .unwrap(),
            b"reply"
        );
        assert!(
            alice_state.initiation.is_none(),
            "initiation must clear after peer replies on current generation"
        );
        assert!(
            alice_state.cur_kem_encap.is_none(),
            "cur_kem_encap must clear after peer replies on current generation"
        );

        // Alice's next message (post-ratchet index=0) is a plain Message without used_registered_keys.
        let m3 = alice_state
            .seal_message_with_aad(&alice, b"after-reply", b"com.apple.madrid")
            .unwrap();
        assert!(matches!(m3, TetraOutgoing::Message(_)));
        assert_eq!(m3.wire().message_index, Some(0));
        assert!(m3.wire().used_registered_keys.is_none());
        assert_eq!(
            bob_state
                .open_message_with_aad(&m3, b"com.apple.madrid")
                .unwrap(),
            b"after-reply"
        );
    }

    #[test]
    fn peer_kem_public_cleared_after_peer_acknowledges_encap() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let alice_pub = alice.device_public_compact();
        let bob_pub = bob.device_public_compact();
        let bob_bundle = crate::tetra::bundle_for(&bob, &bob_pub).unwrap();
        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: vec![0x11; 32],
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: vec![0x22; 32],
            receiver_id_pub: bob_pub.to_vec(),
        };

        // Turn 1: Alice initiates.
        let mut alice_state = TetraSessionState::from_sender(&alice, &bob_bundle, &ids).unwrap();
        let m1 = alice_state.seal_message(&alice, b"m1").unwrap();
        let mut bob_state =
            TetraSessionState::from_receiver_wire(&bob, m1.wire(), &ids, &alice_pub).unwrap();
        assert_eq!(bob_state.open_message(&m1).unwrap(), b"m1");

        // Turn 2: Bob replies, publishing his KEM-768 public key K1.
        let m2 = bob_state.seal_message(&bob, b"m2").unwrap();
        assert!(
            m2.wire().kem_public_key.is_some(),
            "Bob's first reply publishes KEM-768 key K1"
        );
        assert_eq!(alice_state.open_message(&m2).unwrap(), b"m2");
        assert!(
            alice_state.peer_kem_public.is_some(),
            "Alice installs Bob's K1"
        );

        // Turn 3: Alice ratchets and encapsulates to Bob's K1.
        let m3 = alice_state.seal_message(&alice, b"m3").unwrap();
        assert_eq!(
            m3.wire().kem_encap.as_ref().map(Vec::len),
            Some(1088),
            "Alice encapsulates ML-KEM-768 to Bob's K1"
        );
        assert_eq!(bob_state.open_message(&m3).unwrap(), b"m3");

        // Simulate Apple iOS erasing K1_dk once decapsulated, and sending Turn 4 WITHOUT
        // publishing a new kem_public_key (since KEM rotation threshold isn't met yet).
        bob_state.my_kem768_dk = None;
        bob_state.prev_kem768_dk = None;
        bob_state.my_kem768_public = None;
        // Manually prevent ratchet_as_sender from generating a fresh KEM key for Bob:
        // seal a reply where wire.kem_public_key is None (just like iOS between KEM rotations).
        let mut m4 = bob_state.seal_message(&bob, b"m4").unwrap();
        if let TetraOutgoing::Message(ref mut wire) = m4 {
            wire.kem_public_key = None;
            wire.sign(&bob, &[]).unwrap();
        }
        assert!(m4.wire().kem_public_key.is_none());

        // Alice opens Turn 4 (used_current=true): cur_kem_encap was Some -> peer_kem_public MUST clear!
        assert_eq!(alice_state.open_message(&m4).unwrap(), b"m4");
        assert!(
            alice_state.peer_kem_public.is_none(),
            "stale peer_kem_public K1 must be cleared once peer acknowledges cur_kem_encap"
        );

        // Turn 5: Alice's next ratchet MUST NOT re-encapsulate to consumed K1!
        let m5 = alice_state.seal_message(&alice, b"m5").unwrap();
        assert!(
            m5.wire().kem_encap.is_none(),
            "Alice must perform DH-only ratchet when Bob has not advertised a fresh KEM key"
        );
        // Even with K1_dk erased on Bob's side, Bob opens m5 cleanly!
        bob_state.my_kem768_dk = None;
        bob_state.prev_kem768_dk = None;
        assert_eq!(bob_state.open_message(&m5).unwrap(), b"m5");
    }
}
