//! Tetra / PQ3 session establishment (AKE).
//!
//! Implements the session-start key schedule recovered from the genuine
//! MessageProtection framework and Apple's formal PQ3 model:
//!
//!   r1        = HMAC-SHA384(previousRoot, ecdhSS)
//!   r2        = HMAC-SHA384(kemSS, r1)
//!   rkCK      = HKDF-SHA384(r2, ROOT_DOMAIN || dst, 64)
//!   rootKey   = rkCK[..32]
//!   chainKey  = rkCK[32..64]
//!   msgKey, nextChain = ratchet_step(chainKey, 0)
//!   msgKeyInd = HKDF-SHA384(msgKey, SYMMETRIC_LAYER_DOMAIN, 16)
//!
//! The HKDF calls are direct HKDF.expand with no extract stage.
//! Sender encapsulates a fresh KEM shared secret to the recipient's
//! Kyber-1024 prekey and an ephemeral ECDH key to the recipient's ECDH
//! prekey; the recipient mirrors with decapsulation and its own prekey.
//!
//! The self-consistency test proves sender and recipient derive identical
//! keys. Byte-parity with a genuine Apple session additionally requires a
//! live peer to validate against; that is out of scope for this test.

use crate::error::{IMessageError, Result};
use crate::ngm::NgmIdentity;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024Params, MlKem768, MlKem768Params};

type KemEk = ml_kem::kem::EncapsulationKey<MlKem1024Params>;
type KemDk = ml_kem::kem::DecapsulationKey<MlKem1024Params>;
type Kem768Ek = ml_kem::kem::EncapsulationKey<MlKem768Params>;
type Kem768Dk = ml_kem::kem::DecapsulationKey<MlKem768Params>;
use sha2::Sha384;

type Hmac384 = Hmac<Sha384>;

const ROOT_DOMAIN: &[u8] = b"Tetra-v1.0-RootKeyDerivation-";
const TETRA_START: &[u8] = b"TetraStart-";
const TETRA_RATCHET: &[u8] = b"TetraRatchet-";
const KEY_LEN: usize = 32;

/// HKDF domain for the AEAD (iv, key) and messageKeyIndicator derivation.
#[cfg(test)]
const SYMMETRIC_LAYER_DOMAIN: &[u8] = b"Tetra-v1.0-SymmetricLayer-";
const MSG_KEY_INDICATOR_DOMAIN: &[u8] = b"Tetra-v1.0-SymmetricLayer-MessageKeyIndicator";
const AEAD_DOMAIN: &[u8] = b"Tetra-v1.0-SymmetricLayer-AES-CTR-Keying";
/// HKDF base for the symmetric ratchet step.
const RATCHET_BASE: &[u8] = b"Tetra-v1.0-SymmetricRatchet-";
const MSG_KEY_LABEL: &[u8] = b"MessageKeyDerivation";
const CHAIN_KEY_LABEL: &[u8] = b"ChainKeyDerivation";
const SIGNATURE_DOMAIN: &[u8] = b"com.apple.Tetra.MessageSignature";
const KEM_REKEY_SECONDS: u64 = 604_800;
pub(crate) const MAX_SKIP: u64 = 50_000;

/// Fields authenticated by TetraMessageSignerFormatter, in signing order.
/// Optional fields use a zero length prefix when absent.
pub struct TetraSigningFields<'a> {
    pub message_version: u32,
    pub ciphertext: &'a [u8],
    pub message_key_indicator: &'a [u8],
    pub ecdh_public_key: &'a [u8],
    pub message_index: u32,
    pub authenticated_data: &'a [u8],
    pub prekeys_bundle_hash: Option<&'a [u8]>,
    pub kem_public_key: Option<&'a [u8]>,
    pub kem_encap: Option<&'a [u8]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TetraInnerMessage {
    pub plaintext: Option<Vec<u8>>,
    pub kt_gossip_data: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TetraWireMessage {
    pub message_version: Option<u32>,
    pub ciphertext: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
    pub ecdh_public_key: Option<Vec<u8>>,
    pub kem_public_key: Option<Vec<u8>>,
    pub kem_encap: Option<Vec<u8>>,
    pub message_index: Option<u32>,
    pub used_registered_keys: Option<Vec<u8>>,
    pub message_key_indicator: Option<Vec<u8>>,
    pub message_counter: Option<u32>,
}

/// A peer's published prekey bundle (IDS query result).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TetraPrekeyBundle {
    /// Long-term identity public key (32-byte compact X coordinate).
    pub id_pub: Vec<u8>,
    /// ECDH public prekey, 32-byte compact X coordinate.
    pub ecdh_pre: [u8; 32],
    /// ML-KEM-1024 public prekey (1568 bytes).
    pub kem_pre: Vec<u8>,
    /// The bundle's registration signature (64 bytes).
    pub prekey_sig: Vec<u8>,
    /// Advertised Tetra protocol version verified in the registration signature (e.g., 13 or 15).
    pub tetra_version: u32,
}

/// The key material the sender publishes in the initiation message.
#[derive(Clone, Debug)]
pub struct TetraInitiation {
    /// Our fresh ephemeral ECDH public key (32-byte compact X coordinate).
    pub ephemeral_pub: Vec<u8>,
    /// KEM encapsulation of the shared secret to the recipient's prekey.
    pub kem_encap: Vec<u8>,
    /// ML-KEM-1024 public prekey used in the session-start DST.
    pub kem_pre: Vec<u8>,
    /// SHA384(SHA384(kyberPublicKey) || registrationSignature)[..16].
    pub prekey_hash: Vec<u8>,
    /// The 16-byte message key indicator.
    pub msg_key_ind: Vec<u8>,
    /// The conversation domain-separation tag both sides recompute.
    pub dst: Vec<u8>,
}

/// The keys established for the session's first message and next step.
/// Zeroized on drop; deliberately not Debug (session keys are secrets).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct TetraSession {
    pub root_key: Vec<u8>,
    pub chain_key: Vec<u8>,
    pub msg_key: Vec<u8>,
    pub msg_key_ind: Vec<u8>,
    pub next_chain_key: Vec<u8>,
}

impl zeroize::Zeroize for SymmetricChain {
    fn zeroize(&mut self) {
        self.head_key.zeroize();
        for key in self.message_keys.values_mut() {
            key.zeroize();
        }
        self.message_keys.clear();
    }
}

impl Drop for SymmetricChain {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

#[derive(Clone)]
pub struct SymmetricChain {
    head_key: Vec<u8>,
    head_index: u64,
    message_keys: std::collections::HashMap<u64, Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub struct TetraDhPublic {
    pub ecdh_public_key: Vec<u8>,
    pub kem_public_key: Option<Vec<u8>>,
    pub kem_encap: Option<Vec<u8>>,
}

pub struct TetraDhMaterial {
    pub session: TetraSession,
    pub public: TetraDhPublic,
    pub ecdh_secret: [u8; 32],
    pub kem_dk: Option<Vec<u8>>,
}

impl Drop for TetraDhMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.session.root_key.zeroize();
        self.session.chain_key.zeroize();
        self.session.msg_key.zeroize();
        self.session.msg_key_ind.zeroize();
        self.session.next_chain_key.zeroize();
        if let Some(dk) = &mut self.kem_dk {
            dk.zeroize();
        }
        self.ecdh_secret.zeroize();
    }
}

fn hmac384(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac384 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hkdf_bytes(prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut block = Vec::new();
    let mut counter = 1u8;

    while out.len() < out_len {
        let mut exp = <Hmac384 as Mac>::new_from_slice(prk).expect("hmac key");
        exp.update(&block);
        exp.update(info);
        exp.update(&[counter]);
        block = exp.finalize().into_bytes().to_vec();
        out.extend_from_slice(&block);
        counter = counter.checked_add(1).expect("HKDF output too long");
    }

    out.truncate(out_len);
    out
}

fn hkdf(prk: &[u8], info: &[u8]) -> Vec<u8> {
    hkdf_bytes(prk, info, KEY_LEN)
}

fn hkdf_full(prk: &[u8], info: &[u8]) -> Vec<u8> {
    hkdf_bytes(prk, info, 48)
}

fn split_root_chain(rk_ck: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(rk_ck.len(), 64, "root/chain derivation must be 64 bytes");
    (rk_ck[..32].to_vec(), rk_ck[32..64].to_vec())
}

pub(crate) fn derive_root_chain(
    previous_root: &[u8],
    ecdh_ss: &[u8],
    kem_ss: &[u8],
    dst: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let r1 = hmac384(previous_root, ecdh_ss);
    let r2 = hmac384(kem_ss, &r1);
    let mut info = Vec::from(ROOT_DOMAIN);
    info.extend_from_slice(dst);
    let rk_ck = hkdf_bytes(&r2, &info, 64);
    split_root_chain(&rk_ck)
}

/// Compute Apple's `TetraRegistration.computeKeysHash()`:
/// `SHA-384(ecdh_prekey_raw64 || kyber1024_public || tetra_registration_sig)[..16]`
/// where `ecdh_prekey_raw64` is the 64-byte `(X || Y)` point recovered from
/// `ecdh_pre_compact` under Apple's `y <= p - y` compact convention.
pub(crate) fn registration_hash(
    ecdh_pre_compact: &[u8; 32],
    kyber_public: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>> {
    use sha2::Digest;
    let (x, y) = point_from_compact(ecdh_pre_compact)?;
    let mut hasher = Sha384::new();
    hasher.update(&x);
    hasher.update(&y);
    hasher.update(kyber_public);
    hasher.update(signature);
    Ok(hasher.finalize()[..16].to_vec())
}

/// Build Apple's `deriveRootAndChainKeyAsSender` / `AsReceiver` session-start DST:
/// `conversation_dst || "TetraStart-" || receiver_ecdh_pub32 || sender_ecdh_pub32 || be32(|encap|) || encap || be32(|kyber1024|) || kyber1024`.
pub(crate) fn build_init_dst(
    conversation_dst: &[u8],
    receiver_ecdh_pub: &[u8],
    sender_ecdh_pub: &[u8],
    kem_encap: &[u8],
    receiver_kyber1024_pub: &[u8],
) -> Vec<u8> {
    let mut dst = Vec::with_capacity(
        conversation_dst.len()
            + TETRA_START.len()
            + receiver_ecdh_pub.len()
            + sender_ecdh_pub.len()
            + 8
            + kem_encap.len()
            + receiver_kyber1024_pub.len(),
    );
    dst.extend_from_slice(conversation_dst);
    dst.extend_from_slice(TETRA_START);
    dst.extend_from_slice(receiver_ecdh_pub);
    dst.extend_from_slice(sender_ecdh_pub);
    dst.extend_from_slice(&(kem_encap.len() as u32).to_be_bytes());
    dst.extend_from_slice(kem_encap);
    dst.extend_from_slice(&(receiver_kyber1024_pub.len() as u32).to_be_bytes());
    dst.extend_from_slice(receiver_kyber1024_pub);
    dst
}

/// Build Apple's `deriveRootAndChainKeyAsSender` / `AsReceiver` DH-ratchet DST:
/// `conversation_dst || "TetraRatchet-" || receiver_ecdh_pub32 || sender_ecdh_pub32 || be32(|encap|) || encap || be32(|kyber768|) || kyber768`.
pub(crate) fn build_ratchet_dst(
    conversation_dst: &[u8],
    receiver_ecdh_pub: &[u8],
    sender_ecdh_pub: &[u8],
    kem_encap: Option<&[u8]>,
    receiver_kyber768_pub: Option<&[u8]>,
) -> Vec<u8> {
    let encap = kem_encap.unwrap_or(&[]);
    let kyber = receiver_kyber768_pub.unwrap_or(&[]);
    let mut dst = Vec::with_capacity(
        conversation_dst.len()
            + TETRA_RATCHET.len()
            + receiver_ecdh_pub.len()
            + sender_ecdh_pub.len()
            + 8
            + encap.len()
            + kyber.len(),
    );
    dst.extend_from_slice(conversation_dst);
    dst.extend_from_slice(TETRA_RATCHET);
    dst.extend_from_slice(receiver_ecdh_pub);
    dst.extend_from_slice(sender_ecdh_pub);
    dst.extend_from_slice(&(encap.len() as u32).to_be_bytes());
    dst.extend_from_slice(encap);
    dst.extend_from_slice(&(kyber.len() as u32).to_be_bytes());
    dst.extend_from_slice(kyber);
    dst
}

pub(crate) fn session_from_root(root_key: Vec<u8>, chain_key: Vec<u8>) -> TetraSession {
    let (msg_key, next_chain_key, _) = ratchet_step(&chain_key, 0);
    let msg_key_ind = message_key_indicator(&msg_key);
    TetraSession {
        root_key,
        chain_key,
        msg_key,
        msg_key_ind,
        next_chain_key,
    }
}

/// Recover a full P-256 public point from a 32-byte compact X coordinate,
/// using Apple's compact-key convention (y <= p - y), matching
/// `NgmIdentity::normalize_scalar`.
/// P-256 field prime (for the compact-key y <= p - y convention).
/// p = FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
/// (four zero bytes at offsets 16..20, twelve 0xff tail bytes).
const FIELD_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Recover a full P-256 public point (x, y) from a 32-byte compact X
/// coordinate, using Apple's compact-key convention (y <= p - y).
fn point_from_compact(x: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>)> {
    let (a, b) = crate::p256::point_from_x(x)?;
    let p = num_bigint::BigUint::from_bytes_be(&FIELD_P);
    let y_a = num_bigint::BigUint::from_bytes_be(&a.1);
    if y_a <= &p - &y_a {
        return Ok(a);
    }
    Ok(b)
}

pub(crate) fn ecdh(priv_scalar: &[u8; 32], peer_pub_compact: &[u8; 32]) -> Result<Vec<u8>> {
    let pt = point_from_compact(peer_pub_compact)?;
    crate::p256::ecdh_xy(priv_scalar, &pt)
}

fn ecdh_compact(private: &[u8; 32], peer_public: &[u8]) -> Result<Vec<u8>> {
    let compact: &[u8; 32] = peer_public
        .try_into()
        .map_err(|_| IMessageError::Crypto("Tetra ECDH public key must be 32 bytes".into()))?;
    ecdh(private, compact)
}

pub(crate) fn compact_public(private: &[u8; 32]) -> Vec<u8> {
    // Callers draw scalars by rejection sampling, so 0 is impossible here;
    // public_from_scalar returns an empty vec for the point at infinity.
    // The guard must hold in release too: a silent slice-panic on a bad
    // scalar is worse than an explicit panic.
    assert!(
        num_bigint::BigUint::from_bytes_be(private) > num_bigint::BigUint::from(0u32),
        "Tetra compact public from zero scalar"
    );
    let point = crate::p256::public_from_scalar(private);
    assert!(point.len() >= 33, "Tetra compact public: invalid point");
    point[1..33].to_vec()
}

/// Sender side of session establishment. Returns the established session
/// keys and the initiation material to publish.
pub fn sender_init(
    _identity: &NgmIdentity,
    peer: &TetraPrekeyBundle,
    conversation_dst: &[u8],
) -> Result<(TetraSession, TetraInitiation)> {
    let mut eph_d = [0u8; 32];
    loop {
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut eph_d);
        let d = num_bigint::BigUint::from_bytes_be(&eph_d);
        if d > num_bigint::BigUint::from(0u32) && d < crate::p256::order() {
            break;
        }
    }
    let eph_pub = compact_public(&eph_d);

    // KEM: fresh shared secret encapsulated to the recipient's prekey.
    let ek_arr = ml_kem::array::Array::try_from(&peer.kem_pre[..])
        .map_err(|e| IMessageError::Crypto(format!("kem prekey length: {:?}", e)))?;
    let ek = KemEk::from_bytes(&ek_arr);
    let (kem_encap, kem_ss) = ek
        .encapsulate(&mut rand::rngs::OsRng)
        .map_err(|e| IMessageError::Crypto(format!("encapsulate: {:?}", e)))?;

    let ecdh_ss = ecdh(&eph_d, &peer.ecdh_pre)?;

    let dst = build_init_dst(
        conversation_dst,
        &peer.ecdh_pre,
        &eph_pub,
        &kem_encap[..],
        &peer.kem_pre,
    );

    let (root_key, chain_key) = derive_root_chain(&[0u8; 32], &ecdh_ss, &kem_ss[..], &dst);
    let session = session_from_root(root_key, chain_key);

    let prekey_hash = registration_hash(&peer.ecdh_pre, &peer.kem_pre, &peer.prekey_sig)?;

    let init = TetraInitiation {
        ephemeral_pub: eph_pub,
        kem_encap: kem_encap[..].to_vec(),
        kem_pre: peer.kem_pre.clone(),
        prekey_hash,
        msg_key_ind: session.msg_key_ind.clone(),
        dst,
    };
    Ok((session, init))
}

/// Receiver side of session establishment. `kem_dk` is our ML-KEM-1024
/// decapsulation key (the prekey's private half); `ecdh_pre_d` is our ECDH
/// prekey private scalar. Derives the same session keys as the sender.
pub fn receiver_init(
    kem_dk: &[u8],
    ecdh_pre_d: &[u8; 32],
    peer_ephemeral_pub: &[u8],
    kem_encap: &[u8],
    dst: &[u8],
) -> Result<TetraSession> {
    let dk_arr = ml_kem::array::Array::try_from(kem_dk)
        .map_err(|e| IMessageError::Crypto(format!("kem dk length: {:?}", e)))?;
    let dk = KemDk::from_bytes(&dk_arr);
    let ct_arr = ml_kem::array::Array::try_from(kem_encap)
        .map_err(|e| IMessageError::Crypto(format!("kem ct length: {:?}", e)))?;
    let kem_ss = dk
        .decapsulate(&ct_arr)
        .map_err(|e| IMessageError::Crypto(format!("decapsulate: {:?}", e)))?;
    let ecdh_ss = ecdh_compact(ecdh_pre_d, peer_ephemeral_pub)?;

    let (root_key, chain_key) = derive_root_chain(&[0u8; 32], &ecdh_ss, &kem_ss[..], dst);
    Ok(session_from_root(root_key, chain_key))
}

pub fn increment_kem_counter(counter: &mut u32) {
    if *counter <= 99 {
        *counter += 1;
    }
}

/// Genuine KEM refresh policy: refresh after 100 sent messages, when no
/// last-rekey date exists, or when more than seven days have elapsed.
/// A future last-rekey date suppresses time-based refresh.
pub fn should_refresh_kem(
    counter: u32,
    last_rekey: Option<std::time::SystemTime>,
    now: std::time::SystemTime,
) -> bool {
    if counter > 99 {
        return true;
    }
    let Some(last_rekey) = last_rekey else {
        return true;
    };
    let Ok(age) = now.duration_since(last_rekey) else {
        return false;
    };
    age > std::time::Duration::from_secs(KEM_REKEY_SECONDS)
}

/// Perform the sender half of a public-key ratchet. A fresh P-256 key is
/// always generated. If the peer supplied a KEM-768 public key, a fresh KEM
/// shared secret is encapsulated to it. `generate_kem` controls whether a
/// new KEM-768 public key is also published for the peer's next ratchet.
pub fn dh_ratchet_sender(
    previous_root: &[u8],
    peer_ecdh_public: &[u8],
    peer_kem_public: Option<&[u8]>,
    conversation_dst: &[u8],
    generate_kem: bool,
) -> Result<TetraDhMaterial> {
    let mut ecdh_secret = [0u8; 32];
    loop {
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut ecdh_secret);
        let d = num_bigint::BigUint::from_bytes_be(&ecdh_secret);
        if d > num_bigint::BigUint::from(0u32) && d < crate::p256::order() {
            break;
        }
    }
    let ecdh_public_key = compact_public(&ecdh_secret);
    let ecdh_ss = ecdh_compact(&ecdh_secret, peer_ecdh_public)?;

    let (kem_encap, kem_ss) = if let Some(public) = peer_kem_public {
        let ek_arr = ml_kem::array::Array::try_from(public)
            .map_err(|e| IMessageError::Crypto(format!("KEM-768 public key: {:?}", e)))?;
        let ek = Kem768Ek::from_bytes(&ek_arr);
        let (ct, ss) = ek
            .encapsulate(&mut rand::rngs::OsRng)
            .map_err(|e| IMessageError::Crypto(format!("KEM-768 encapsulate: {:?}", e)))?;
        (Some(ct[..].to_vec()), ss[..].to_vec())
    } else {
        (None, Vec::new())
    };

    let (kem_public_key, kem_dk) = if generate_kem {
        let (dk, ek) = MlKem768::generate(&mut rand::rngs::OsRng);
        (Some(ek.as_bytes().to_vec()), Some(dk.as_bytes().to_vec()))
    } else {
        (None, None)
    };

    let ratchet_dst = build_ratchet_dst(
        conversation_dst,
        peer_ecdh_public,
        &ecdh_public_key,
        kem_encap.as_deref(),
        peer_kem_public,
    );
    let (root_key, chain_key) =
        derive_root_chain(previous_root, &ecdh_ss, &kem_ss, &ratchet_dst);
    Ok(TetraDhMaterial {
        session: session_from_root(root_key, chain_key),
        public: TetraDhPublic {
            ecdh_public_key,
            kem_public_key,
            kem_encap,
        },
        ecdh_secret,
        kem_dk,
    })
}

/// Perform the receiver half of a public-key ratchet using our current
/// P-256 secret and, when an encapsulation is present, our KEM-768 secret.
pub fn dh_ratchet_receiver(
    previous_root: &[u8],
    ecdh_secret: &[u8; 32],
    kem_dk: Option<&[u8]>,
    peer: &TetraDhPublic,
    conversation_dst: &[u8],
) -> Result<TetraSession> {
    let ecdh_ss = ecdh_compact(ecdh_secret, &peer.ecdh_public_key)?;
    let (kem_ss, our_kem_pub) = if let Some(ct) = &peer.kem_encap {
        let dk = kem_dk.ok_or_else(|| {
            IMessageError::Crypto("KEM-768 encapsulation without a private key".into())
        })?;
        let dk_arr = ml_kem::array::Array::try_from(dk)
            .map_err(|e| IMessageError::Crypto(format!("KEM-768 private key: {:?}", e)))?;
        let dk = Kem768Dk::from_bytes(&dk_arr);
        let ek_bytes = dk.encapsulation_key().as_bytes().to_vec();
        let ct_arr = ml_kem::array::Array::try_from(&ct[..])
            .map_err(|e| IMessageError::Crypto(format!("KEM-768 ciphertext: {:?}", e)))?;
        let ss = dk
            .decapsulate(&ct_arr)
            .map_err(|e| IMessageError::Crypto(format!("KEM-768 decapsulate: {:?}", e)))?[..]
            .to_vec();
        (ss, Some(ek_bytes))
    } else {
        (Vec::new(), None)
    };

    let our_ecdh_pub = compact_public(ecdh_secret);
    let ratchet_dst = build_ratchet_dst(
        conversation_dst,
        &our_ecdh_pub,
        &peer.ecdh_public_key,
        peer.kem_encap.as_deref(),
        our_kem_pub.as_deref(),
    );
    let (root_key, chain_key) =
        derive_root_chain(previous_root, &ecdh_ss, &kem_ss, &ratchet_dst);
    Ok(session_from_root(root_key, chain_key))
}

/// Helper for tests and for the registration path: the peer bundle for an
/// NgmIdentity (its own published prekeys).
pub fn bundle_for(identity: &NgmIdentity, id_pub: &[u8]) -> Result<TetraPrekeyBundle> {
    let (_, prekey_sig) = identity.build_prekey_parts()?;
    Ok(TetraPrekeyBundle {
        id_pub: id_pub.to_vec(),
        ecdh_pre: identity.prekey_public_compact(),
        kem_pre: identity.kyber_public().to_vec(),
        prekey_sig,
        tetra_version: 13,
    })
}

fn append_len_data(out: &mut Vec<u8>, data: &[u8], width: usize) -> Result<()> {
    match width {
        2 => {
            let len = u16::try_from(data.len())
                .map_err(|_| IMessageError::Crypto("two-byte Tetra length overflow".into()))?;
            out.extend_from_slice(&len.to_be_bytes());
        }
        4 => {
            let len = u32::try_from(data.len())
                .map_err(|_| IMessageError::Crypto("four-byte Tetra length overflow".into()))?;
            out.extend_from_slice(&len.to_be_bytes());
        }
        _ => return Err(IMessageError::Crypto("invalid Tetra length width".into())),
    }

    out.extend_from_slice(data);
    Ok(())
}

/// Serialize the exact blob signed by TetraMessageSignerFormatter.
///
/// Integer-to-octet length prefixes are big-endian. messageIndex is copied
/// from native UInt32 storage on arm64, making it little-endian. The key
/// indicator and ECDH public key have no length prefixes. messageCounter is
/// not part of the signed blob. This order is verified against
/// TetraMessageSignerFormatter.signedData on iOS 18.
pub fn signed_message_data(fields: &TetraSigningFields<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(SIGNATURE_DOMAIN);
    out.extend_from_slice(&fields.message_version.to_be_bytes());
    append_len_data(&mut out, fields.ciphertext, 4)?;
    append_len_data(&mut out, fields.authenticated_data, 4)?;
    out.extend_from_slice(fields.message_key_indicator);
    out.extend_from_slice(fields.ecdh_public_key);
    out.extend_from_slice(&fields.message_index.to_le_bytes());
    append_len_data(&mut out, fields.kem_public_key.unwrap_or_default(), 4)?;
    append_len_data(&mut out, fields.kem_encap.unwrap_or_default(), 4)?;
    append_len_data(&mut out, fields.prekeys_bundle_hash.unwrap_or_default(), 2)?;
    Ok(out)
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
            return;
        }
    }
}

fn write_u32_field(out: &mut Vec<u8>, field: u32, value: Option<u32>) {
    if let Some(value) = value {
        write_varint(out, u64::from(field << 3));
        write_varint(out, u64::from(value));
    }
}

fn write_bytes_field(out: &mut Vec<u8>, field: u32, value: Option<&[u8]>) {
    if let Some(value) = value {
        write_varint(out, u64::from((field << 3) | 2));
        write_varint(out, value.len() as u64);
        out.extend_from_slice(value);
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = *data
            .get(*pos)
            .ok_or_else(|| IMessageError::Crypto("truncated Tetra protobuf varint".into()))?;
        *pos += 1;
        if index == 9 && byte > 1 {
            return Err(IMessageError::Crypto(
                "Tetra protobuf varint overflow".into(),
            ));
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(IMessageError::Crypto(
        "Tetra protobuf varint overflow".into(),
    ))
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32> {
    let value = read_varint(data, pos)?;
    u32::try_from(value).map_err(|_| IMessageError::Crypto("Tetra protobuf UInt32 overflow".into()))
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = usize::try_from(read_varint(data, pos)?)
        .map_err(|_| IMessageError::Crypto("Tetra protobuf length overflow".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("Tetra protobuf length overflow".into()))?;
    let bytes = data
        .get(*pos..end)
        .ok_or_else(|| IMessageError::Crypto("truncated Tetra protobuf bytes".into()))?;
    *pos = end;
    Ok(bytes)
}

fn skip_field(data: &[u8], pos: &mut usize, wire_type: u8) -> Result<()> {
    match wire_type {
        0 => {
            read_varint(data, pos)?;
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|end| *end <= data.len())
                .ok_or_else(|| IMessageError::Crypto("truncated fixed64 field".into()))?;
        }
        2 => {
            read_bytes(data, pos)?;
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|end| *end <= data.len())
                .ok_or_else(|| IMessageError::Crypto("truncated fixed32 field".into()))?;
        }
        _ => {
            return Err(IMessageError::Crypto(format!(
                "unsupported Tetra protobuf wire type {wire_type}"
            )));
        }
    }
    Ok(())
}

impl TetraWireMessage {
    /// Encode in the genuine SwiftProtobuf traversal order.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_u32_field(&mut out, 1, self.message_version);
        write_bytes_field(&mut out, 4, self.ecdh_public_key.as_deref());
        write_bytes_field(&mut out, 2, self.ciphertext.as_deref());
        write_bytes_field(&mut out, 3, self.signature.as_deref());
        write_bytes_field(&mut out, 5, self.kem_public_key.as_deref());
        write_bytes_field(&mut out, 6, self.kem_encap.as_deref());
        write_u32_field(&mut out, 7, self.message_index);
        write_bytes_field(&mut out, 8, self.used_registered_keys.as_deref());
        write_bytes_field(&mut out, 9, self.message_key_indicator.as_deref());
        write_u32_field(&mut out, 10, self.message_counter);
        out
    }

    pub fn signing_fields<'a>(
        &'a self,
        authenticated_data: &'a [u8],
    ) -> Result<TetraSigningFields<'a>> {
        let message_version = self.message_version.ok_or_else(|| {
            IMessageError::Crypto("Tetra messageVersion is required for signing".into())
        })?;
        let message_index = self.message_index.ok_or_else(|| {
            IMessageError::Crypto("Tetra messageIndex is required for signing".into())
        })?;
        let ciphertext = self.ciphertext.as_deref().ok_or_else(|| {
            IMessageError::Crypto("Tetra ciphertext is required for signing".into())
        })?;
        let ecdh_public_key = self.ecdh_public_key.as_deref().ok_or_else(|| {
            IMessageError::Crypto("Tetra ECDH public key is required for signing".into())
        })?;
        let message_key_indicator = self.message_key_indicator.as_deref().ok_or_else(|| {
            IMessageError::Crypto("Tetra messageKeyIndicator is required for signing".into())
        })?;

        Ok(TetraSigningFields {
            message_version,
            ciphertext,
            message_key_indicator,
            ecdh_public_key,
            message_index,
            authenticated_data,
            prekeys_bundle_hash: self.used_registered_keys.as_deref(),
            kem_public_key: self.kem_public_key.as_deref(),
            kem_encap: self.kem_encap.as_deref(),
        })
    }

    pub fn sign(&mut self, identity: &NgmIdentity, authenticated_data: &[u8]) -> Result<()> {
        let blob = signed_message_data(&self.signing_fields(authenticated_data)?)?;
        self.signature = Some(identity.sign_message(&blob));
        Ok(())
    }

    pub fn verify_signature(&self, public_key: &[u8], authenticated_data: &[u8]) -> Result<bool> {
        let signature: &[u8; 64] = self
            .signature
            .as_deref()
            .ok_or_else(|| IMessageError::Crypto("Tetra signature is missing".into()))?
            .try_into()
            .map_err(|_| IMessageError::Crypto("Tetra signature must be 64 bytes".into()))?;
        let public_key: &[u8; 32] = public_key.try_into().map_err(|_| {
            IMessageError::Crypto("Tetra signing public key must be 32 bytes".into())
        })?;
        let blob = signed_message_data(&self.signing_fields(authenticated_data)?)?;
        let digest: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, &blob)
            .as_ref()
            .try_into()
            .expect("SHA-256 output length");
        let point =
            crate::messages::p256::decompress_x(&num_bigint::BigUint::from_bytes_be(public_key))
                .ok_or_else(|| IMessageError::Crypto("invalid Tetra signing public key".into()))?;
        let r = num_bigint::BigUint::from_bytes_be(&signature[..32]);
        let s = num_bigint::BigUint::from_bytes_be(&signature[32..]);
        Ok(crate::messages::p256::verify_sha256(
            &point, &digest, &r, &s,
        ))
    }

    /// Wrap this `TetraWireMessage` in Apple's `NGMPBOuterMessage` field 4
    /// (`tetraMessage`, tag `0x22`), matching real `MessageProtection` wire output.
    pub fn encode_outer(&self) -> Vec<u8> {
        let inner = self.encode();
        let mut out = Vec::with_capacity(inner.len() + 5);
        write_bytes_field(&mut out, 4, Some(&inner));
        out
    }

    /// Decode either an `NGMPBOuterMessage` carrying field 4 (`tetraMessage`)
    /// or a bare `TetraWireMessage`.
    pub fn decode_outer(data: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let mut field4: Option<&[u8]> = None;
        let mut has_message_version = false;
        while pos < data.len() {
            let key = read_varint(data, &mut pos)?;
            let field = key >> 3;
            let wire_type = (key & 7) as u8;
            match (field, wire_type) {
                (1, 0) => {
                    has_message_version = true;
                    read_varint(data, &mut pos)?;
                }
                (4, 2) => {
                    field4 = Some(read_bytes(data, &mut pos)?);
                }
                _ => skip_field(data, &mut pos, wire_type)?,
            }
        }
        if !has_message_version {
            if let Some(inner) = field4 {
                if inner.len() > 32 {
                    return Self::decode(inner);
                }
            }
        }
        Self::decode(data)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut message = Self::default();
        let mut pos = 0usize;
        while pos < data.len() {
            let key = read_varint(data, &mut pos)?;
            let field = u32::try_from(key >> 3).map_err(|_| {
                IMessageError::Crypto("Tetra protobuf field number overflow".into())
            })?;
            let wire_type = (key & 7) as u8;
            let expected = match field {
                1 | 7 | 10 => Some(0),
                2..=6 | 8 | 9 => Some(2),
                _ => None,
            };
            if let Some(expected) = expected {
                if wire_type != expected {
                    return Err(IMessageError::Crypto(format!(
                        "wrong wire type for Tetra field {field}"
                    )));
                }
            }

            match field {
                1 => message.message_version = Some(read_u32(data, &mut pos)?),
                2 => message.ciphertext = Some(read_bytes(data, &mut pos)?.to_vec()),
                3 => message.signature = Some(read_bytes(data, &mut pos)?.to_vec()),
                4 => message.ecdh_public_key = Some(read_bytes(data, &mut pos)?.to_vec()),
                5 => message.kem_public_key = Some(read_bytes(data, &mut pos)?.to_vec()),
                6 => message.kem_encap = Some(read_bytes(data, &mut pos)?.to_vec()),
                7 => message.message_index = Some(read_u32(data, &mut pos)?),
                8 => message.used_registered_keys = Some(read_bytes(data, &mut pos)?.to_vec()),
                9 => message.message_key_indicator = Some(read_bytes(data, &mut pos)?.to_vec()),
                10 => message.message_counter = Some(read_u32(data, &mut pos)?),
                _ => skip_field(data, &mut pos, wire_type)?,
            }
        }
        Ok(message)
    }
}

impl TetraInnerMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_bytes_field(&mut out, 1, self.plaintext.as_deref());
        write_bytes_field(&mut out, 2, self.kt_gossip_data.as_deref());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut message = Self::default();
        let mut pos = 0usize;
        while pos < data.len() {
            let key = read_varint(data, &mut pos)?;
            let field = key >> 3;
            let wire_type = (key & 7) as u8;
            match field {
                1 | 2 => {
                    if wire_type != 2 {
                        return Err(IMessageError::Crypto(format!(
                            "wrong wire type for Tetra inner field {field}"
                        )));
                    }
                    let value = read_bytes(data, &mut pos)?.to_vec();
                    if field == 1 {
                        message.plaintext = Some(value);
                    } else {
                        message.kt_gossip_data = Some(value);
                    }
                }
                _ => skip_field(data, &mut pos, wire_type)?,
            }
        }
        Ok(message)
    }
}

/// Derive the AEAD (iv, key) pair from a message key, using the genuine
/// `Tetra-v1.0-SymmetricLayer-AES-CTR-Keying` HKDF-SHA384 domain. The iv is
/// the first 16 bytes and the key is the last 32 bytes of one expansion.
pub fn derive_aead_keys(msg_key: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let derived = hkdf_full(msg_key, AEAD_DOMAIN);
    (derived[..16].to_vec(), derived[16..48].to_vec())
}

/// Derive the 16-byte public messageKeyIndicator sent with each message:
/// `HKDF-Expand-SHA384(msg_key, "Tetra-v1.0-SymmetricLayer-MessageKeyIndicator", 16)`.
pub fn message_key_indicator(msg_key: &[u8]) -> Vec<u8> {
    hkdf_bytes(msg_key, MSG_KEY_INDICATOR_DOMAIN, 16)
}

/// One symmetric ratchet step (`HKDFRatchet<SHA384>.ratchet` in Apple
/// MessageProtection). Derives the message key and the next chain key using
/// `Tetra-v1.0-SymmetricRatchet-MessageKeyDerivation` and
/// `Tetra-v1.0-SymmetricRatchet-ChainKeyDerivation`. Returns
/// `(message_key, next_chain_key, next_index)`.
pub fn ratchet_step(chain_key: &[u8], index: u64) -> (Vec<u8>, Vec<u8>, u64) {
    let mut msg_info = Vec::with_capacity(RATCHET_BASE.len() + MSG_KEY_LABEL.len());
    msg_info.extend_from_slice(RATCHET_BASE);
    msg_info.extend_from_slice(MSG_KEY_LABEL);
    let message_key = hkdf(chain_key, &msg_info);

    let mut chain_info = Vec::with_capacity(RATCHET_BASE.len() + CHAIN_KEY_LABEL.len());
    chain_info.extend_from_slice(RATCHET_BASE);
    chain_info.extend_from_slice(CHAIN_KEY_LABEL);
    let next_chain_key = hkdf(chain_key, &chain_info);

    (message_key, next_chain_key, index + 1)
}

impl SymmetricChain {
    pub fn new(chain_key: Vec<u8>) -> Self {
        Self {
            head_key: chain_key,
            head_index: 0,
            message_keys: std::collections::HashMap::new(),
        }
    }

    pub fn head_index(&self) -> u64 {
        self.head_index
    }

    pub fn head_key(&self) -> &[u8] {
        &self.head_key
    }

    /// Rebuild a chain directly from persisted state: the live head key at
    /// `head_index` plus any retained skipped-message keys. Unlike
    /// [`SymmetricChain::restore`] this replays nothing, so restoring does
    /// not require (or retain) the initial chain key.
    pub fn from_state(head_key: Vec<u8>, head_index: u64, keys: std::collections::HashMap<u64, Vec<u8>>) -> Result<Self> {
        if head_key.len() != 32 {
            return Err(IMessageError::Crypto(format!(
                "Tetra chain head key {} bytes, need 32",
                head_key.len()
            )));
        }
        Ok(Self {
            head_key,
            head_index,
            message_keys: keys,
        })
    }

    pub fn message_keys(&self) -> &std::collections::HashMap<u64, Vec<u8>> {
        &self.message_keys
    }

    /// Drop only the consumed message key at `index`. Keys skipped below
    /// it are retained: intra-chain out-of-order delivery must still be
    /// able to open them.
    pub fn discard(&mut self, index: u64) {
        self.message_keys.remove(&index);
    }

    pub fn restore(&mut self, head_index: u64, keys: std::collections::HashMap<u64, Vec<u8>>) -> Result<()> {
        if head_index < self.head_index {
            // Rolling a chain backwards would resurrect discarded keys.
            return Err(IMessageError::Crypto(
                "Tetra restore cannot roll the chain backwards".into(),
            ));
        }
        if head_index > self.head_index {
            // message_key(index) advances head_index to index + 1, so stop one
            // short to land exactly on head_index.
            self.message_key(head_index - 1, false)?;
        }
        self.message_keys = keys;
        Ok(())
    }

    pub fn message_key(&mut self, index: u64, discard: bool) -> Result<Vec<u8>> {
        if index == u64::MAX || index > u64::from(u32::MAX) {
            return Err(IMessageError::Crypto("invalid Tetra message index".into()));
        }
        if self.head_index <= index && index - self.head_index > MAX_SKIP {
            return Err(IMessageError::Crypto(
                "Tetra message index exceeds the 50000-message skip limit".into(),
            ));
        }

        while self.head_index <= index {
            let (message_key, next_chain, next_index) =
                ratchet_step(&self.head_key, self.head_index);
            self.message_keys.insert(self.head_index, message_key);
            self.head_key = next_chain;
            self.head_index = next_index;
        }

        if discard {
            self.message_keys
                .remove(&index)
                .ok_or(IMessageError::TetraKeyConsumed)
        } else {
            self.message_keys
                .get(&index)
                .cloned()
                .ok_or(IMessageError::TetraKeyConsumed)
        }
    }
}

#[derive(Clone)]
pub struct SessionEntry<S> {
    pub prekey_hash: Vec<u8>,
    pub state: S,
}

#[derive(Clone)]
pub struct TetraSessionStore<S> {
    default: SessionEntry<S>,
    others: Vec<SessionEntry<S>>,
}

impl<S> TetraSessionStore<S> {
    pub fn new(default: SessionEntry<S>) -> Self {
        Self {
            default,
            others: Vec::new(),
        }
    }

    pub fn add_session(&mut self, session: SessionEntry<S>) {
        self.others.push(session);
        let excess = self.others.len().saturating_sub(2);
        if excess != 0 {
            self.others.drain(..excess);
        }
    }

    /// Install `session` as the default, demoting the current default.
    /// Used for peer re-initiation: the freshest session wins.
    pub fn promote_new(&mut self, session: SessionEntry<S>) {
        let old = std::mem::replace(&mut self.default, session);
        self.add_session(old);
    }

    pub fn default_session(&self) -> &SessionEntry<S> {
        &self.default
    }

    pub fn default_session_mut(&mut self) -> &mut SessionEntry<S> {
        &mut self.default
    }

    pub fn other_sessions(&self) -> &[SessionEntry<S>] {
        &self.others
    }

    fn make_default(&mut self, index: usize) {
        let selected = self.others.remove(index);
        let previous = std::mem::replace(&mut self.default, selected);
        self.add_session(previous);
    }

    /// Try a message against sessions using the genuine prekey-hash and
    /// default-promotion rules. A present hash restricts attempts to
    /// matching sessions. A missing hash tries the default, then others.
    pub fn open<F, R>(&mut self, prekey_hash: Option<&[u8]>, mut open: F) -> Result<R>
    where
        F: FnMut(&mut S) -> Result<R>,
    {
        let mut last_error = None;
        if let Some(hash) = prekey_hash {
            if self.default.prekey_hash == hash {
                return open(&mut self.default.state);
            }
        } else {
            match open(&mut self.default.state) {
                Ok(result) => return Ok(result),
                Err(IMessageError::TetraKeyConsumed) => return Err(IMessageError::TetraKeyConsumed),
                Err(error) => last_error = Some(error),
            }
        }

        for index in 0..self.others.len() {
            if prekey_hash.is_some_and(|hash| self.others[index].prekey_hash != hash) {
                continue;
            }
            match open(&mut self.others[index].state) {
                Ok(result) => {
                    self.make_default(index);
                    return Ok(result);
                }
                Err(IMessageError::TetraKeyConsumed) => {
                    return Err(IMessageError::TetraKeyConsumed);
                }
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.unwrap_or_else(|| {
            IMessageError::Crypto("no matching Tetra session accepted the message".into())
        }))
    }
}

/// AES-256-CTR keystream XOR (the genuine scheme is AES-CTR via
/// CoreCryptoAESCTRImpl, not an integrated AEAD). `iv` is the 16-byte
/// initial counter block; the counter increments per 16-byte block.
fn aes_ctr_xor(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    let cipher = aes::Aes256::new(GenericArray::from_slice(&key[..32]));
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

/// Seal a padded inner message with AES-CTR using the derived (iv, key).
pub fn seal(msg_key: &[u8], padded_plaintext: &[u8]) -> Vec<u8> {
    let (iv, key) = derive_aead_keys(msg_key);
    let mut iv16 = [0u8; 16];
    iv16.copy_from_slice(&iv);
    aes_ctr_xor(&key, &iv16, padded_plaintext)
}

/// Open an AES-CTR sealed message (CTR is symmetric, same operation).
pub fn open(msg_key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    seal(msg_key, ciphertext)
}

pub fn seal_inner(message: &TetraInnerMessage, msg_key: &[u8]) -> Vec<u8> {
    seal(msg_key, &pad_message(&message.encode()))
}

pub fn open_inner(ciphertext: &[u8], msg_key: &[u8]) -> Result<TetraInnerMessage> {
    TetraInnerMessage::decode(&open(msg_key, ciphertext))
}

fn padding_width(pad_len: usize) -> usize {
    if pad_len < 0x81 {
        1
    } else if pad_len <= 0x4000 {
        2
    } else if pad_len <= 0x200000 {
        3
    } else if pad_len <= 0x10000000 {
        4
    } else {
        5
    }
}

fn padding_bytes_with<F>(pad_len: usize, fill_random: F) -> Vec<u8>
where
    F: FnOnce(&mut [u8]),
{
    assert!((2..=0x100000000).contains(&pad_len));
    let width = padding_width(pad_len);
    let random_len = pad_len - width - 1;
    let mut value = random_len as u64;
    let mut out = Vec::with_capacity(pad_len);
    out.push(0x7a); // protobuf field 15, length-delimited

    for index in 0..width {
        let mut byte = (value as u8) & 0x7f;
        value >>= 7;
        if index + 1 < width {
            byte |= 0x80;
        }
        out.push(byte);
    }
    assert_eq!(value, 0, "padding varint exceeds selected width");

    let random_start = out.len();
    out.resize(out.len() + random_len, 0);
    fill_random(&mut out[random_start..]);
    assert_eq!(out.len(), pad_len);
    out
}

fn pad_message_with<F>(plaintext: &[u8], fill_random: F) -> Vec<u8>
where
    F: FnOnce(&mut [u8]),
{
    let n = plaintext.len();
    let mut target = n.checked_add(15).expect("Tetra padding overflow") & !15;
    if target == n {
        return plaintext.to_vec();
    }

    let mut pad_len = target - n;
    if pad_len == 1 {
        target = n.checked_add(17).expect("Tetra padding overflow") & !15;
        pad_len = target - n;
    }

    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(plaintext);
    out.extend_from_slice(&padding_bytes_with(pad_len, fill_random));
    out
}

/// Pad a serialized TetraInnerMessage to a 16-byte boundary. Padding is
/// an unknown length-delimited protobuf field 15 containing random bytes:
/// `0x7a || fixed_width_varint(randomLength) || randomBytes`. Already
/// aligned messages are unchanged. A one-byte shortfall grows by 17 bytes
/// because the padding field needs at least a key and a length byte.
pub fn pad_message(plaintext: &[u8]) -> Vec<u8> {
    pad_message_with(plaintext, |buf| {
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, buf)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratchet_and_aead_roundtrip() {
        let chain = [7u8; 32];
        let (mk1, ck2, idx2) = ratchet_step(&chain, 0);
        assert_eq!(idx2, 1);
        assert_eq!(mk1.len(), 32);
        assert_eq!(ck2.len(), 32);
        // ratchet is deterministic given (chain, index)
        let (mk1b, ck2b, _) = ratchet_step(&chain, 0);
        assert_eq!(mk1, mk1b);
        assert_eq!(ck2, ck2b);
        // a different index yields a different message key
        let (mk2, _, _) = ratchet_step(&ck2, 1);
        assert_ne!(mk1, mk2);

        // AES-CTR seal/open is symmetric and round-trips.
        let padded = pad_message(b"hello tetra");
        let ct = seal(&mk1, &padded);
        assert_ne!(ct, padded);
        let pt = open(&mk1, &ct);
        assert_eq!(pt, padded);

        // indicator is stable per key and differs across keys
        let ind1 = message_key_indicator(&mk1);
        let ind2 = message_key_indicator(&mk2);
        assert_eq!(ind1, message_key_indicator(&mk1));
        assert_ne!(ind1, ind2);
    }

    #[test]
    fn sender_receiver_derive_identical_keys() {
        let alice = NgmIdentity::generate().unwrap();
        let bob = NgmIdentity::generate().unwrap();
        let bob_pub = bob.device_public_compact();
        let alice_pub = alice.device_public_compact();

        let peer = bundle_for(&bob, &bob_pub).unwrap();
        assert_eq!(peer.prekey_sig.len(), 64);
        let (sender, init) = sender_init(&alice, &peer, &alice_pub).unwrap();
        assert_eq!(init.prekey_hash.len(), 16);
        assert_eq!(init.msg_key_ind.len(), 16);

        let receiver = receiver_init(
            bob.kyber_dk(),
            &bob.prekey_scalar(),
            &init.ephemeral_pub,
            &init.kem_encap,
            &init.dst,
        )
        .unwrap();

        assert_eq!(sender.msg_key, receiver.msg_key, "message keys must agree");
        assert_eq!(
            sender.chain_key, receiver.chain_key,
            "chain keys must agree"
        );
        assert_eq!(sender.next_chain_key, receiver.next_chain_key);
        assert_eq!(sender.root_key, receiver.root_key, "root keys must agree");
        // The 64-byte derivation splits into disjoint 32-byte halves.
        // Equal keys would mean the old truncation bug is back.
        assert_ne!(sender.root_key, sender.chain_key, "root != chain");
        assert_eq!(sender.root_key.len(), 32);
        assert_eq!(sender.chain_key.len(), 32);
    }

    #[test]
    fn symmetric_chain_skip_order_and_replay() {
        let initial = [7u8; 32];
        let (expected0, _, _) = ratchet_step(&initial, 0);
        let mut chain = SymmetricChain::new(initial.to_vec());
        assert_eq!(chain.message_key(0, false).unwrap(), expected0);
        assert_eq!(chain.message_key(0, false).unwrap(), expected0);

        chain.message_key(2, false).unwrap();
        chain.message_key(1, true).unwrap();
        assert!(chain.message_key(1, false).is_err());
        assert!(chain.message_key(50_004, false).is_err());
        assert!(chain.message_key(u64::MAX, false).is_err());

    }

    #[test]
    fn session_store_hash_selection_and_promotion() {
        #[derive(Clone)]
        struct State {
            id: u32,
            succeeds: bool,
        }

        fn entry(hash: &'static [u8], id: u32, succeeds: bool) -> SessionEntry<State> {
            SessionEntry {
                prekey_hash: hash.to_vec(),
                state: State { id, succeeds },
            }
        }

        fn open(state: &mut State) -> Result<u32> {
            if state.succeeds {
                Ok(state.id)
            } else {
                Err(IMessageError::Crypto("open failed".into()))
            }
        }

        let mut store = TetraSessionStore::new(entry(b"A", 1, true));
        store.add_session(entry(b"B", 2, true));
        store.add_session(entry(b"C", 3, false));

        assert_eq!(store.open(Some(b"B"), open).unwrap(), 2);
        assert_eq!(store.default_session().state.id, 2);
        assert_eq!(store.open(None, open).unwrap(), 2);

        store.default_session_mut().state.succeeds = false;
        assert_eq!(store.open(None, open).unwrap(), 1);
        assert_eq!(store.default_session().state.id, 1);
        let other_ids: Vec<u32> = store.other_sessions().iter().map(|s| s.state.id).collect();
        assert_eq!(other_ids, &[3, 2]);
        assert!(store.open(Some(b"missing"), open).is_err());

        store.add_session(entry(b"D", 4, true));
        store.add_session(entry(b"E", 5, true));
        store.add_session(entry(b"F", 6, true));
        let other_ids: Vec<u32> = store.other_sessions().iter().map(|s| s.state.id).collect();
        assert_eq!(other_ids, &[5, 6]);
    }

    #[test]
    fn kem_refresh_policy_boundaries() {
        let mut counter = 99;
        increment_kem_counter(&mut counter);
        assert_eq!(counter, 100);
        increment_kem_counter(&mut counter);
        assert_eq!(counter, 100);
        assert!(should_refresh_kem(
            100,
            None,
            std::time::SystemTime::UNIX_EPOCH
        ));
        assert!(should_refresh_kem(
            0,
            None,
            std::time::SystemTime::UNIX_EPOCH
        ));

        let last = std::time::SystemTime::UNIX_EPOCH;
        let exact_week = last + std::time::Duration::from_secs(KEM_REKEY_SECONDS);
        assert!(!should_refresh_kem(0, Some(last), exact_week));
        assert!(should_refresh_kem(
            0,
            Some(last),
            exact_week + std::time::Duration::from_nanos(1),
        ));
        assert!(!should_refresh_kem(
            0,
            Some(exact_week),
            std::time::SystemTime::UNIX_EPOCH,
        ));
    }

    #[test]
    fn dh_ratchet_derives_matching_sessions() {
        let previous_root = [7u8; 32];
        let bob_ecdh = [9u8; 32];
        let bob_public = compact_public(&bob_ecdh);
        let (bob_dk, bob_ek) = MlKem768::generate(&mut rand::rngs::OsRng);

        let alice = dh_ratchet_sender(
            &previous_root,
            &bob_public,
            Some(&bob_ek.as_bytes()[..]),
            b"test-ratchet-dst",
            true,
        )
        .unwrap();
        assert_eq!(alice.public.ecdh_public_key.len(), 32);
        assert_eq!(alice.public.kem_public_key.as_ref().unwrap().len(), 1184);
        assert_eq!(alice.public.kem_encap.as_ref().unwrap().len(), 1088);
        assert_eq!(alice.kem_dk.as_ref().unwrap().len(), 2400);

        let bob = dh_ratchet_receiver(
            &previous_root,
            &bob_ecdh,
            Some(&bob_dk.as_bytes()[..]),
            &alice.public,
            b"test-ratchet-dst",
        )
        .unwrap();
        assert_eq!(alice.session.root_key, bob.root_key);
        assert_eq!(alice.session.chain_key, bob.chain_key);
        assert_eq!(alice.session.msg_key, bob.msg_key);
        assert_eq!(alice.session.msg_key_ind, bob.msg_key_ind);
        assert_eq!(alice.session.next_chain_key, bob.next_chain_key);
        assert_ne!(alice.session.root_key, previous_root);

        assert!(dh_ratchet_receiver(
            &previous_root,
            &bob_ecdh,
            None,
            &alice.public,
            b"test-ratchet-dst",
        )
        .is_err());

        let alice = dh_ratchet_sender(
            &previous_root,
            &bob_public,
            None,
            b"test-ratchet-dst",
            false,
        )
        .unwrap();
        assert!(alice.public.kem_public_key.is_none());
        assert!(alice.public.kem_encap.is_none());
        let bob = dh_ratchet_receiver(
            &previous_root,
            &bob_ecdh,
            None,
            &alice.public,
            b"test-ratchet-dst",
        )
        .unwrap();
        assert_eq!(alice.session.root_key, bob.root_key);
        assert_eq!(alice.session.chain_key, bob.chain_key);
        assert_eq!(alice.session.msg_key, bob.msg_key);
    }

    #[test]
    fn padding_matches_protobuf_random_field() {
        let plain = [0x55u8; 14];
        let got = pad_message_with(&plain, |buf| buf.fill(0xa5));
        assert_eq!(got.len(), 16);
        assert_eq!(&got[..14], &plain);
        assert_eq!(&got[14..], &[0x7a, 0]);

        let plain = [0x55u8; 15];
        let got = pad_message_with(&plain, |buf| buf.fill(0xa5));
        assert_eq!(got.len(), 32);
        assert_eq!(&got[..15], &plain);
        assert_eq!(got[15], 0x7a);
        assert_eq!(got[16], 15);
        assert_eq!(&got[17..], &[0xa5; 15]);

        let plain = [0x55u8; 16];
        let got = pad_message_with(&plain, |_| panic!("aligned input needs no RNG"));
        assert_eq!(got, plain);
    }

    #[test]
    fn padding_varint_width_boundaries() {
        let got = padding_bytes_with(128, |buf| buf.fill(0xa5));
        assert_eq!(got.len(), 128);
        assert_eq!(&got[..2], &[0x7a, 0x7e]);
        assert_eq!(&got[2..], &[0xa5; 126]);

        let got = padding_bytes_with(129, |buf| buf.fill(0xa5));
        assert_eq!(got.len(), 129);
        assert_eq!(&got[..3], &[0x7a, 0xfe, 0x00]);
        assert_eq!(&got[3..], &[0xa5; 126]);
    }

    #[test]
    fn wire_layout_and_roundtrip() {
        let message = TetraWireMessage {
            message_version: Some(13),
            ciphertext: Some(vec![0xbb, 0xcc]),
            signature: Some(vec![0xdd]),
            ecdh_public_key: Some(vec![0xaa]),
            kem_public_key: Some(vec![0xee]),
            kem_encap: Some(vec![0xff]),
            message_index: Some(1),
            used_registered_keys: Some(vec![0x11]),
            message_key_indicator: Some(vec![0x22; 16]),
            message_counter: Some(2),
        };
        let mut want = vec![
            0x08, 0x0d, 0x22, 0x01, 0xaa, 0x12, 0x02, 0xbb, 0xcc, 0x1a, 0x01, 0xdd, 0x2a, 0x01,
            0xee, 0x32, 0x01, 0xff, 0x38, 0x01, 0x42, 0x01, 0x11, 0x4a, 0x10,
        ];
        want.extend_from_slice(&[0x22; 16]);
        want.extend_from_slice(&[0x50, 0x02]);
        let encoded = message.encode();
        assert_eq!(encoded, want);
        assert_eq!(TetraWireMessage::decode(&encoded).unwrap(), message);
        let fields = message.signing_fields(b"auth").unwrap();
        assert_eq!(fields.message_version, 13);
        assert_eq!(fields.message_index, 1);
        assert_eq!(fields.prekeys_bundle_hash, Some(&[0x11][..]));
        assert_eq!(fields.kem_public_key, Some(&[0xee][..]));
        assert_eq!(fields.kem_encap, Some(&[0xff][..]));
        assert!(TetraWireMessage::default().signing_fields(b"auth").is_err());
    }

    #[test]
    fn wire_preserves_empty_and_skips_unknown() {
        let message = TetraWireMessage {
            ciphertext: Some(Vec::new()),
            ..Default::default()
        };
        assert_eq!(message.encode(), &[0x12, 0]);
        assert_eq!(TetraWireMessage::decode(&[0x12, 0]).unwrap(), message);

        let decoded = TetraWireMessage::decode(&[0x98, 0x06, 0x01, 0x08, 0x0d]).unwrap();
        assert_eq!(decoded.message_version, Some(13));
        assert!(TetraWireMessage::decode(&[0x12, 0x02, 0xaa]).is_err());
        assert!(TetraWireMessage::decode(&[0x09, 0x01]).is_err());
    }

    #[test]
    fn wire_sign_verify_and_tamper_rejection() {
        let identity = NgmIdentity::generate().unwrap();
        let mut message = TetraWireMessage {
            message_version: Some(13),
            ciphertext: Some(b"ciphertext".to_vec()),
            ecdh_public_key: Some(vec![0x11; 32]),
            message_index: Some(1),
            message_key_indicator: Some(vec![0x22; 16]),
            ..Default::default()
        };
        message.sign(&identity, b"authenticated data").unwrap();
        assert_eq!(message.signature.as_ref().unwrap().len(), 64);
        assert!(message
            .verify_signature(&identity.device_public_compact(), b"authenticated data")
            .unwrap());

        message.message_counter = Some(99);
        assert!(message
            .verify_signature(&identity.device_public_compact(), b"authenticated data")
            .unwrap());
        assert!(!message
            .verify_signature(&identity.device_public_compact(), b"wrong data")
            .unwrap());
        message.ciphertext = Some(b"changed".to_vec());
        assert!(!message
            .verify_signature(&identity.device_public_compact(), b"authenticated data")
            .unwrap());
    }

    #[test]
    fn inner_seal_open_roundtrip() {
        let message = TetraInnerMessage {
            plaintext: Some(b"hello tetra".to_vec()),
            kt_gossip_data: Some(Vec::new()),
        };
        assert_eq!(message.encode().len(), 15);
        let msg_key = [0x42; 32];
        let sealed = seal_inner(&message, &msg_key);
        assert_eq!(sealed.len() % 16, 0);
        assert_ne!(sealed, message.encode());
        assert_eq!(open_inner(&sealed, &msg_key).unwrap(), message);
    }

    #[test]
    fn signature_layout_matches_formatter() {
        let fields = TetraSigningFields {
            message_version: 0x0102_0304,
            ciphertext: &[0xaa, 0xbb],
            message_key_indicator: &[0xcc; 3],
            ecdh_public_key: &[0xdd; 2],
            message_index: 0x1122_3344,
            authenticated_data: &[0xee, 0xef],
            prekeys_bundle_hash: Some(&[0x12]),
            kem_public_key: Some(&[0x34, 0x56]),
            kem_encap: None,
        };
        let got = signed_message_data(&fields).unwrap();
        let mut want = Vec::from(b"com.apple.Tetra.MessageSignature");
        want.extend_from_slice(&[1, 2, 3, 4]);
        want.extend_from_slice(&[0, 0, 0, 2, 0xaa, 0xbb]);
        want.extend_from_slice(&[0, 0, 0, 2, 0xee, 0xef]);
        want.extend_from_slice(&[0xcc; 3]);
        want.extend_from_slice(&[0xdd; 2]);
        want.extend_from_slice(&[0x44, 0x33, 0x22, 0x11]);
        want.extend_from_slice(&[0, 0, 0, 2, 0x34, 0x56]);
        want.extend_from_slice(&[0, 0, 0, 0]);
        want.extend_from_slice(&[0, 1, 0x12]);
        assert_eq!(got, want);
    }

    #[test]
    fn apple_signature_layout_matches_vector() {
        let fields = TetraSigningFields {
            message_version: 13,
            ciphertext: &[0xaa, 0xbb],
            message_key_indicator: &[0xcc; 16],
            ecdh_public_key: &[
                0xf6, 0xad, 0xd9, 0xfc, 0x72, 0x3b, 0xb4, 0xbe, 0xbf, 0xc3, 0x85, 0xff, 0x53, 0x66,
                0xa3, 0x9e, 0x50, 0x22, 0x3d, 0xec, 0x5c, 0xa4, 0x9e, 0xb9, 0x68, 0x40, 0xe8, 0xd2,
                0xc3, 0x83, 0xdf, 0x8b,
            ],
            message_index: 0x1122_3344,
            authenticated_data: &[0xee, 0xef],
            prekeys_bundle_hash: Some(&[0x04, 0x05]),
            kem_public_key: None,
            kem_encap: Some(&[0x01, 0x02, 0x03]),
        };
        assert_eq!(
            hex::encode(signed_message_data(&fields).unwrap()),
            "636f6d2e6170706c652e54657472612e4d6573736167655369676e61747572650000000d00000002aabb00000002eeefccccccccccccccccccccccccccccccccf6add9fc723bb4bebfc385ff5366a39e50223dec5ca49eb96840e8d2c383df8b44332211000000000000000301020300020405"
        );
    }

    #[test]
    fn signature_rejects_short_length_overflow() {
        let oversized = vec![0u8; 65_536];
        let fields = TetraSigningFields {
            message_version: 0,
            ciphertext: &[],
            message_key_indicator: &[],
            ecdh_public_key: &[],
            message_index: 0,
            authenticated_data: &[],
            prekeys_bundle_hash: Some(&oversized),
            kem_public_key: None,
            kem_encap: None,
        };
        assert!(signed_message_data(&fields).is_err());
    }

    #[test]
    fn kdf_matches_independent_vectors() {
        let previous_root: Vec<u8> = (0u8..32).collect();
        let ecdh_ss: Vec<u8> = (32u8..64).collect();
        let kem_ss: Vec<u8> = (64u8..96).collect();
        let (root, chain) = derive_root_chain(
            &previous_root,
            &ecdh_ss,
            &kem_ss,
            b"TetraStart-test-conversation",
        );
        assert_eq!(
            hex::encode(&root),
            "0ae753303e99841c88b99f74e40bd46543aa7f6fdf97c95d537a160c13e1ad8a"
        );
        assert_eq!(
            hex::encode(&chain),
            "6119e19dd7168f198d7dbb91be4c928c2d4b7fb8a68cc2c7c0a600b2cf5c467a"
        );

        let (msg_key, next_chain, next_index) = ratchet_step(&chain, 0);
        assert_eq!(next_index, 1);
        assert_eq!(msg_key.len(), 32);
        assert_eq!(next_chain.len(), 32);
        assert_ne!(msg_key, next_chain);
        let ind = message_key_indicator(&msg_key);
        assert_eq!(ind.len(), 16);
        assert_eq!(
            ind,
            hkdf_bytes(&msg_key, b"Tetra-v1.0-SymmetricLayer-MessageKeyIndicator", 16)
        );

        let (iv, key) = derive_aead_keys(&msg_key);
        assert_eq!(iv.len(), 16);
        assert_eq!(key.len(), 32);
        let id = NgmIdentity::generate().unwrap();
        let pre_x = id.prekey_public_compact();
        let pre_raw64 = id.prekey_public_raw64();
        let mut expected_reg = sha2::Sha384::new();
        use sha2::Digest;
        expected_reg.update(&pre_raw64);
        expected_reg.update(&[0x11; 32]);
        expected_reg.update(&[0x22; 64]);
        assert_eq!(
            registration_hash(&pre_x, &[0x11; 32], &[0x22; 64]).unwrap(),
            expected_reg.finalize()[..16]
        );
    }

    #[test]
    fn apple_root_chain_matches_vector() {
        let previous_root: Vec<u8> = (0u8..32).collect();
        let ecdh_ss: Vec<u8> = (32u8..64).collect();
        let kem_ss: Vec<u8> = (64u8..96).collect();
        let (root, chain) = derive_root_chain(
            &previous_root,
            &ecdh_ss,
            &kem_ss,
            b"TetraStart-test-conversation",
        );
        assert_eq!(
            hex::encode(root),
            "0ae753303e99841c88b99f74e40bd46543aa7f6fdf97c95d537a160c13e1ad8a"
        );
        assert_eq!(
            hex::encode(chain),
            "6119e19dd7168f198d7dbb91be4c928c2d4b7fb8a68cc2c7c0a600b2cf5c467a"
        );
    }

    #[test]
    fn ios_hkdf_matches_reference_vector() {
        let key: Vec<u8> = (0u8..32).collect();
        assert_eq!(
            hex::encode(hkdf_full(&key, SYMMETRIC_LAYER_DOMAIN)),
            "91e168644bb0a4ccac62bd0ebda428dfe8ccaf768727ea68f759e9e70a62e720776183d3a19de140a209b958175b2849"
        );
    }

    #[test]
    fn ios_aead_matches_reference_vector() {
        let key: Vec<u8> = (0u8..32).collect();
        let (iv, aead) = derive_aead_keys(&key);
        assert_eq!(hex::encode(iv), "93bd76ad5abc1b20a12bdb25742caf8d");
        assert_eq!(
            hex::encode(aead),
            "eea72bac3379ff96c7d5841af8af50e4eb25d7a946ba6e837f75ea1f8e0f6c8a"
        );
        let plaintext: Vec<u8> = (0u8..32).collect();
        assert_eq!(
            hex::encode(seal(&key, &plaintext)),
            "dc3b58ff4a1969710db82b5f3a8823f6395ed00b3f308d6c7980c3222c1983f4"
        );
    }

    #[test]
    fn root_chain_split_is_disjoint_halves() {
        let full: Vec<u8> = (0u8..64).collect();
        let (root, chain) = split_root_chain(&full);
        assert_eq!(root, (0u8..32).collect::<Vec<u8>>());
        assert_eq!(chain, (32u8..64).collect::<Vec<u8>>());
    }
}
