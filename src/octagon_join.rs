//! Octagon / Cuttlefish trust-circle operations on `com.apple.security.keychain`.
//!
//! Implements:
//! - P-384 signing + encryption peer identity (`OctagonPeerIdentity`)
//! - Octagon peer ID derivation: `"SHA256:" + base64(SHA256(perm_info || perm_sig))`
//! - TPPB ECDSA-P384-SHA384 signatures over `type_prefix || protobuf_bytes`
//! - `CuttlefishEstablishRequest` and `CuttlefishJoinWithVoucherRequest` builders
//! - Signed IES-wrapped `TlkShare` builder and verifier.

use crate::cloudkit_proto::{
    Bottle, CuttlefishEstablishRequest, CuttlefishJoinWithVoucherRequest, CuttlefishPeer,
    CuttlefishSerializedKey, FunctionInvokeRequest, PeerDynamicInfo, PeerPermanentInfo,
    PeerStableInfo, SignedInfo, TlkShare, ViewKeys, Voucher,
};
use crate::error::{IMessageError, Result};
use crate::escrow::seal_ot_bottle;
use crate::keychain::SivKey;
use crate::keychain_recovery::{encode_ies_nskeyed_archive, ies_encrypt_p384};
use crate::p384;
use base64::Engine as _;
use prost::Message;
use rand::RngCore;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING,
};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// CloudKit container identifier for iCloud Keychain / Octagon Cuttlefish.
pub const KEYCHAIN_CONTAINER: &str = "com.apple.security.keychain";
/// CloudKit Code service name for Cuttlefish RPCs.
pub const CUTTLEFISH_SERVICE: &str = "Cuttlefish";
/// Cuttlefish RPC function name for establishing a new trust circle.
pub const CUTTLEFISH_FN_ESTABLISH: &str = "establish";
/// Cuttlefish RPC function name for joining an existing circle with a voucher.
pub const CUTTLEFISH_FN_JOIN_WITH_VOUCHER: &str = "joinWithVoucher";
/// Cuttlefish RPC function name for listing viable escrow bottles (`OTBottle`s).
pub const CUTTLEFISH_FN_FETCH_VIABLE_BOTTLES: &str = "fetchViableBottles";
/// Cuttlefish RPC function name for fetching recoverable CKKS TLK shares for a peer.
pub const CUTTLEFISH_FN_FETCH_RECOVERABLE_TLK_SHARES: &str = "fetchRecoverableTLKShares";
/// Elliptic curve identifier for NIST P-384 in `TlkShare.curve` (`SFEllipticCurveNistp384`).
pub const CURVE_P384: u64 = 4;

/// TrustedPeers (`TPPB`) signature domain prefixes prepended to protobuf bytes
/// before ECDSA-P384-SHA384 signing (`type || protobuf_bytes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TppbSignatureDomain {
    PermanentInfo,
    StableInfo,
    DynamicInfo,
    Voucher,
    Bottle,
    TlkShare,
}

impl TppbSignatureDomain {
    /// Domain separator bytes prepended to the serialized protobuf payload.
    pub fn prefix_bytes(&self) -> &'static [u8] {
        match self {
            Self::PermanentInfo => b"TPPeerPermanentInfo",
            Self::StableInfo => b"TPPeerStableInfo",
            Self::DynamicInfo => b"TPPeerDynamicInfo",
            Self::Voucher => b"TPVoucher",
            Self::Bottle => b"OTBottle",
            Self::TlkShare => b"CKKSTLKShare",
        }
    }
}

/// P-384 signing and encryption peer identity for an Octagon device peer.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OctagonPeerIdentity {
    signing_private_scalar: Vec<u8>,
    #[zeroize(skip)]
    signing_public_key: Vec<u8>,
    encryption_private_scalar: Vec<u8>,
    #[zeroize(skip)]
    encryption_public_key: Vec<u8>,
    signing_pkcs8: Vec<u8>,
}

impl fmt::Debug for OctagonPeerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OctagonPeerIdentity")
            .field("signing_public_len", &self.signing_public_key.len())
            .field("encryption_public_len", &self.encryption_public_key.len())
            .field("private_keys", &"<redacted>")
            .finish()
    }
}

impl OctagonPeerIdentity {
    /// Generate a fresh P-384 signing + encryption peer identity using OS entropy.
    pub fn generate() -> Result<Self> {
        let mut sig_scalar = [0u8; 48];
        let mut enc_scalar = [0u8; 48];
        rand::rngs::OsRng.fill_bytes(&mut sig_scalar);
        rand::rngs::OsRng.fill_bytes(&mut enc_scalar);
        // Ensure scalars are non-zero and safely below curve order n.
        sig_scalar[0] &= 0x7F;
        enc_scalar[0] &= 0x7F;
        if sig_scalar.iter().all(|&b| b == 0) {
            sig_scalar[47] = 1;
        }
        if enc_scalar.iter().all(|&b| b == 0) {
            enc_scalar[47] = 1;
        }
        let res = Self::from_scalars(&sig_scalar, &enc_scalar);
        sig_scalar.zeroize();
        enc_scalar.zeroize();
        res
    }

    /// Construct an [`OctagonPeerIdentity`] from raw 48-byte P-384 scalars or
    /// 145-byte Apple X9.63 EC key blobs.
    pub fn from_scalars(signing_key: &[u8], encryption_key: &[u8]) -> Result<Self> {
        let signing_private_scalar = p384::priv_scalar_from_apple(signing_key)?;
        let encryption_private_scalar = p384::priv_scalar_from_apple(encryption_key)?;
        let signing_public_key = p384::public_from_scalar(&signing_private_scalar);
        let encryption_public_key = p384::public_from_scalar(&encryption_private_scalar);
        if signing_public_key.len() != 97 || encryption_public_key.len() != 97 {
            return Err(IMessageError::Crypto(
                "invalid P-384 private scalar (point at infinity)".into(),
            ));
        }

        let signing_pkcs8 = encode_p384_pkcs8(&signing_private_scalar, &signing_public_key);
        // Validate that ring accepts the PKCS#8 keypair and public key matches.
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &signing_pkcs8, &rng)
            .map_err(|e| IMessageError::Crypto(format!("P-384 signing keypair init: {e}")))?;
        if kp.public_key().as_ref() != signing_public_key.as_slice() {
            return Err(IMessageError::Crypto(
                "P-384 PKCS#8 public key mismatch".into(),
            ));
        }

        Ok(Self {
            signing_private_scalar,
            signing_public_key,
            encryption_private_scalar,
            encryption_public_key,
            signing_pkcs8,
        })
    }

    /// 97-byte uncompressed P-384 signing public key (`0x04 || x || y`).
    pub fn signing_public_key(&self) -> &[u8] {
        &self.signing_public_key
    }

    /// 97-byte uncompressed P-384 encryption public key (`0x04 || x || y`).
    pub fn encryption_public_key(&self) -> &[u8] {
        &self.encryption_public_key
    }

    /// 48-byte raw P-384 signing private scalar.
    pub fn signing_private_scalar(&self) -> &[u8] {
        &self.signing_private_scalar
    }

    /// 48-byte raw P-384 encryption private scalar.
    pub fn encryption_private_scalar(&self) -> &[u8] {
        &self.encryption_private_scalar
    }

    /// 145-byte Apple X9.63 signing key blob (`0x04 || x || y || d`).
    pub fn signing_apple_x963(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(145);
        out.extend_from_slice(&self.signing_public_key);
        out.extend_from_slice(&self.signing_private_scalar);
        out
    }

    /// 145-byte Apple X9.63 encryption key blob (`0x04 || x || y || d`).
    pub fn encryption_apple_x963(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(145);
        out.extend_from_slice(&self.encryption_public_key);
        out.extend_from_slice(&self.encryption_private_scalar);
        out
    }

    /// Sign `domain.prefix_bytes() || protobuf_bytes` using ECDSA-P384-SHA384
    /// (ASN.1 DER signature).
    pub fn sign_tppb(&self, domain: TppbSignatureDomain, protobuf_bytes: &[u8]) -> Result<Vec<u8>> {
        self.sign_tppb_raw(domain.prefix_bytes(), protobuf_bytes)
    }

    /// Sign `type_prefix || payload` with ECDSA-P384-SHA384.
    pub fn sign_tppb_raw(&self, type_prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        let mut msg = Vec::with_capacity(type_prefix.len() + payload.len());
        msg.extend_from_slice(type_prefix);
        msg.extend_from_slice(payload);
        self.sign_raw(&msg)
    }

    /// Sign raw bytes directly using ECDSA-P384-SHA384.
    pub fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            &self.signing_pkcs8,
            &rng,
        )
        .map_err(|e| IMessageError::Crypto(format!("P-384 signing keypair: {e}")))?;
        let sig = kp
            .sign(&rng, message)
            .map_err(|_| IMessageError::Crypto("ECDSA-P384-SHA384 sign failed".into()))?;
        Ok(sig.as_ref().to_vec())
    }
}

/// Verify a TPPB ECDSA-P384-SHA384 signature over `domain.prefix_bytes() || protobuf_bytes`.
pub fn verify_tppb(
    signing_public_key: &[u8],
    domain: TppbSignatureDomain,
    protobuf_bytes: &[u8],
    signature: &[u8],
) -> Result<()> {
    verify_tppb_raw(signing_public_key, domain.prefix_bytes(), protobuf_bytes, signature)
}

/// Verify an ECDSA-P384-SHA384 signature over `type_prefix || payload`.
pub fn verify_tppb_raw(
    signing_public_key: &[u8],
    type_prefix: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<()> {
    let mut msg = Vec::with_capacity(type_prefix.len() + payload.len());
    msg.extend_from_slice(type_prefix);
    msg.extend_from_slice(payload);
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, signing_public_key)
        .verify(&msg, signature)
        .map_err(|_| IMessageError::Crypto("TPPB ECDSA-P384-SHA384 verification failed".into()))
}

/// Compute the canonical Octagon peer identifier:
/// `"SHA256:" + base64(SHA256(perm_info || perm_sig))`.
pub fn compute_peer_id(permanent_info_bytes: &[u8], permanent_info_sig: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(permanent_info_bytes);
    h.update(permanent_info_sig);
    let digest = h.finalize();
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// Build and sign a `PeerPermanentInfo`, returning `(peer_id, SignedInfo)`.
pub fn build_signed_permanent_info(
    identity: &OctagonPeerIdentity,
    epoch: u64,
    machine_id: &str,
    model_id: &str,
    creation_time: u64,
) -> Result<(String, SignedInfo)> {
    let perm = PeerPermanentInfo {
        epoch: Some(epoch),
        signing_key: Some(identity.signing_public_key().to_vec()),
        encryption_key: Some(identity.encryption_public_key().to_vec()),
        machine_id: Some(machine_id.to_string()),
        model_id: Some(model_id.to_string()),
        creation_time: Some(creation_time),
    };
    let info = perm.encode_to_vec();
    let signature = identity.sign_tppb(TppbSignatureDomain::PermanentInfo, &info)?;
    let peer_id = compute_peer_id(&info, &signature);
    Ok((
        peer_id,
        SignedInfo {
            info: Some(info),
            signature: Some(signature),
        },
    ))
}

/// Sign a [`PeerStableInfo`] protobuf into a [`SignedInfo`].
pub fn build_signed_stable_info(
    identity: &OctagonPeerIdentity,
    stable: &PeerStableInfo,
) -> Result<SignedInfo> {
    let info = stable.encode_to_vec();
    let signature = identity.sign_tppb(TppbSignatureDomain::StableInfo, &info)?;
    Ok(SignedInfo {
        info: Some(info),
        signature: Some(signature),
    })
}

/// Sign a [`PeerDynamicInfo`] protobuf into a [`SignedInfo`].
pub fn build_signed_dynamic_info(
    identity: &OctagonPeerIdentity,
    dynamic: &PeerDynamicInfo,
) -> Result<SignedInfo> {
    let info = dynamic.encode_to_vec();
    let signature = identity.sign_tppb(TppbSignatureDomain::DynamicInfo, &info)?;
    Ok(SignedInfo {
        info: Some(info),
        signature: Some(signature),
    })
}

/// Build a sponsor-signed trust-circle [`Voucher`] authorizing `beneficiary_peer_id`.
pub fn build_signed_voucher(
    sponsor_identity: &OctagonPeerIdentity,
    beneficiary_peer_id: &str,
    sponsor_peer_id: &str,
    reason: u32,
) -> Result<SignedInfo> {
    let voucher = Voucher {
        reason: Some(reason),
        beneficiary: Some(beneficiary_peer_id.to_string()),
        sponsor: Some(sponsor_peer_id.to_string()),
    };
    let info = voucher.encode_to_vec();
    let signature = sponsor_identity.sign_tppb(TppbSignatureDomain::Voucher, &info)?;
    Ok(SignedInfo {
        info: Some(info),
        signature: Some(signature),
    })
}

/// Strictly verify a [`CuttlefishPeer`]: checks peer ID hash binding plus
/// ECDSA-P384-SHA384 signatures on `permanentInfo`, `stableInfo`, and `dynamicInfo`.
pub fn verify_cuttlefish_peer(peer: &CuttlefishPeer) -> Result<PeerPermanentInfo> {
    let perm_signed = peer
        .permanent_info
        .as_ref()
        .ok_or_else(|| IMessageError::Protocol("CuttlefishPeer missing permanentInfo".into()))?;
    let perm_bytes = perm_signed
        .info
        .as_deref()
        .ok_or_else(|| IMessageError::Protocol("permanentInfo missing info bytes".into()))?;
    let perm_sig = perm_signed
        .signature
        .as_deref()
        .ok_or_else(|| IMessageError::Protocol("permanentInfo missing signature".into()))?;

    let computed_id = compute_peer_id(perm_bytes, perm_sig);
    if peer.hash.as_deref() != Some(computed_id.as_str()) {
        return Err(IMessageError::Protocol(format!(
            "CuttlefishPeer hash mismatch (expected {computed_id})"
        )));
    }

    let perm = PeerPermanentInfo::decode(perm_bytes)
        .map_err(|e| IMessageError::Protocol(format!("decode PeerPermanentInfo: {e}")))?;
    let signing_pub = perm
        .signing_key
        .as_deref()
        .ok_or_else(|| IMessageError::Protocol("PeerPermanentInfo missing signingKey".into()))?;

    verify_tppb(signing_pub, TppbSignatureDomain::PermanentInfo, perm_bytes, perm_sig)?;

    if let Some(stable) = peer.stable_info.as_ref() {
        let info = stable
            .info
            .as_deref()
            .ok_or_else(|| IMessageError::Protocol("stableInfo missing info bytes".into()))?;
        let sig = stable
            .signature
            .as_deref()
            .ok_or_else(|| IMessageError::Protocol("stableInfo missing signature".into()))?;
        verify_tppb(signing_pub, TppbSignatureDomain::StableInfo, info, sig)?;
    }

    if let Some(dynamic) = peer.dynamic_info.as_ref() {
        let info = dynamic
            .info
            .as_deref()
            .ok_or_else(|| IMessageError::Protocol("dynamicInfo missing info bytes".into()))?;
        let sig = dynamic
            .signature
            .as_deref()
            .ok_or_else(|| IMessageError::Protocol("dynamicInfo missing signature".into()))?;
        verify_tppb(signing_pub, TppbSignatureDomain::DynamicInfo, info, sig)?;
    }

    Ok(perm)
}

/// Canonical signing payload for a Cuttlefish [`TlkShare`] (binds curve, epoch,
/// key_id, poisoned, receiver, receiver_public_encryption_key, sender, service,
/// version, and wrapped_key).
fn tlk_share_signing_bytes(share: &TlkShare) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&share.version.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&share.curve.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&share.epoch.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&share.poisoned.unwrap_or(0).to_be_bytes());
    for field in [
        share.service.as_deref().unwrap_or(""),
        share.key_id.as_deref().unwrap_or(""),
        share.sender.as_deref().unwrap_or(""),
        share.receiver.as_deref().unwrap_or(""),
        share.receiver_public_encryption_key.as_deref().unwrap_or(""),
        share.wrapped_key.as_deref().unwrap_or(""),
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// Build an IES-encrypted, ECDSA-P384-SHA384 signed [`TlkShare`] sharing a
/// 64-byte CKKS zone TLK with `receiver_enc_public_key`.
#[allow(clippy::too_many_arguments)]
pub fn build_ies_tlk_share(
    sender_identity: &OctagonPeerIdentity,
    sender_peer_id: &str,
    receiver_peer_id: &str,
    receiver_enc_public_key: &[u8],
    service: &str,
    key_id: &str,
    tlk: &SivKey,
    epoch: u64,
) -> Result<TlkShare> {
    let serialized = CuttlefishSerializedKey {
        uuid: Some(key_id.to_string()),
        zone_name: Some(service.to_string()),
        keyclass: Some("tlk".to_string()),
        key: Some(tlk.as_bytes().to_vec()),
    };
    let mut payload = serialized.encode_to_vec();
    let ies = ies_encrypt_p384(receiver_enc_public_key, &payload)?;
    payload.zeroize();

    let archive = encode_ies_nskeyed_archive(&ies)?;
    let b64 = base64::engine::general_purpose::STANDARD;

    let mut share = TlkShare {
        service: Some(service.to_string()),
        curve: Some(CURVE_P384),
        epoch: Some(epoch),
        key_id: Some(key_id.to_string()),
        poisoned: Some(0),
        receiver: Some(receiver_peer_id.to_string()),
        receiver_public_encryption_key: Some(b64.encode(receiver_enc_public_key)),
        sender: Some(sender_peer_id.to_string()),
        signature: None,
        version: Some(0),
        wrapped_key: Some(b64.encode(&archive)),
    };

    let signing_bytes = tlk_share_signing_bytes(&share);
    let sig = sender_identity.sign_tppb(TppbSignatureDomain::TlkShare, &signing_bytes)?;
    share.signature = Some(b64.encode(sig));
    Ok(share)
}

/// Verify the sender's ECDSA-P384-SHA384 signature on a [`TlkShare`].
pub fn verify_tlk_share_signature(
    share: &TlkShare,
    sender_signing_public_key: &[u8],
) -> Result<()> {
    let sig_b64 = share
        .signature
        .as_deref()
        .ok_or_else(|| IMessageError::Crypto("TlkShare missing signature".into()))?;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|e| IMessageError::Crypto(format!("TlkShare signature base64: {e}")))?;
    let signing_bytes = tlk_share_signing_bytes(share);
    verify_tppb(
        sender_signing_public_key,
        TppbSignatureDomain::TlkShare,
        &signing_bytes,
        &sig,
    )
}

/// Build a signed Cuttlefish [`Bottle`] wrapping the peer's keys under `bottle_entropy`.
pub fn build_signed_bottle(
    identity: &OctagonPeerIdentity,
    peer_id: &str,
    bottle_id: &str,
    bottle_entropy: &[u8],
) -> Result<Bottle> {
    let mut sig_x963 = identity.signing_apple_x963();
    let mut enc_x963 = identity.encryption_apple_x963();
    let ot_bottle = seal_ot_bottle(
        peer_id,
        bottle_id,
        &sig_x963,
        &enc_x963,
        bottle_entropy,
        Some(identity.signing_public_key()),
        Some(identity.encryption_public_key()),
    )?;
    sig_x963.zeroize();
    enc_x963.zeroize();

    let raw_bottle = ot_bottle.encode_to_vec();
    let peer_sig = identity.sign_raw(&raw_bottle)?;
    let escrow_sig = identity.sign_raw(&raw_bottle)?;

    Ok(Bottle {
        bottle: Some(raw_bottle),
        escrowed_signing_key: Some(identity.signing_public_key().to_vec()),
        escrowed_key_signature: Some(escrow_sig),
        peer_key_signature: Some(peer_sig),
        peer_id: Some(peer_id.to_string()),
        bottle_id: Some(bottle_id.to_string()),
    })
}

/// Parameters for [`build_establish_request`].
#[derive(Clone, Debug)]
pub struct EstablishParams {
    pub epoch: u64,
    pub machine_id: String,
    pub model_id: String,
    pub os_version: String,
    pub device_name: String,
    pub serial_number: String,
    pub creation_time: u64,
    pub bottle_id: String,
    pub bottle_entropy: Vec<u8>,
    pub view_keys: Vec<ViewKeys>,
    pub shares: Vec<TlkShare>,
}

/// Build a signed [`CuttlefishEstablishRequest`] to create a new Octagon trust
/// circle.
pub fn build_establish_request(
    identity: &OctagonPeerIdentity,
    params: &EstablishParams,
) -> Result<(String, CuttlefishEstablishRequest)> {
    let (peer_id, perm_signed) = build_signed_permanent_info(
        identity,
        params.epoch,
        &params.machine_id,
        &params.model_id,
        params.creation_time,
    )?;

    let stable = PeerStableInfo {
        clock: Some(1),
        os_version: Some(params.os_version.clone()),
        device_name: Some(params.device_name.clone()),
        serial_number: Some(params.serial_number.clone()),
        ..Default::default()
    };
    let stable_signed = build_signed_stable_info(identity, &stable)?;

    let dynamic = PeerDynamicInfo {
        clock: Some(1),
        includeds: vec![peer_id.clone()],
        ..Default::default()
    };
    let dynamic_signed = build_signed_dynamic_info(identity, &dynamic)?;

    let peer = CuttlefishPeer {
        hash: Some(peer_id.clone()),
        permanent_info: Some(perm_signed),
        stable_info: Some(stable_signed),
        dynamic_info: Some(dynamic_signed),
        voucher: None,
    };

    let bottle = build_signed_bottle(
        identity,
        &peer_id,
        &params.bottle_id,
        &params.bottle_entropy,
    )?;

    Ok((
        peer_id,
        CuttlefishEstablishRequest {
            peer: Some(peer),
            bottle: Some(bottle),
            keys: params.view_keys.clone(),
            shares: params.shares.clone(),
        },
    ))
}

/// Parameters for [`build_join_with_voucher_request`].
#[derive(Clone, Debug)]
pub struct JoinWithVoucherParams {
    pub restore_point: Option<String>,
    pub epoch: u64,
    pub clock: u64,
    pub machine_id: String,
    pub model_id: String,
    pub os_version: String,
    pub device_name: String,
    pub serial_number: String,
    pub creation_time: u64,
    pub sponsor_peer_id: String,
    pub voucher_reason: u32,
    pub included_peers: Vec<String>,
    pub bottle_id: String,
    pub bottle_entropy: Vec<u8>,
    pub view_keys: Vec<ViewKeys>,
    pub shares: Vec<TlkShare>,
}

/// Build a signed [`CuttlefishJoinWithVoucherRequest`] where `sponsor_identity`
/// vouches for the joining `identity`.
pub fn build_join_with_voucher_request(
    identity: &OctagonPeerIdentity,
    sponsor_identity: &OctagonPeerIdentity,
    params: &JoinWithVoucherParams,
) -> Result<(String, CuttlefishJoinWithVoucherRequest)> {
    let (peer_id, perm_signed) = build_signed_permanent_info(
        identity,
        params.epoch,
        &params.machine_id,
        &params.model_id,
        params.creation_time,
    )?;

    let stable = PeerStableInfo {
        clock: Some(params.clock),
        os_version: Some(params.os_version.clone()),
        device_name: Some(params.device_name.clone()),
        serial_number: Some(params.serial_number.clone()),
        ..Default::default()
    };
    let stable_signed = build_signed_stable_info(identity, &stable)?;

    let mut includeds = params.included_peers.clone();
    if !includeds.contains(&peer_id) {
        includeds.push(peer_id.clone());
    }
    if !includeds.contains(&params.sponsor_peer_id) {
        includeds.push(params.sponsor_peer_id.clone());
    }
    let dynamic = PeerDynamicInfo {
        clock: Some(params.clock),
        includeds,
        ..Default::default()
    };
    let dynamic_signed = build_signed_dynamic_info(identity, &dynamic)?;

    let voucher_signed = build_signed_voucher(
        sponsor_identity,
        &peer_id,
        &params.sponsor_peer_id,
        params.voucher_reason,
    )?;

    let peer = CuttlefishPeer {
        hash: Some(peer_id.clone()),
        permanent_info: Some(perm_signed),
        stable_info: Some(stable_signed),
        dynamic_info: Some(dynamic_signed),
        voucher: Some(voucher_signed),
    };

    let bottle = build_signed_bottle(
        identity,
        &peer_id,
        &params.bottle_id,
        &params.bottle_entropy,
    )?;

    Ok((
        peer_id,
        CuttlefishJoinWithVoucherRequest {
            restore_point: params.restore_point.clone(),
            peer: Some(peer),
            bottle: Some(bottle),
            shares: params.shares.clone(),
            keys: params.view_keys.clone(),
        },
    ))
}

/// Wrap a serialized Cuttlefish request (`establish`, `joinWithVoucher`,
/// `fetchViableBottles`, `fetchRecoverableTLKShares`) into a CloudKit
/// [`FunctionInvokeRequest`].
pub fn encode_function_invoke_request(
    function_name: &str,
    payload_bytes: Vec<u8>,
) -> FunctionInvokeRequest {
    FunctionInvokeRequest {
        service: Some(CUTTLEFISH_SERVICE.to_string()),
        name: Some(function_name.to_string()),
        parameters: Some(payload_bytes),
    }
}

/// Build a CloudKit [`FunctionInvokeRequest`] for `Cuttlefish/fetchViableBottles`.
pub fn encode_fetch_viable_bottles_invoke(
    flow_id: &str,
    device_session_id: &str,
) -> FunctionInvokeRequest {
    encode_function_invoke_request(
        CUTTLEFISH_FN_FETCH_VIABLE_BOTTLES,
        crate::cloudkit::encode_fetch_viable_bottles_request(flow_id, device_session_id),
    )
}

// ---------------------------------------------------------------------------
// Minimal RFC 5958 PKCS#8 v1 DER encoder for NIST P-384 (secp384r1)
// ---------------------------------------------------------------------------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() <= 0xFF {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push((content.len() & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Encode a 48-byte P-384 private scalar + 97-byte uncompressed public key as
/// RFC 5958 PKCS#8 v1 DER accepted by `ring::signature::EcdsaKeyPair::from_pkcs8`.
fn encode_p384_pkcs8(priv_scalar: &[u8], pub_uncompressed: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier: SEQUENCE { OID 1.2.840.10045.2.1, OID 1.3.132.0.34 }
    let oid_ec_pub = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    let oid_secp384r1 = der_tlv(0x06, &[0x2b, 0x81, 0x04, 0x00, 0x22]);
    let mut alg_inner = Vec::new();
    alg_inner.extend_from_slice(&oid_ec_pub);
    alg_inner.extend_from_slice(&oid_secp384r1);
    let alg_id = der_tlv(0x30, &alg_inner);

    // ECPrivateKey (RFC 5915): SEQUENCE { INTEGER 1, OCTET STRING priv(48), [1] BIT STRING (00 || pub) }
    let mut pub_bits = Vec::with_capacity(1 + pub_uncompressed.len());
    pub_bits.push(0x00);
    pub_bits.extend_from_slice(pub_uncompressed);
    let pub_bit_string = der_tlv(0x03, &pub_bits);
    let pub_ctx1 = der_tlv(0xA1, &pub_bit_string);

    let mut ec_priv_inner = Vec::new();
    ec_priv_inner.extend_from_slice(&der_tlv(0x02, &[0x01]));
    ec_priv_inner.extend_from_slice(&der_tlv(0x04, priv_scalar));
    ec_priv_inner.extend_from_slice(&pub_ctx1);
    let ec_priv_seq = der_tlv(0x30, &ec_priv_inner);

    // PrivateKeyInfo: SEQUENCE { INTEGER 0, alg_id, OCTET STRING ec_priv_seq }
    let mut pkcs8_inner = Vec::new();
    pkcs8_inner.extend_from_slice(&der_tlv(0x02, &[0x00]));
    pkcs8_inner.extend_from_slice(&alg_id);
    pkcs8_inner.extend_from_slice(&der_tlv(0x04, &ec_priv_seq));
    der_tlv(0x30, &pkcs8_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escrow::{decrypt_ot_bottle, verify_bottle_signatures};
    use crate::keychain_recovery::unwrap_tlk_share;

    #[test]
    fn establish_and_join_with_voucher_verify_all_signatures_and_tlk_shares() {
        let sponsor = OctagonPeerIdentity::generate().unwrap();
        let joiner = OctagonPeerIdentity::generate().unwrap();

        let (sponsor_id, establish_req) = build_establish_request(
            &sponsor,
            &EstablishParams {
                epoch: 1,
                machine_id: "MID-SPONSOR".into(),
                model_id: "MacBookPro18,3".into(),
                os_version: "macOS 15.0".into(),
                device_name: "Sponsor Mac".into(),
                serial_number: "C02SPONSOR".into(),
                creation_time: 1_700_000_000,
                bottle_id: "bottle-sponsor".into(),
                bottle_entropy: vec![0xA5; 32],
                view_keys: vec![],
                shares: vec![],
            },
        )
        .unwrap();

        assert!(sponsor_id.starts_with("SHA256:"));
        let sponsor_peer = establish_req.peer.as_ref().unwrap();
        let sponsor_perm = verify_cuttlefish_peer(sponsor_peer).unwrap();
        assert_eq!(sponsor_perm.machine_id.as_deref(), Some("MID-SPONSOR"));

        // Verify bottle signature and decrypt OTBottle.
        let sponsor_bottle = establish_req.bottle.as_ref().unwrap();
        let inner_ot =
            verify_bottle_signatures(sponsor_bottle, sponsor.signing_public_key()).unwrap();
        let recovered = decrypt_ot_bottle(&inner_ot, &[0xA5; 32]).unwrap();
        assert_eq!(recovered.peer_id, sponsor_id);

        // Build joinWithVoucher + IES-wrapped TlkShare from sponsor to joiner.
        let tlk = SivKey::generate_256();
        let (joiner_id, join_req) = build_join_with_voucher_request(
            &joiner,
            &sponsor,
            &JoinWithVoucherParams {
                restore_point: Some("rp-1".into()),
                epoch: 1,
                clock: 2,
                machine_id: "MID-JOINER".into(),
                model_id: "Mac14,2".into(),
                os_version: "macOS 15.0".into(),
                device_name: "Joiner Mac".into(),
                serial_number: "C02JOINER".into(),
                creation_time: 1_700_000_100,
                sponsor_peer_id: sponsor_id.clone(),
                voucher_reason: 1,
                included_peers: vec![sponsor_id.clone()],
                bottle_id: "bottle-joiner".into(),
                bottle_entropy: vec![0x5A; 32],
                view_keys: vec![],
                shares: vec![],
            },
        )
        .unwrap();

        let joiner_peer = join_req.peer.as_ref().unwrap();
        verify_cuttlefish_peer(joiner_peer).unwrap();

        // Verify sponsor voucher signature.
        let voucher_signed = joiner_peer.voucher.as_ref().unwrap();
        verify_tppb(
            sponsor.signing_public_key(),
            TppbSignatureDomain::Voucher,
            voucher_signed.info.as_deref().unwrap(),
            voucher_signed.signature.as_deref().unwrap(),
        )
        .unwrap();

        // Share TLK from sponsor -> joiner via IES-encrypted TlkShare.
        let share = build_ies_tlk_share(
            &sponsor,
            &sponsor_id,
            &joiner_id,
            joiner.encryption_public_key(),
            "ProtectedCloudStorage",
            "tlk-pcs-1",
            &tlk,
            1,
        )
        .unwrap();
        verify_tlk_share_signature(&share, sponsor.signing_public_key()).unwrap();

        // Tampered share signature must fail.
        let mut tampered_share = share.clone();
        tampered_share.epoch = Some(999);
        assert!(verify_tlk_share_signature(&tampered_share, sponsor.signing_public_key()).is_err());

        // Joiner decrypts its own bottle and unwraps the TLK share.
        let joiner_ot =
            verify_bottle_signatures(join_req.bottle.as_ref().unwrap(), joiner.signing_public_key())
                .unwrap();
        let joiner_bottle_keys = decrypt_ot_bottle(&joiner_ot, &[0x5A; 32]).unwrap();
        let unwrapped_tlk = unwrap_tlk_share(&share, &joiner_bottle_keys).unwrap();
        assert_eq!(unwrapped_tlk, tlk);

        // FunctionInvokeRequest wrapping.
        let invoke = encode_function_invoke_request(
            CUTTLEFISH_FN_JOIN_WITH_VOUCHER,
            join_req.encode_to_vec(),
        );
        assert_eq!(invoke.service.as_deref(), Some(CUTTLEFISH_SERVICE));
        assert_eq!(invoke.name.as_deref(), Some(CUTTLEFISH_FN_JOIN_WITH_VOUCHER));
    }

    #[test]
    fn peer_id_and_tppb_reject_tampered_permanent_info() {
        let id = OctagonPeerIdentity::generate().unwrap();
        let (peer_id, mut perm_signed) =
            build_signed_permanent_info(&id, 1, "m1", "Mac14,2", 123).unwrap();
        let mut peer = CuttlefishPeer {
            hash: Some(peer_id),
            permanent_info: Some(perm_signed.clone()),
            stable_info: None,
            dynamic_info: None,
            voucher: None,
        };
        assert!(verify_cuttlefish_peer(&peer).is_ok());

        // Flip a byte in permanent info -> peer ID hash check fails immediately.
        let info = perm_signed.info.as_mut().unwrap();
        info[0] ^= 0x01;
        peer.permanent_info = Some(perm_signed);
        assert!(verify_cuttlefish_peer(&peer).is_err());
    }
}
