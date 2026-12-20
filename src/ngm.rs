//! Apple `MessageProtection` NGM / PQ3 device identity and prekey management (`src/ngm.rs`).
//!
//! Manages the long-term P-256 device signing identity, P-256 ECDH prekey pair,
//! and ML-KEM-1024 post-quantum prekey pair advertised in IDS `id-register` and
//! verified by peers during PQ3/Tetra and classical NGM-EC session establishment.
//!
//! # Key Format Conventions
//!
//! - All P-256 public keys on the wire use Apple's 32-byte compact X-only
//!   representation with the canonical `y <= p - y` convention. Private scalars
//!   are normalized (`d -> n - d` when `y > p - y`) at generation time so point
//!   recovery from X always yields the exact signing/ECDH public point.
//! - `build_prekey_data()` emits the exact 1749-byte `NGMPBDevicePreKey`
//!   protobuf carrying both the classical `NGMPrekeySignature` and the PQ3
//!   `com.apple.Tetra.Registration` signature.
//! - Private key material is zeroized on drop and persisted atomically with
//!   `0600` permissions on Unix.

use crate::error::{IMessageError, Result};
use crate::messages::p256;
use base64::Engine as _;
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default Tetra / PQ3 protocol version advertised in prekey registration signatures.
pub const DEFAULT_TETRA_VERSION: u32 = 13;

/// Domain prefix for classical NGM ECDH prekey signatures.
pub const NGM_PREKEY_SIGNATURE_DOMAIN: &[u8] = b"NGMPrekeySignature";

/// Domain prefix for PQ3 / Tetra ML-KEM-1024 prekey registration signatures.
pub const TETRA_REGISTRATION_DOMAIN: &[u8] = b"com.apple.Tetra.Registration";

/// Apple CoreData epoch offset relative to Unix epoch (2001-01-01T00:00:00Z).
const APPLE_EPOCH_OFFSET_SECS: f64 = 978_307_200.0;

/// Expected byte length of a complete ML-KEM-1024 encapsulation key.
pub const MLKEM1024_PUBLIC_LEN: usize = 1568;

/// Expected byte length of a complete ML-KEM-1024 decapsulation key.
pub const MLKEM1024_SECRET_LEN: usize = 3168;

/// Expected byte length of a complete PQ3 `NGMPBDevicePreKey` protobuf.
pub const PREKEY_DATA_LEN: usize = 1749;

/// Parsed classical NGM ECDH prekey bundle verified against a peer's device key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NgmPrekeyBundle {
    /// Peer's long-term P-256 device signing key (32-byte compact X).
    pub device_public: [u8; 32],
    /// Peer's P-256 ECDH prekey (32-byte compact X).
    pub prekey_public: [u8; 32],
    /// Raw 64-byte `r || s` ECDSA-P256-SHA256 classical prekey signature.
    pub prekey_signature: [u8; 64],
    /// Prekey creation timestamp (IEEE-754 little-endian `f64` bits).
    pub timestamp_bits: u64,
}

/// Long-term NGM / PQ3 device identity and registered prekey material.
///
/// Private scalars and the ML-KEM-1024 decapsulation key are zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NgmIdentity {
    device_scalar: [u8; 32],
    #[zeroize(skip)]
    device_public: [u8; 32],
    prekey_scalar: [u8; 32],
    #[zeroize(skip)]
    prekey_public: [u8; 32],
    kyber_dk: Vec<u8>,
    #[zeroize(skip)]
    kyber_ek: Vec<u8>,
    #[zeroize(skip)]
    prekey_timestamp_bits: u64,
    #[zeroize(skip)]
    tetra_version: u32,
    #[zeroize(skip)]
    ec_prekey_sig: [u8; 64],
    #[zeroize(skip)]
    pq_prekey_sig: [u8; 64],
}

impl std::fmt::Debug for NgmIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NgmIdentity")
            .field("device_public", &hex::encode(self.device_public))
            .field("prekey_public", &hex::encode(self.prekey_public))
            .field("kyber_ek_len", &self.kyber_ek.len())
            .field("tetra_version", &self.tetra_version)
            .field("private_keys", &"<redacted>")
            .finish()
    }
}

impl NgmIdentity {
    /// Generate a fresh NGM / PQ3 device identity using the default Tetra
    /// protocol version (`13`).
    pub fn generate() -> Result<Self> {
        Self::generate_with_version(DEFAULT_TETRA_VERSION)
    }

    /// Generate a fresh NGM / PQ3 device identity advertising `tetra_version`
    /// (typically `13` for iOS 18 or `15` for macOS 26).
    pub fn generate_with_version(tetra_version: u32) -> Result<Self> {
        let (device_scalar, device_public) = generate_compact_p256_keypair()?;
        let (prekey_scalar, prekey_public) = generate_compact_p256_keypair()?;

        let (dk, ek) = MlKem1024::generate(&mut rand::rngs::OsRng);
        let kyber_dk = dk.as_bytes().to_vec();
        let kyber_ek = ek.as_bytes().to_vec();
        if kyber_ek.len() != MLKEM1024_PUBLIC_LEN || kyber_dk.len() != MLKEM1024_SECRET_LEN {
            return Err(IMessageError::Crypto(
                "unexpected ML-KEM-1024 key size".into(),
            ));
        }

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(APPLE_EPOCH_OFFSET_SECS);
        let prekey_timestamp_bits = now_unix.to_bits();

        let ec_prekey_sig =
            sign_classical_prekey(&device_scalar, &prekey_public, prekey_timestamp_bits)?;
        let pq_prekey_sig = sign_tetra_prekey(
            &device_scalar,
            &kyber_ek,
            &prekey_public,
            prekey_timestamp_bits,
            tetra_version,
        )?;

        Ok(Self {
            device_scalar,
            device_public,
            prekey_scalar,
            prekey_public,
            kyber_dk,
            kyber_ek,
            prekey_timestamp_bits,
            tetra_version,
            ec_prekey_sig,
            pq_prekey_sig,
        })
    }

    /// Normalize a P-256 scalar so that `scalar * G` has `y <= p - y`, matching
    /// Apple's compact X-only public key convention.
    pub fn normalize_scalar(raw_scalar: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
        let d = BigUint::from_bytes_be(raw_scalar);
        let (norm_d, pt) = p256::normalize_scalar(&d)
            .ok_or_else(|| IMessageError::Crypto("P-256 scalar out of range [1, n-1]".into()))?;
        Ok((p256::to_be32(&norm_d), p256::compress_point(&pt)))
    }

    /// Long-term P-256 device signing public key (32-byte compact X coordinate).
    pub fn device_public_compact(&self) -> [u8; 32] {
        self.device_public
    }

    /// P-256 ECDH prekey public key (32-byte compact X coordinate).
    pub fn prekey_public_compact(&self) -> [u8; 32] {
        self.prekey_public
    }

    /// Raw 64-byte `(X || Y)` coordinates of the P-256 ECDH prekey public point (`y <= p - y`).
    pub fn prekey_public_raw64(&self) -> [u8; 64] {
        let x = BigUint::from_bytes_be(&self.prekey_public);
        let (_, y) = p256::decompress_x(&x).expect("valid compact prekey X");
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.prekey_public);
        out[32..].copy_from_slice(&p256::to_be32(&y));
        out
    }

    /// Long-term P-256 device signing private scalar (32 bytes, big-endian).
    pub fn device_scalar(&self) -> &[u8; 32] {
        &self.device_scalar
    }

    /// P-256 ECDH prekey private scalar (32 bytes, big-endian).
    pub fn prekey_scalar(&self) -> &[u8; 32] {
        &self.prekey_scalar
    }

    /// ML-KEM-1024 encapsulation (public) prekey bytes (1568 bytes).
    pub fn kyber_public(&self) -> &[u8] {
        &self.kyber_ek
    }

    /// ML-KEM-1024 decapsulation (private) prekey bytes (3168 bytes).
    pub fn kyber_dk(&self) -> &[u8] {
        &self.kyber_dk
    }

    /// Advertised Tetra / PQ3 protocol version (e.g. `13` or `15`).
    pub fn tetra_version(&self) -> u32 {
        self.tetra_version
    }

    /// Prekey creation timestamp in Apple CoreData epoch seconds.
    pub fn prekey_timestamp(&self) -> f64 {
        f64::from_bits(self.prekey_timestamp_bits)
    }

    /// Sign arbitrary message bytes with the long-term P-256 device key using
    /// ECDSA-P256-SHA256, returning the raw 64-byte `r || s` signature.
    pub fn sign_message(&self, data: &[u8]) -> Vec<u8> {
        let digest: [u8; 32] = Sha256::digest(data).into();
        p256::ecdsa_sign_raw(&self.device_scalar, &digest)
            .expect("valid normalized device scalar")
            .to_vec()
    }

    /// Verify a raw 64-byte `r || s` ECDSA-P256-SHA256 signature against a
    /// peer's 32-byte compact device public key.
    pub fn verify_message(
        public_compact: &[u8; 32],
        data: &[u8],
        signature: &[u8; 64],
    ) -> Result<bool> {
        let digest: [u8; 32] = Sha256::digest(data).into();
        p256::ecdsa_verify_raw(public_compact, &digest, signature)
    }

    /// Return `(prekey_data_1749b, pq_registration_sig_64b)`.
    ///
    /// Both values are stable across restarts once persisted via [`Self::save_json`],
    /// preserving the registered 16-byte `prekeys_bundle_hash`.
    pub fn build_prekey_parts(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut nested = Vec::with_capacity(self.kyber_ek.len() + 72);
        write_proto_bytes(&mut nested, 1, &self.kyber_ek);
        write_proto_bytes(&mut nested, 2, &self.pq_prekey_sig);

        let mut out = Vec::with_capacity(PREKEY_DATA_LEN);
        write_proto_bytes(&mut out, 1, &self.prekey_public);
        write_proto_bytes(&mut out, 2, &self.ec_prekey_sig);
        write_proto_fixed64(&mut out, 3, self.prekey_timestamp_bits);
        write_proto_bytes(&mut out, 4, &nested);

        Ok((out, self.pq_prekey_sig.to_vec()))
    }

    /// Build the 1749-byte `NGMPBDevicePreKey` (`public-message-ngm-device-prekey-data-key`)
    /// protobuf carrying both the classical EC prekey and ML-KEM-1024 PQ3 prekey.
    pub fn build_prekey_data(&self) -> Result<Vec<u8>> {
        let (blob, _) = self.build_prekey_parts()?;
        Ok(blob)
    }

    /// Encode the 36-byte `NGMPBPublicDeviceIdentity`
    /// (`ngm-message-protection-public-data-registered`) protobuf:
    /// field 1 = 32-byte compact device public key, field 2 = `tetra_version`.
    pub fn public_device_identity(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        write_proto_bytes(&mut out, 1, &self.device_public);
        write_proto_varint_field(&mut out, 2, u64::from(self.tetra_version));
        out
    }

    /// Build the Key Transparency `kt-loggable-data` protobuf for `id-register`:
    /// `KtLoggableData { deviceIdentity=1 { publicKey=1, tetraVersion=2 }, ngmVersion=2 (13), ktVersion=3 (5) }`.
    pub fn kt_loggable_data(&self) -> Result<Vec<u8>> {
        let identity = self.public_device_identity();
        let mut out = Vec::with_capacity(identity.len() + 8);
        write_proto_bytes(&mut out, 1, &identity);
        write_proto_varint_field(&mut out, 2, u64::from(self.tetra_version));
        write_proto_varint_field(&mut out, 3, 5);
        Ok(out)
    }

    /// Persist this identity atomically to `path` as JSON with mode `0600` on Unix.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let doc = serde_json::json!({
            "v": 1,
            "device_scalar": b64.encode(self.device_scalar),
            "device_public": b64.encode(self.device_public),
            "prekey_scalar": b64.encode(self.prekey_scalar),
            "prekey_public": b64.encode(self.prekey_public),
            "kyber_dk": b64.encode(&self.kyber_dk),
            "kyber_ek": b64.encode(&self.kyber_ek),
            "prekey_timestamp_bits": self.prekey_timestamp_bits,
            "tetra_version": self.tetra_version,
            "ec_prekey_sig": b64.encode(self.ec_prekey_sig),
            "pq_prekey_sig": b64.encode(self.pq_prekey_sig),
        });
        let mut text = serde_json::to_string_pretty(&doc)
            .map_err(|e| IMessageError::Storage(format!("encode ngm identity: {e}")))?;
        let res = write_atomic_0600(path, text.as_bytes());
        text.zeroize();
        res
    }

    /// Load a previously saved identity from `path`. Returns `Ok(None)` when
    /// the file does not exist.
    pub fn load_json(path: &Path) -> Result<Option<Self>> {
        let mut raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(IMessageError::Storage(format!("read ngm identity: {e}"))),
        };
        let parsed = parse_identity_json(&raw);
        raw.zeroize();
        parsed.map(Some)
    }
}

fn parse_identity_json(raw: &str) -> Result<NgmIdentity> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| IMessageError::Storage(format!("parse ngm identity json: {e}")))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let get_bytes_any = |keys: &[&str]| -> Result<Vec<u8>> {
        for &k in keys {
            if let Some(s) = val.get(k).and_then(|v| v.as_str()) {
                return b64
                    .decode(s)
                    .map_err(|e| IMessageError::Storage(format!("ngm identity {k} base64: {e}")));
            }
        }
        Err(IMessageError::Storage(format!(
            "ngm identity missing {}",
            keys[0]
        )))
    };
    let get_32_any = |keys: &[&str]| -> Result<[u8; 32]> {
        get_bytes_any(keys)?
            .try_into()
            .map_err(|_| IMessageError::Storage(format!("ngm identity {} must be 32 bytes", keys[0])))
    };

    let raw_dev_scalar = get_32_any(&["device_scalar", "device_d_b64"])?;
    let (device_scalar, derived_dev_pub) = NgmIdentity::normalize_scalar(&raw_dev_scalar)?;
    let raw_pre_scalar = get_32_any(&["prekey_scalar", "prekey_d_b64"])?;
    let (prekey_scalar, derived_pre_pub) = NgmIdentity::normalize_scalar(&raw_pre_scalar)?;

    if let Ok(stored_dev_pub) = get_32_any(&["device_public"]) {
        if stored_dev_pub != derived_dev_pub {
            return Err(IMessageError::Crypto(
                "ngm identity device_public does not match device_scalar".into(),
            ));
        }
    }
    if let Ok(stored_pre_pub) = get_32_any(&["prekey_public"]) {
        if stored_pre_pub != derived_pre_pub {
            return Err(IMessageError::Crypto(
                "ngm identity prekey_public does not match prekey_scalar".into(),
            ));
        }
    }

    let kyber_dk = get_bytes_any(&["kyber_dk", "kyber_dk_b64"])?;
    if kyber_dk.len() != MLKEM1024_SECRET_LEN {
        return Err(IMessageError::Storage(format!(
            "ngm identity kyber_dk must be {MLKEM1024_SECRET_LEN} bytes"
        )));
    }
    let dk_arr = ml_kem::array::Array::try_from(kyber_dk.as_slice())
        .map_err(|_| IMessageError::Crypto("invalid ML-KEM-1024 decapsulation key".into()))?;
    let dk_obj = ml_kem::kem::DecapsulationKey::<MlKem1024Params>::from_bytes(&dk_arr);
    let derived_ek = dk_obj.encapsulation_key().as_bytes().to_vec();
    let kyber_ek = match get_bytes_any(&["kyber_ek", "kyber_ek_b64"]) {
        Ok(stored_ek) => {
            if stored_ek != derived_ek {
                return Err(IMessageError::Crypto(
                    "ngm identity kyber_ek does not match kyber_dk".into(),
                ));
            }
            stored_ek
        }
        Err(_) => derived_ek,
    };

    // If an older persisted prekey_blob_b64 is present, extract its timestamp & classical signature.
    let parsed_blob = get_bytes_any(&["prekey_blob_b64"])
        .ok()
        .and_then(|b| parse_classical_prekey_data(&b, &derived_dev_pub).ok());

    let tetra_version = val["tetra_version"]
        .as_u64()
        .map(|v| v as u32)
        .unwrap_or(DEFAULT_TETRA_VERSION);

    let prekey_timestamp_bits = val["prekey_timestamp_bits"]
        .as_u64()
        .or_else(|| val["prekey_timestamp"].as_f64().map(f64::to_bits))
        .or_else(|| parsed_blob.as_ref().map(|p| p.timestamp_bits))
        .unwrap_or_else(|| {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(APPLE_EPOCH_OFFSET_SECS);
            (now_unix - APPLE_EPOCH_OFFSET_SECS).max(0.0).to_bits()
        });

    let ec_prekey_sig: [u8; 64] = match get_bytes_any(&["ec_prekey_sig"]) {
        Ok(b) => b
            .try_into()
            .map_err(|_| IMessageError::Storage("ngm identity ec_prekey_sig must be 64B".into()))?,
        Err(_) => match parsed_blob.as_ref() {
            Some(p) => p.prekey_signature,
            None => sign_classical_prekey(&device_scalar, &derived_pre_pub, prekey_timestamp_bits)?,
        },
    };
    let pq_prekey_sig: [u8; 64] = match get_bytes_any(&["pq_prekey_sig", "tetra_sig_b64"]) {
        Ok(b) => b
            .try_into()
            .map_err(|_| IMessageError::Storage("ngm identity pq_prekey_sig must be 64B".into()))?,
        Err(_) => sign_tetra_prekey(
            &device_scalar,
            &kyber_ek,
            &derived_pre_pub,
            prekey_timestamp_bits,
            tetra_version,
        )?,
    };

    // Self-verify persisted signatures on load.
    let mut classical_blob = Vec::with_capacity(NGM_PREKEY_SIGNATURE_DOMAIN.len() + 40);
    classical_blob.extend_from_slice(NGM_PREKEY_SIGNATURE_DOMAIN);
    classical_blob.extend_from_slice(&derived_pre_pub);
    classical_blob.extend_from_slice(&prekey_timestamp_bits.to_le_bytes());
    if !NgmIdentity::verify_message(&derived_dev_pub, &classical_blob, &ec_prekey_sig)? {
        return Err(IMessageError::Crypto(
            "persisted NGM classical prekey signature failed verification".into(),
        ));
    }

    let mut pq_blob =
        Vec::with_capacity(TETRA_REGISTRATION_DOMAIN.len() + kyber_ek.len() + 32 + 12);
    pq_blob.extend_from_slice(TETRA_REGISTRATION_DOMAIN);
    pq_blob.extend_from_slice(&kyber_ek);
    pq_blob.extend_from_slice(&derived_pre_pub);
    pq_blob.extend_from_slice(&prekey_timestamp_bits.to_le_bytes());
    pq_blob.extend_from_slice(&tetra_version.to_le_bytes());
    if !NgmIdentity::verify_message(&derived_dev_pub, &pq_blob, &pq_prekey_sig)? {
        return Err(IMessageError::Crypto(
            "persisted NGM Tetra registration signature failed verification".into(),
        ));
    }

    Ok(NgmIdentity {
        device_scalar,
        device_public: derived_dev_pub,
        prekey_scalar,
        prekey_public: derived_pre_pub,
        kyber_dk,
        kyber_ek,
        prekey_timestamp_bits,
        tetra_version,
        ec_prekey_sig,
        pq_prekey_sig,
    })
}

/// Parse an `NGMPBPublicDeviceIdentity` (`ngm-message-protection-public-data-registered`)
/// blob into `(device_public_compact_32b, optional_tetra_version)`.
pub fn parse_public_device_identity(data: &[u8]) -> Result<([u8; 32], Option<u32>)> {
    if data.len() == 32 {
        let mut k = [0u8; 32];
        k.copy_from_slice(data);
        return Ok((k, None));
    }
    let mut pos = 0usize;
    let mut device_pub: Option<[u8; 32]> = None;
    let mut tetra_ver: Option<u32> = None;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, 2) => {
                let b = read_bytes(data, &mut pos)?;
                let arr: [u8; 32] = b.try_into().map_err(|_| {
                    IMessageError::Crypto("NGMPBPublicDeviceIdentity key must be 32 bytes".into())
                })?;
                device_pub = Some(arr);
            }
            (2, 0) => {
                let v = read_varint(data, &mut pos)?;
                tetra_ver = u32::try_from(v).ok();
            }
            _ => skip_wire(data, &mut pos, wire)?,
        }
    }
    let key = device_pub.ok_or_else(|| {
        IMessageError::Crypto("NGMPBPublicDeviceIdentity missing signing key".into())
    })?;
    Ok((key, tetra_ver))
}

/// Parse a peer's NGM device public key and optional Tetra version from
/// Apple's `kt-loggable-data` protobuf (`KtLoggableData { deviceIdentity=1 {
/// publicKey=1, tetraVersion=2 }, ngmVersion=2, ktVersion=3 }`), falling back
/// to a direct `NGMPBPublicDeviceIdentity` when field 1 is already 32 bytes.
pub fn parse_kt_loggable_device_identity(data: &[u8]) -> Result<([u8; 32], Option<u32>)> {
    let mut pos = 0usize;
    let mut inner: Option<&[u8]> = None;
    let mut ngm_version: Option<u32> = None;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, 2) => inner = Some(read_bytes(data, &mut pos)?),
            (2, 0) => ngm_version = u32::try_from(read_varint(data, &mut pos)?).ok(),
            _ => skip_wire(data, &mut pos, wire)?,
        }
    }
    let inner = inner.ok_or_else(|| {
        IMessageError::Crypto("KtLoggableData missing deviceIdentity field".into())
    })?;
    if inner.len() == 32 {
        let key: [u8; 32] = inner.try_into().unwrap();
        return Ok((key, ngm_version));
    }
    let (key, inner_ver) = parse_public_device_identity(inner)?;
    Ok((key, inner_ver.or(ngm_version)))
}

/// Parse and verify the classical NGM ECDH prekey fields (1..=3) of an
/// `NGMPBDevicePreKey` protobuf against `device_public`.
pub fn parse_classical_prekey_data(
    data: &[u8],
    device_public: &[u8; 32],
) -> Result<NgmPrekeyBundle> {
    let mut pos = 0usize;
    let mut key: Option<Vec<u8>> = None;
    let mut sig: Option<Vec<u8>> = None;
    let mut ts: Option<u64> = None;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, 2) => key = Some(read_bytes(data, &mut pos)?.to_vec()),
            (2, 2) => sig = Some(read_bytes(data, &mut pos)?.to_vec()),
            (3, 1) => ts = Some(read_fixed64(data, &mut pos)?),
            _ => skip_wire(data, &mut pos, wire)?,
        }
    }
    let prekey_public: [u8; 32] = key
        .ok_or_else(|| IMessageError::Crypto("NGM prekey missing ECDH key".into()))?
        .try_into()
        .map_err(|_| IMessageError::Crypto("NGM ECDH prekey must be 32 bytes".into()))?;
    let prekey_signature: [u8; 64] = sig
        .ok_or_else(|| IMessageError::Crypto("NGM prekey missing signature".into()))?
        .try_into()
        .map_err(|_| IMessageError::Crypto("NGM prekey signature must be 64 bytes".into()))?;
    let timestamp_bits =
        ts.ok_or_else(|| IMessageError::Crypto("NGM prekey missing timestamp".into()))?;

    let mut signed = Vec::with_capacity(NGM_PREKEY_SIGNATURE_DOMAIN.len() + 40);
    signed.extend_from_slice(NGM_PREKEY_SIGNATURE_DOMAIN);
    signed.extend_from_slice(&prekey_public);
    signed.extend_from_slice(&timestamp_bits.to_le_bytes());
    if !NgmIdentity::verify_message(device_public, &signed, &prekey_signature)? {
        return Err(IMessageError::Crypto(
            "NGM classical prekey signature verification failed".into(),
        ));
    }

    Ok(NgmPrekeyBundle {
        device_public: *device_public,
        prekey_public,
        prekey_signature,
        timestamp_bits,
    })
}

fn generate_compact_p256_keypair() -> Result<([u8; 32], [u8; 32])> {
    let raw = p256::random_scalar();
    NgmIdentity::normalize_scalar(&raw)
}

fn sign_classical_prekey(
    device_scalar: &[u8; 32],
    prekey_public: &[u8; 32],
    timestamp_bits: u64,
) -> Result<[u8; 64]> {
    let mut msg = Vec::with_capacity(NGM_PREKEY_SIGNATURE_DOMAIN.len() + 40);
    msg.extend_from_slice(NGM_PREKEY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(prekey_public);
    msg.extend_from_slice(&timestamp_bits.to_le_bytes());
    let digest: [u8; 32] = Sha256::digest(&msg).into();
    p256::ecdsa_sign_raw(device_scalar, &digest)
}

fn sign_tetra_prekey(
    device_scalar: &[u8; 32],
    kyber_ek: &[u8],
    prekey_public: &[u8; 32],
    timestamp_bits: u64,
    tetra_version: u32,
) -> Result<[u8; 64]> {
    let mut msg = Vec::with_capacity(TETRA_REGISTRATION_DOMAIN.len() + kyber_ek.len() + 32 + 12);
    msg.extend_from_slice(TETRA_REGISTRATION_DOMAIN);
    msg.extend_from_slice(kyber_ek);
    msg.extend_from_slice(prekey_public);
    msg.extend_from_slice(&timestamp_bits.to_le_bytes());
    msg.extend_from_slice(&tetra_version.to_le_bytes());
    let digest: [u8; 32] = Sha256::digest(&msg).into();
    p256::ecdsa_sign_raw(device_scalar, &digest)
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

fn write_proto_fixed64(out: &mut Vec<u8>, field: u32, value: u64) {
    write_varint(out, u64::from((field << 3) | 1));
    out.extend_from_slice(&value.to_le_bytes());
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
            .ok_or_else(|| IMessageError::Crypto("NGM protobuf truncated varint".into()))?;
        *pos += 1;
        if i == 9 && b > 1 {
            return Err(IMessageError::Crypto("NGM protobuf varint overflow".into()));
        }
        out |= u64::from(b & 0x7f) << (i * 7);
        if b & 0x80 == 0 {
            return Ok(out);
        }
    }
    Err(IMessageError::Crypto("NGM protobuf varint overflow".into()))
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = usize::try_from(read_varint(data, pos)?)
        .map_err(|_| IMessageError::Crypto("NGM protobuf length overflow".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| IMessageError::Crypto("NGM protobuf length overflow".into()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| IMessageError::Crypto("NGM protobuf truncated bytes".into()))?;
    *pos = end;
    Ok(slice)
}

fn read_fixed64(data: &[u8], pos: &mut usize) -> Result<u64> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| IMessageError::Crypto("NGM protobuf fixed64 overflow".into()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| IMessageError::Crypto("NGM protobuf truncated fixed64".into()))?;
    *pos = end;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

fn skip_wire(data: &[u8], pos: &mut usize, wire: u8) -> Result<()> {
    match wire {
        0 => {
            read_varint(data, pos)?;
        }
        1 => {
            read_fixed64(data, pos)?;
        }
        2 => {
            read_bytes(data, pos)?;
        }
        5 => {
            let end = pos
                .checked_add(4)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| IMessageError::Crypto("NGM protobuf truncated fixed32".into()))?;
            *pos = end;
        }
        _ => {
            return Err(IMessageError::Crypto(format!(
                "NGM protobuf unsupported wire type {wire}"
            )));
        }
    }
    Ok(())
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| IMessageError::Storage(format!("ngm identity dir: {e}")))?;
        }
    }
    #[cfg(unix)]
    {
        use rand::RngCore as _;
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let tmp = path.with_extension(format!(
            "ngm-{}-{}.tmp",
            std::process::id(),
            hex::encode(suffix)
        ));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("ngm open tmp: {e}")))?;
        f.write_all(bytes)
            .map_err(|e| IMessageError::Storage(format!("ngm write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| IMessageError::Storage(format!("ngm sync tmp: {e}")))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| IMessageError::Storage(format!("ngm rename: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
            .map_err(|e| IMessageError::Storage(format!("ngm write: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prekey_data_is_1749_bytes_and_self_verifies() {
        let id = NgmIdentity::generate().unwrap();
        let (blob, pq_sig) = id.build_prekey_parts().unwrap();
        assert_eq!(blob.len(), PREKEY_DATA_LEN);
        assert_eq!(pq_sig.len(), 64);
        assert_eq!(blob, id.build_prekey_data().unwrap());

        // Classical prekey verification passes.
        let classical = parse_classical_prekey_data(&blob, &id.device_public_compact()).unwrap();
        assert_eq!(classical.prekey_public, id.prekey_public_compact());

        // Public device identity is 36 bytes and round-trips.
        let pub_id = id.public_device_identity();
        assert_eq!(pub_id.len(), 36);
        let (parsed_pub, ver) = parse_public_device_identity(&pub_id).unwrap();
        assert_eq!(parsed_pub, id.device_public_compact());
        assert_eq!(ver, Some(DEFAULT_TETRA_VERSION));
        let kt = id.kt_loggable_data().unwrap();
        assert_eq!(&kt[..2], &[0x0a, pub_id.len() as u8]);
        assert_eq!(&kt[2..2 + pub_id.len()], pub_id.as_slice());
        assert_eq!(&kt[2 + pub_id.len()..], &[0x10, DEFAULT_TETRA_VERSION as u8, 0x18, 0x05]);
        let (kt_pub, kt_ver) = parse_kt_loggable_device_identity(&kt).unwrap();
        assert_eq!(kt_pub, id.device_public_compact());
        assert_eq!(kt_ver, Some(DEFAULT_TETRA_VERSION));
        let (direct_pub, direct_ver) = parse_kt_loggable_device_identity(&pub_id).unwrap();
        assert_eq!(direct_pub, id.device_public_compact());
        assert_eq!(direct_ver, Some(DEFAULT_TETRA_VERSION));

        // Tampering with the blob rejects verification.
        let mut bad = blob.clone();
        bad[10] ^= 0x01;
        assert!(parse_classical_prekey_data(&bad, &id.device_public_compact()).is_err());
    }

    #[test]
    fn json_persistence_preserves_exact_prekey_bytes_and_0600_perms() {
        let id = NgmIdentity::generate_with_version(15).unwrap();
        let prekey_before = id.build_prekey_data().unwrap();
        assert_eq!(prekey_before.len(), PREKEY_DATA_LEN);

        let dir = std::env::temp_dir().join(format!("imsg-ngm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ngm_identity.json");
        id.save_json(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = NgmIdentity::load_json(&path).unwrap().unwrap();
        assert_eq!(loaded.device_public_compact(), id.device_public_compact());
        assert_eq!(loaded.prekey_public_compact(), id.prekey_public_compact());
        assert_eq!(loaded.kyber_public(), id.kyber_public());
        assert_eq!(loaded.tetra_version(), 15);
        assert_eq!(loaded.build_prekey_data().unwrap(), prekey_before);

        // Sign & verify round-trip across reload.
        let sig = loaded.sign_message(b"hello ngm");
        let sig_arr: [u8; 64] = sig.try_into().unwrap();
        assert!(
            NgmIdentity::verify_message(&id.device_public_compact(), b"hello ngm", &sig_arr)
                .unwrap()
        );
        assert!(
            !NgmIdentity::verify_message(&id.device_public_compact(), b"tampered", &sig_arr)
                .unwrap()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_scalar_normalization_enforces_min_y() {
        let p = p256::p();
        for _ in 0..8 {
            let id = NgmIdentity::generate().unwrap();
            let d = BigUint::from_bytes_be(id.device_scalar());
            let (x, y) = p256::scalar_mul_base(&d).unwrap();
            assert!(y <= &p - &y, "normalized scalar must produce y <= p - y");
            assert_eq!(p256::to_be32(&x), id.device_public_compact());
        }
    }
}
