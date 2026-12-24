//! Clean-room Apple FaceTime Phase 1 signaling, FaceTime Links (`Gondola` + `LetMeIn`),
//! `FTWireMessage` (`c=207/208/209/210/211`), `ConversationMessage` (`c=242`), and
//! QuickRelay allocation response (`c=200` on `com.apple.private.alloy.quickrelay`) codec.
//!
//! # Wire Protocol Scope
//!
//! - **Native GFT / U+1 Call Signaling (`com.apple.private.alloy.facetime.multi`)**:
//!   - `c = 207`: Join / Ring binary plist (`FTWireMessage`) carrying
//!     `ConversationParticipantDidJoinContext` (`video`, `video_enabled`, `av_mode`,
//!     embedded `ConversationMessage` with `Invitation` for ringing peers).
//!   - `c = 208`: Leave / Cancel / Hang Up (`join-notification-key: 2`,
//!     `client-context-data-key: [0x10, 0x00]`).
//!   - `c = 209`: Group conversation membership update (`join-notification-key: 3`,
//!     `is-u-plus-one-key`).
//!   - `c = 210`: Ephemeral P-256 PreKey broadcast (`rtmpk`, `rtmpwm: 1`).
//!   - `c = 211`: Unicast wrapped MKM / SKM media & session keys (`rtmkm`, `rtskm`,
//!     `rtallmkmuri`).
//!   - `c = 242`: Raw protobuf `ConversationMessage` control events (`Invitation`,
//!     `Decline`, `RespondedElsewhere`, `LinkCreated`, `RequestVideoUpgrade`,
//!     `ParticipantUpdated`, `EncryptedMessage` / `LetMeInRequest` / `LetMeInResponse`).
//! - **FaceTime Links (`https://facetime.apple.com/join#v=1&p=...&k=...`)**:
//!   - Local P-256 keypair with 33-byte SEC-1 compressed public key (`base64url` no-pad)
//!     paired with an IDS `Gondola` pseudonym (`pseud:...`) from `id-provision-alias`.
//!   - `LetMeIn` request/response E2EE using P-256 ECDH + RFC 5869 HKDF-SHA256
//!     (`"FT-LMI-RequestKey"` / `"FT-LMI-ResponseKey"`) + AES-256-GCM (`nonce(12B) || ct`).
//! - **QuickRelay Allocation (`com.apple.private.alloy.quickrelay`)**:
//!   - Parser for asynchronous Apple QuickRelay allocation responses (`U`, `qids`, `qri`,
//!     `qal`, `qrip`, `qrp`, `qrst`, `qrsk`, `qrsi`).

use crate::error::{IMessageError, Result};
use crate::messages::{gzip_decompress, p256, uuid_string, write_bplist, BValue};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::One;
use prost::Message as _;
use rand::RngCore as _;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::facetime_proto as proto;
pub use crate::facetime_proto::{
    ConversationInvitationPreference, ConversationLink, ConversationLinkGeneratorDescriptor,
    ConversationLinkLifetimeScope, ConversationMember, ConversationMessage,
    ConversationMessageType, ConversationParticipant, ConversationParticipantAssociation,
    ConversationParticipantDidJoinContext, ConversationReport, EncryptedConversationMessage,
    Handle, HandleType,
};

type HmacSha256 = Hmac<Sha256>;

/// Provider identifier advertised in `ConversationParticipantDidJoinContext` for native FaceTime.
pub const FACETIME_PROVIDER_IDENTIFIER: &str =
    "com.apple.telephonyutilities.callservicesd.FaceTimeProvider";

/// Base URL for Apple FaceTime join links.
pub const FACETIME_LINK_BASE_URL: &str = "https://facetime.apple.com/join";

/// HKDF-SHA256 info label for decrypting/encrypting `LetMeInRequest` envelopes.
pub const LMI_REQUEST_KEY_INFO: &[u8] = b"FT-LMI-RequestKey";

/// HKDF-SHA256 info label for encrypting/decrypting `LetMeInResponse` envelopes.
pub const LMI_RESPONSE_KEY_INFO: &[u8] = b"FT-LMI-ResponseKey";

/// APNs command ID for unencrypted QuickRelay allocation requests (`com.apple.private.alloy.quickrelay`).
pub const CMD_QUICKRELAY_ALLOC: u64 = 200;

/// APNs command ID for FaceTime Join / Ring (`FTWireMessage` binary plist).
pub const CMD_FT_JOIN: u64 = 207;

/// APNs command ID for FaceTime Leave / Cancel / Hang Up (`FTWireMessage` binary plist).
pub const CMD_FT_LEAVE: u64 = 208;

/// APNs command ID for FaceTime Group Update (`FTWireMessage` binary plist).
pub const CMD_FT_UPDATE: u64 = 209;

/// APNs command ID for FaceTime Ephemeral PreKey broadcast (`FTWireMessage` binary plist).
pub const CMD_FT_PREKEY: u64 = 210;

/// APNs command ID for FaceTime unicast wrapped MKM/SKM keys (`FTWireMessage` binary plist).
pub const CMD_FT_WRAPPED_KEYS: u64 = 211;

/// APNs command ID for FaceTime control protobuf (`ConversationMessage`).
pub const CMD_FT_CONTROL: u64 = 242;

/// Outer `"cc"` control code override used for `LetMeInDelegation` (`c=242`).
pub const CC_LET_ME_IN_DELEGATION: u64 = 20_001;

/// `ConversationMessage.disconnected_reason` value sent in `RespondedElsewhere`.
pub const DISCONNECTED_REASON_RESPONDED_ELSEWHERE: u32 = 4;

/// QuickRelay allocation type (`qat`) for Group FaceTime / U+1.
pub const QUICKRELAY_ALLOC_TYPE_GFT: u64 = 3;

/// QuickRelay protocol version (`qv`).
pub const QUICKRELAY_VERSION: u64 = 25;

/// Fixed `client-context-data-key` payload sent on `c = 208` Leave/Cancel.
pub const LEAVE_CLIENT_CONTEXT_DATA: &[u8] = &[0x10, 0x00];

/// Audio/video mode for FaceTime calls (`avMode` wire values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum AvMode {
    None = 0,
    Audio = 1,
    Video = 2,
}

impl AvMode {
    /// Convert an optional protobuf `av_mode` integer into [`AvMode`].
    pub fn from_proto(val: Option<i32>) -> Self {
        match val {
            Some(1) => Self::Audio,
            Some(2) => Self::Video,
            _ => Self::None,
        }
    }

    /// Return the wire integer representation (`0 = None`, `1 = Audio`, `2 = Video`).
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    /// Whether this mode includes video (`AvMode::Video`).
    pub fn is_video(self) -> bool {
        matches!(self, Self::Video)
    }
}

/// Convert a handle URI (`tel:+1...`, `mailto:a@b.com`, `pseud:...`, or bare string)
/// into a protobuf [`Handle`].
pub fn handle_from_uri(uri: &str) -> Handle {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (handle_type, bare) = if lower.starts_with("tel:") {
        (HandleType::PhoneNumber, trimmed[4..].trim())
    } else if lower.starts_with("mailto:") {
        (HandleType::EmailAddress, trimmed[7..].trim())
    } else if lower.starts_with("pseud:") {
        (HandleType::Generic, trimmed)
    } else if trimmed.contains('@') {
        (HandleType::EmailAddress, trimmed)
    } else if trimmed.starts_with('+')
        && trimmed[1..].chars().all(|c| c.is_ascii_digit())
    {
        (HandleType::PhoneNumber, trimmed)
    } else {
        (HandleType::Generic, trimmed)
    };
    Handle {
        r#type: handle_type as i32,
        value: bare.to_owned(),
        normalized_value: bare.to_ascii_lowercase(),
        iso_country_code: String::new(),
    }
}

/// Build a [`ConversationMember`] from a URI and optional display nickname.
pub fn member_from_uri(uri: &str, nickname: Option<String>) -> ConversationMember {
    ConversationMember {
        version: 1,
        handle: Some(handle_from_uri(uri)),
        nickname,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Clean-room P-256 SEC-1 (33B compressed / 65B uncompressed) + HKDF-SHA256
// ---------------------------------------------------------------------------

/// Encode an affine P-256 point `(x, y)` as standard 33-byte SEC-1 compressed
/// format (`0x02` if `y` is even, `0x03` if `y` is odd, followed by 32-byte BE `x`).
pub fn p256_encode_compressed_sec1(pt: &(BigUint, BigUint)) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = if pt.1.bit(0) { 0x03 } else { 0x02 };
    out[1..33].copy_from_slice(&p256::to_be32(&pt.0));
    out
}

/// Decode and curve-validate a 33-byte compressed (`0x02`/`0x03 || X`) or
/// 65-byte uncompressed (`0x04 || X || Y`) SEC-1 P-256 public key.
pub fn p256_decode_sec1_point(sec1: &[u8]) -> Result<(BigUint, BigUint)> {
    match sec1.len() {
        65 => p256::parse_uncompressed_point(sec1),
        33 => {
            let prefix = sec1[0];
            if prefix != 0x02 && prefix != 0x03 {
                return Err(IMessageError::Crypto(format!(
                    "invalid compressed P-256 SEC-1 prefix 0x{prefix:02x}"
                )));
            }
            let p = p256::p();
            let x = BigUint::from_bytes_be(&sec1[1..33]);
            if x >= p {
                return Err(IMessageError::Crypto(
                    "compressed P-256 x coordinate >= p".into(),
                ));
            }
            let x2 = (&x * &x) % &p;
            let x3 = (&x2 * &x) % &p;
            let y2 = (x3 + p256::a() * &x + p256::b()) % &p;
            let exp = (&p + BigUint::one()) >> 2usize;
            let y = y2.modpow(&exp, &p);
            if (&y * &y) % &p != y2 {
                return Err(IMessageError::Crypto(
                    "compressed P-256 point is not on curve".into(),
                ));
            }
            let want_odd = prefix == 0x03;
            let chosen_y = if y.bit(0) == want_odd {
                y
            } else if y == BigUint::from(0u32) {
                return Err(IMessageError::Crypto(
                    "degenerate compressed P-256 point".into(),
                ));
            } else {
                &p - y
            };
            let pt = (x, chosen_y);
            if !p256::is_on_curve(&pt) {
                return Err(IMessageError::Crypto(
                    "decompressed P-256 point failed curve validation".into(),
                ));
            }
            Ok(pt)
        }
        other => Err(IMessageError::Crypto(format!(
            "P-256 SEC-1 public key must be 33 or 65 bytes (got {other})"
        ))),
    }
}

/// Compute the 33-byte SEC-1 compressed public key for a 32-byte P-256 private scalar.
pub fn p256_public_compressed_sec1(priv_scalar: &[u8; 32]) -> Result<[u8; 33]> {
    let d = BigUint::from_bytes_be(priv_scalar);
    let n = p256::n();
    if d == BigUint::from(0u32) || d >= n {
        return Err(IMessageError::Crypto(
            "P-256 private scalar out of range [1, n-1]".into(),
        ));
    }
    let pt = p256::scalar_mul_base(&d)
        .ok_or_else(|| IMessageError::Crypto("P-256 base-point multiplication failed".into()))?;
    Ok(p256_encode_compressed_sec1(&pt))
}

/// Compute the 65-byte SEC-1 uncompressed public key (`0x04 || X || Y`) for a P-256 scalar.
pub fn p256_public_uncompressed_sec1(priv_scalar: &[u8; 32]) -> Result<[u8; 65]> {
    let d = BigUint::from_bytes_be(priv_scalar);
    let n = p256::n();
    if d == BigUint::from(0u32) || d >= n {
        return Err(IMessageError::Crypto(
            "P-256 private scalar out of range [1, n-1]".into(),
        ));
    }
    let pt = p256::scalar_mul_base(&d)
        .ok_or_else(|| IMessageError::Crypto("P-256 base-point multiplication failed".into()))?;
    let bytes = p256::encode_uncompressed_point(&pt);
    bytes
        .try_into()
        .map_err(|_| IMessageError::Crypto("uncompressed P-256 point length mismatch".into()))
}

/// Generate a fresh P-256 keypair `(private_scalar_32b, compressed_sec1_public_33b)`.
pub fn generate_p256_sec1_keypair() -> Result<([u8; 32], [u8; 33])> {
    let sk = p256::random_scalar();
    let pk = p256_public_compressed_sec1(&sk)?;
    Ok((sk, pk))
}

/// Perform P-256 ECDH with a 32-byte private scalar and a 33-byte compressed or
/// 65-byte uncompressed SEC-1 peer public key, returning the 32-byte shared x-coordinate.
pub fn p256_ecdh_sec1(priv_scalar: &[u8; 32], peer_sec1: &[u8]) -> Result<[u8; 32]> {
    let d = BigUint::from_bytes_be(priv_scalar);
    let n = p256::n();
    if d == BigUint::from(0u32) || d >= n {
        return Err(IMessageError::Crypto(
            "P-256 ECDH private scalar out of range".into(),
        ));
    }
    let peer_pt = p256_decode_sec1_point(peer_sec1)?;
    let (sx, _) = p256::scalar_mul(&d, &peer_pt)
        .ok_or_else(|| IMessageError::Crypto("P-256 ECDH produced point at infinity".into()))?;
    Ok(p256::to_be32(&sx))
}

/// RFC 5869 HKDF-SHA256 (`Extract` + `Expand`).
///
/// When `salt` is `None`, uses 32 zero bytes per RFC 5869 §2.2.
pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    if out_len > 255 * 32 {
        return Err(IMessageError::Crypto("HKDF-SHA256 output too large".into()));
    }
    let zero_salt = [0u8; 32];
    let salt_bytes = salt.unwrap_or(&zero_salt);
    let mut extract = <HmacSha256 as Mac>::new_from_slice(salt_bytes)
        .map_err(|e| IMessageError::Crypto(format!("HKDF extract init: {e}")))?;
    extract.update(ikm);
    let mut prk: [u8; 32] = extract.finalize().into_bytes().into();

    let mut out = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&prk)
            .map_err(|e| IMessageError::Crypto(format!("HKDF expand init: {e}")))?;
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        prev = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&prev);
        counter = counter.wrapping_add(1);
    }
    prk.zeroize();
    prev.zeroize();
    out.truncate(out_len);
    Ok(out)
}

// ---------------------------------------------------------------------------
// FaceTime Links (`https://facetime.apple.com/join#v=1&p=...&k=...`) & LetMeIn
// ---------------------------------------------------------------------------

/// A locally generated FaceTime Link backed by an IDS `Gondola` pseudonym
/// (`pseud:<opaque-id>`) and a P-256 keypair.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FaceTimeLink {
    /// Full IDS pseudonym including `"pseud:"` prefix (e.g. `"pseud:abc123..."`).
    #[zeroize(skip)]
    pub pseudonym: String,
    /// P-256 private scalar (32 bytes, zeroized on drop).
    pub private_key: [u8; 32],
    /// 33-byte SEC-1 compressed P-256 public key.
    #[zeroize(skip)]
    pub public_key: [u8; 33],
    /// Uppercase UUIDv4 FaceTime conversation group identifier.
    #[zeroize(skip)]
    pub group_uuid: String,
    /// Creation timestamp in Unix epoch seconds.
    #[zeroize(skip)]
    pub creation_epoch_secs: f64,
    /// Expiry timestamp in Unix epoch seconds.
    #[zeroize(skip)]
    pub expiry_epoch_secs: f64,
    /// Optional human-readable link display name.
    #[zeroize(skip)]
    pub link_name: Option<String>,
}

impl std::fmt::Debug for FaceTimeLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaceTimeLink")
            .field("pseudonym", &self.pseudonym)
            .field("private_key", &"<redacted>")
            .field("public_key_hex", &hex::encode(self.public_key))
            .field("group_uuid", &self.group_uuid)
            .field("link_name", &self.link_name)
            .finish()
    }
}

impl FaceTimeLink {
    /// Generate a fresh P-256 FaceTime Link bound to `pseudonym` and `group_uuid`.
    ///
    /// Automatically normalizes `pseudonym` to carry the `"pseud:"` prefix if omitted.
    pub fn generate(
        pseudonym: impl Into<String>,
        group_uuid: impl Into<String>,
        ttl_secs: u64,
    ) -> Result<Self> {
        let (private_key, public_key) = generate_p256_sec1_keypair()?;
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let raw_pseud = pseudonym.into();
        let norm_pseud = normalize_pseudonym(&raw_pseud)?;
        Ok(Self {
            pseudonym: norm_pseud,
            private_key,
            public_key,
            group_uuid: group_uuid.into(),
            creation_epoch_secs: now_s,
            expiry_epoch_secs: now_s + (ttl_secs as f64),
            link_name: None,
        })
    }

    /// Construct a [`FaceTimeLink`] from an existing 32-byte private key scalar.
    pub fn from_private_key(
        pseudonym: impl Into<String>,
        group_uuid: impl Into<String>,
        private_key: [u8; 32],
        creation_epoch_secs: f64,
        expiry_epoch_secs: f64,
    ) -> Result<Self> {
        let public_key = p256_public_compressed_sec1(&private_key)?;
        let raw_pseud = pseudonym.into();
        let norm_pseud = normalize_pseudonym(&raw_pseud)?;
        Ok(Self {
            pseudonym: norm_pseud,
            private_key,
            public_key,
            group_uuid: group_uuid.into(),
            creation_epoch_secs,
            expiry_epoch_secs,
            link_name: None,
        })
    }

    /// Return the pseudonym without its `"pseud:"` prefix (used as the `p=` URL fragment).
    pub fn pseudonym_bare(&self) -> &str {
        self.pseudonym
            .strip_prefix("pseud:")
            .unwrap_or(&self.pseudonym)
    }

    /// Format the shareable FaceTime Link URL:
    /// `https://facetime.apple.com/join#v=1&p=<pseud_no_prefix>&k=<b64url_33b_pub>`.
    pub fn url(&self) -> String {
        let k = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.public_key);
        format!(
            "{FACETIME_LINK_BASE_URL}#v=1&p={}&k={k}",
            self.pseudonym_bare()
        )
    }

    /// Parse a FaceTime Link URL (`https://facetime.apple.com/join#v=1&p=...&k=...`),
    /// returning `(pseudonym_with_prefix, compressed_33b_public_key)` and verifying the
    /// public key lies on P-256.
    pub fn parse_url(url: &str) -> Result<(String, [u8; 33])> {
        let fragment = url
            .split_once('#')
            .map(|(_, frag)| frag)
            .ok_or_else(|| IMessageError::Protocol("FaceTime link missing '#...' fragment".into()))?;
        let mut p_val: Option<&str> = None;
        let mut k_val: Option<&str> = None;
        for pair in fragment.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "p" => p_val = Some(v),
                    "k" => k_val = Some(v),
                    _ => {}
                }
            }
        }
        let bare_p = p_val
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| IMessageError::Protocol("FaceTime link missing 'p' parameter".into()))?;
        let k_b64 = k_val
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| IMessageError::Protocol("FaceTime link missing 'k' parameter".into()))?;
        let pub_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(k_b64)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(k_b64))
            .map_err(|e| IMessageError::Protocol(format!("FaceTime link 'k' base64url: {e}")))?;
        let pub_arr: [u8; 33] = pub_bytes.try_into().map_err(|_| {
            IMessageError::Protocol("FaceTime link public key must be 33-byte SEC-1".into())
        })?;
        // Validate point lies on NIST P-256.
        let _ = p256_decode_sec1_point(&pub_arr)?;
        Ok((normalize_pseudonym(bare_p)?, pub_arr))
    }

    /// Serialize link metadata as a protobuf [`ConversationLink`] (`is_activated = true`).
    pub fn to_proto(&self, originator: Option<Handle>) -> ConversationLink {
        ConversationLink {
            pseudonym: self.pseudonym.clone(),
            public_key: self.public_key.to_vec(),
            private_key: Vec::new(),
            invited_handles: Vec::new(),
            creation_date_epoch_time: self.creation_epoch_secs,
            group_uuid_string: self.group_uuid.clone(),
            originator_handle: originator,
            pseudonym_expiration_date_epoch_time: self.expiry_epoch_secs,
            is_activated: true,
            generator_descriptor: Some(ConversationLinkGeneratorDescriptor {
                generator_id: "enclave".to_owned(),
                generator_version: 1,
            }),
            link_name: self.link_name.clone().unwrap_or_default(),
            link_lifetime_scope: ConversationLinkLifetimeScope::Indefinite as i32,
        }
    }

    /// Build a `c = 242` `LinkCreated (11)` [`ConversationMessage`] to attach this link to a call.
    pub fn build_link_created_message(&self, originator: Option<Handle>) -> ConversationMessage {
        ConversationMessage {
            version: 1,
            r#type: ConversationMessageType::LinkCreated as i32,
            conversation_group_uuid_string: self.group_uuid.clone(),
            link: Some(self.to_proto(originator)),
            ..Default::default()
        }
    }

    /// Build an inner `LetMeInResponse (16)` [`ConversationMessage`] approving or denying a joiner.
    pub fn build_let_me_in_response(
        &self,
        approved: bool,
        originator: Option<Handle>,
    ) -> ConversationMessage {
        ConversationMessage {
            version: 1,
            r#type: ConversationMessageType::LetMeInResponse as i32,
            conversation_group_uuid_string: self.group_uuid.clone(),
            is_let_me_in_approved: Some(approved),
            link: approved.then(|| self.to_proto(originator)),
            ..Default::default()
        }
    }

    /// Decrypt an incoming `LetMeInRequest` using this link's private key.
    pub fn decrypt_let_me_in_request(
        &self,
        enc: &EncryptedConversationMessage,
    ) -> Result<DecryptedLetMeInRequest> {
        decrypt_let_me_in_request(&self.private_key, enc)
    }

    /// Encrypt an outgoing `LetMeInResponse` for `peer_public_key` using this link's private key.
    pub fn encrypt_let_me_in_response(
        &self,
        peer_public_key: &[u8],
        response: &ConversationMessage,
    ) -> Result<EncryptedConversationMessage> {
        encrypt_let_me_in_response(&self.private_key, peer_public_key, response)
    }
}

fn normalize_pseudonym(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IMessageError::Protocol("empty FaceTime link pseudonym".into()));
    }
    if let Some(bare) = trimmed.strip_prefix("pseud:") {
        if bare.trim().is_empty() {
            return Err(IMessageError::Protocol("empty FaceTime link pseudonym".into()));
        }
        Ok(format!("pseud:{}", bare.trim()))
    } else {
        Ok(format!("pseud:{trimmed}"))
    }
}

/// Output of [`decrypt_let_me_in_request`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedLetMeInRequest {
    /// Decoded inner `ConversationMessage` (typically carrying the joiner's `nickname`).
    #[zeroize(skip)]
    pub message: ConversationMessage,
    /// Joiner's 33-byte SEC-1 compressed ephemeral P-256 public key.
    #[zeroize(skip)]
    pub peer_public_key: [u8; 33],
    /// Derived 32-byte ECDH shared secret (zeroized on drop).
    pub shared_secret: [u8; 32],
}

impl std::fmt::Debug for DecryptedLetMeInRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedLetMeInRequest")
            .field("message", &self.message)
            .field("peer_public_key_hex", &hex::encode(self.peer_public_key))
            .field("shared_secret", &"<redacted>")
            .finish()
    }
}

fn lmi_aes_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| IMessageError::Crypto(format!("LetMeIn AES-256-GCM init: {e}")))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|e| IMessageError::Crypto(format!("LetMeIn AES-256-GCM encrypt: {e}")))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn lmi_aes_gcm_open(key: &[u8; 32], nonce_and_ct: &[u8]) -> Result<Vec<u8>> {
    if nonce_and_ct.len() < 12 + 16 {
        return Err(IMessageError::Crypto(
            "LetMeIn ciphertext too short (need >= 28 bytes)".into(),
        ));
    }
    let (nonce, ct) = nonce_and_ct.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| IMessageError::Crypto(format!("LetMeIn AES-256-GCM init: {e}")))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| IMessageError::Crypto("LetMeIn AES-256-GCM authentication failed".into()))
}

/// Decrypt an incoming `LetMeInRequest` (`EncryptedConversationMessage`) using the
/// FaceTime Link's 32-byte P-256 private key (`ECDH` + `HKDF-SHA256("FT-LMI-RequestKey")`
/// + `AES-256-GCM`).
pub fn decrypt_let_me_in_request(
    link_priv: &[u8; 32],
    enc: &EncryptedConversationMessage,
) -> Result<DecryptedLetMeInRequest> {
    let peer_pt = p256_decode_sec1_point(&enc.public_key)?;
    let peer_public_key = p256_encode_compressed_sec1(&peer_pt);
    let shared_secret = p256_ecdh_sec1(link_priv, &enc.public_key)?;
    let mut req_key_vec = hkdf_sha256(None, &shared_secret, LMI_REQUEST_KEY_INFO, 32)?;
    let mut req_key = [0u8; 32];
    req_key.copy_from_slice(&req_key_vec);
    req_key_vec.zeroize();

    let pt = lmi_aes_gcm_open(&req_key, &enc.conversation_message_bytes);
    req_key.zeroize();
    let pt = pt?;

    let message = ConversationMessage::decode(pt.as_slice()).map_err(|e| {
        IMessageError::Protocol(format!("decode inner LetMeInRequest ConversationMessage: {e}"))
    })?;
    Ok(DecryptedLetMeInRequest {
        message,
        peer_public_key,
        shared_secret,
    })
}

/// Encrypt a `LetMeInRequest` to a FaceTime Link's 33-byte SEC-1 compressed public key
/// (`ECDH` + `HKDF-SHA256("FT-LMI-RequestKey")` + `AES-256-GCM`), returning
/// `(encrypted_envelope, joiner_ephemeral_private_key)` so the joiner can later
/// decrypt the matching `LetMeInResponse`.
pub fn encrypt_let_me_in_request(
    link_public_key: &[u8],
    request: &ConversationMessage,
) -> Result<(EncryptedConversationMessage, [u8; 32])> {
    let (joiner_priv, joiner_pub) = generate_p256_sec1_keypair()?;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let enc = encrypt_let_me_in_request_with_key_and_nonce(
        &joiner_priv,
        &joiner_pub,
        link_public_key,
        request,
        &nonce,
    )?;
    Ok((enc, joiner_priv))
}

fn encrypt_let_me_in_request_with_key_and_nonce(
    joiner_priv: &[u8; 32],
    joiner_pub: &[u8; 33],
    link_public_key: &[u8],
    request: &ConversationMessage,
    nonce: &[u8; 12],
) -> Result<EncryptedConversationMessage> {
    let mut shared = p256_ecdh_sec1(joiner_priv, link_public_key)?;
    let mut req_key_vec = hkdf_sha256(None, &shared, LMI_REQUEST_KEY_INFO, 32)?;
    shared.zeroize();
    let mut req_key = [0u8; 32];
    req_key.copy_from_slice(&req_key_vec);
    req_key_vec.zeroize();

    let plaintext = request.encode_to_vec();
    let ct = lmi_aes_gcm_seal(&req_key, nonce, &plaintext);
    req_key.zeroize();
    Ok(EncryptedConversationMessage {
        public_key: joiner_pub.to_vec(),
        conversation_message_bytes: ct?,
    })
}

/// Encrypt a `LetMeInResponse` (`ConversationMessage`) for the joiner's P-256 public key
/// (`ECDH` + `HKDF-SHA256("FT-LMI-ResponseKey")` + `AES-256-GCM`).
pub fn encrypt_let_me_in_response(
    link_priv: &[u8; 32],
    peer_public_key: &[u8],
    response: &ConversationMessage,
) -> Result<EncryptedConversationMessage> {
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    encrypt_let_me_in_response_with_nonce(link_priv, peer_public_key, response, &nonce)
}

/// Deterministic variant of [`encrypt_let_me_in_response`] taking an explicit 12-byte GCM nonce.
pub fn encrypt_let_me_in_response_with_nonce(
    link_priv: &[u8; 32],
    peer_public_key: &[u8],
    response: &ConversationMessage,
    nonce: &[u8; 12],
) -> Result<EncryptedConversationMessage> {
    let link_pub = p256_public_compressed_sec1(link_priv)?;
    let mut shared = p256_ecdh_sec1(link_priv, peer_public_key)?;
    let mut resp_key_vec = hkdf_sha256(None, &shared, LMI_RESPONSE_KEY_INFO, 32)?;
    shared.zeroize();
    let mut resp_key = [0u8; 32];
    resp_key.copy_from_slice(&resp_key_vec);
    resp_key_vec.zeroize();

    let plaintext = response.encode_to_vec();
    let ct = lmi_aes_gcm_seal(&resp_key, nonce, &plaintext);
    resp_key.zeroize();
    Ok(EncryptedConversationMessage {
        public_key: link_pub.to_vec(),
        conversation_message_bytes: ct?,
    })
}

/// Decrypt an incoming `LetMeInResponse` (`EncryptedConversationMessage`) on the joiner side
/// using the joiner's ephemeral private key (`HKDF-SHA256("FT-LMI-ResponseKey")` + `AES-256-GCM`).
pub fn decrypt_let_me_in_response(
    joiner_priv: &[u8; 32],
    enc: &EncryptedConversationMessage,
) -> Result<ConversationMessage> {
    let mut shared = p256_ecdh_sec1(joiner_priv, &enc.public_key)?;
    let mut resp_key_vec = hkdf_sha256(None, &shared, LMI_RESPONSE_KEY_INFO, 32)?;
    shared.zeroize();
    let mut resp_key = [0u8; 32];
    resp_key.copy_from_slice(&resp_key_vec);
    resp_key_vec.zeroize();

    let pt = lmi_aes_gcm_open(&resp_key, &enc.conversation_message_bytes);
    resp_key.zeroize();
    let pt = pt?;

    ConversationMessage::decode(pt.as_slice()).map_err(|e| {
        IMessageError::Protocol(format!("decode inner LetMeInResponse ConversationMessage: {e}"))
    })
}

/// Wrap an [`EncryptedConversationMessage`] in an outer `c = 242` `EncryptedMessage (13)`
/// [`ConversationMessage`] with the specified `enclosed_encrypted_type`.
pub fn wrap_encrypted_control_message(
    enclosed_type: ConversationMessageType,
    encrypted: EncryptedConversationMessage,
) -> ConversationMessage {
    ConversationMessage {
        version: 1,
        r#type: ConversationMessageType::EncryptedMessage as i32,
        enclosed_encrypted_type: enclosed_type as i32,
        encrypted_message: Some(encrypted),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// FTWireMessage (c = 207 / 208 / 209 / 210 / 211 binary plist payload)
// ---------------------------------------------------------------------------

/// Binary plist signaling payload carried inside APNs FaceTime commands
/// `c = 207` (Join/Ring), `c = 208` (Leave/Cancel), `c = 209` (Update),
/// `c = 210` (PreKey), and `c = 211` (Wrapped MKM/SKM).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FTWireMessage {
    /// Conversation group UUID (`"s"` and `"fanout-groupID-key"`).
    pub group_id: String,
    /// Sender's QuickRelay participant identifier (`"participant-id-key"`).
    pub participant_id: Option<u64>,
    /// Mapping from handle URI (`tel:...`/`mailto:...`) to QuickRelay participant ID
    /// (`"uri-to-participant-id-key"`).
    pub uri_to_participant_id: BTreeMap<String, u64>,
    /// Participant handles in the conversation (`"fanout-groupMembers-key"`).
    pub group_members: Vec<String>,
    /// 65-byte uncompressed P-256 ephemeral PreKey (`"rtmpk"`).
    pub prekey: Option<Vec<u8>>,
    /// PreKey wrapping mode (`"rtmpwm"`, `1` for modern GFT).
    pub prekey_wrap_mode: Option<u64>,
    /// Binary plist `AVCData` (`"participant-data-key"`).
    pub participant_data: Option<Vec<u8>>,
    /// Notification kind (`"join-notification-key"`: `1=Join`, `2=Leave`, `3=Update`).
    pub join_notification: Option<u64>,
    /// Embedded protobuf `ConversationParticipantDidJoinContext` (for `c=207`)
    /// or `[0x10, 0x00]` (for `c=208`) under `"client-context-data-key"`.
    pub client_context_data: Option<Vec<u8>>,
    /// U+1 one-to-one mode flag (`"is-u-plus-one-key"`, used on `c=209`).
    pub is_u_plus_one: Option<bool>,
    /// Wrapped Media Key Material (`"rtmkm"`, used on `c=211`).
    pub wrapped_mkm: Option<Vec<u8>>,
    /// Wrapped Session Key Material (`"rtskm"`, used on `c=211`).
    pub wrapped_skm: Option<Vec<u8>>,
    /// Target URI for wrapped MKM (`"rtallmkmuri"`, used on `c=211`).
    pub mkm_target_uri: Option<String>,
    /// Any additional unknown plist entries preserved across decode.
    pub extra_fields: plist::Dictionary,
}

impl FTWireMessage {
    /// Build a `c = 207` Join / Ring [`FTWireMessage`] embedding a protobuf
    /// [`ConversationParticipantDidJoinContext`].
    #[allow(clippy::too_many_arguments)]
    pub fn join(
        group_id: impl Into<String>,
        participant_id: Option<u64>,
        uri_to_participant_id: BTreeMap<String, u64>,
        group_members: Vec<String>,
        prekey: Option<Vec<u8>>,
        participant_data: Option<Vec<u8>>,
        context: &ConversationParticipantDidJoinContext,
    ) -> Self {
        let prekey_wrap_mode = prekey.as_ref().map(|_| 1u64);
        Self {
            group_id: group_id.into(),
            participant_id,
            uri_to_participant_id,
            group_members,
            prekey,
            prekey_wrap_mode,
            participant_data,
            join_notification: Some(1),
            client_context_data: Some(context.encode_to_vec()),
            ..Default::default()
        }
    }

    /// Build a `c = 208` Leave / Cancel / Hang Up [`FTWireMessage`].
    pub fn leave(group_id: impl Into<String>, participant_id: Option<u64>) -> Self {
        Self {
            group_id: group_id.into(),
            participant_id,
            join_notification: Some(2),
            client_context_data: Some(LEAVE_CLIENT_CONTEXT_DATA.to_vec()),
            ..Default::default()
        }
    }

    /// Build a `c = 209` Group Conversation Update [`FTWireMessage`].
    pub fn update(
        group_id: impl Into<String>,
        participant_id: Option<u64>,
        group_members: Vec<String>,
        is_u_plus_one: bool,
        client_context_data: Option<Vec<u8>>,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            participant_id,
            group_members,
            join_notification: Some(3),
            client_context_data,
            is_u_plus_one: Some(is_u_plus_one),
            ..Default::default()
        }
    }

    /// Build a `c = 210` Ephemeral PreKey broadcast [`FTWireMessage`].
    pub fn prekey(
        group_id: impl Into<String>,
        participant_id: Option<u64>,
        rtmpk: Vec<u8>,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            participant_id,
            prekey: Some(rtmpk),
            prekey_wrap_mode: Some(1),
            ..Default::default()
        }
    }

    /// Build a `c = 211` unicast wrapped MKM / SKM [`FTWireMessage`].
    pub fn wrapped_keys(
        group_id: impl Into<String>,
        participant_id: Option<u64>,
        wrapped_mkm: Option<Vec<u8>>,
        wrapped_skm: Option<Vec<u8>>,
        mkm_target_uri: Option<String>,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            participant_id,
            wrapped_mkm,
            wrapped_skm,
            mkm_target_uri,
            ..Default::default()
        }
    }

    /// Encode this [`FTWireMessage`] as a deterministic Apple `bplist00` binary plist.
    pub fn encode_bplist(&self) -> Vec<u8> {
        let mut entries: Vec<(String, BValue)> = Vec::new();
        if !self.group_id.is_empty() {
            entries.push(("s".into(), BValue::str(&self.group_id)));
            entries.push(("fanout-groupID-key".into(), BValue::str(&self.group_id)));
        }
        if let Some(pid) = self.participant_id {
            entries.push(("participant-id-key".into(), BValue::UInt(pid)));
        }
        if !self.uri_to_participant_id.is_empty() {
            let map_entries = self
                .uri_to_participant_id
                .iter()
                .map(|(u, &pid)| (u.clone(), BValue::UInt(pid)))
                .collect();
            entries.push((
                "uri-to-participant-id-key".into(),
                BValue::Dict(map_entries),
            ));
        }
        if !self.group_members.is_empty() {
            let arr = self
                .group_members
                .iter()
                .map(|m| BValue::str(m))
                .collect();
            entries.push(("fanout-groupMembers-key".into(), BValue::Array(arr)));
        }
        if let Some(ref pk) = self.prekey {
            entries.push(("rtmpk".into(), BValue::data(pk)));
        }
        if let Some(wm) = self.prekey_wrap_mode {
            entries.push(("rtmpwm".into(), BValue::UInt(wm)));
        }
        if let Some(ref pd) = self.participant_data {
            entries.push(("participant-data-key".into(), BValue::data(pd)));
        }
        if let Some(jn) = self.join_notification {
            entries.push(("join-notification-key".into(), BValue::UInt(jn)));
        }
        if let Some(ref ctx) = self.client_context_data {
            entries.push(("client-context-data-key".into(), BValue::data(ctx)));
        }
        if let Some(u1) = self.is_u_plus_one {
            entries.push(("is-u-plus-one-key".into(), BValue::Bool(u1)));
        }
        if let Some(ref mkm) = self.wrapped_mkm {
            entries.push(("rtmkm".into(), BValue::data(mkm)));
        }
        if let Some(ref skm) = self.wrapped_skm {
            entries.push(("rtskm".into(), BValue::data(skm)));
        }
        if let Some(ref uri) = self.mkm_target_uri {
            entries.push(("rtallmkmuri".into(), BValue::str(uri)));
        }
        write_bplist(&BValue::Dict(entries))
    }

    /// Decode an [`FTWireMessage`] from binary or XML plist bytes (with optional gzip wrapper).
    pub fn decode_plist(bytes: &[u8]) -> Result<Self> {
        let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
            gzip_decompress(bytes)?
        } else {
            bytes.to_vec()
        };
        let val: plist::Value = plist::from_bytes(&raw)
            .map_err(|e| IMessageError::Plist(format!("FTWireMessage plist decode: {e}")))?;
        let dict = val
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("FTWireMessage plist is not a dictionary".into()))?;

        let group_id = dict
            .get("s")
            .and_then(plist::Value::as_string)
            .or_else(|| dict.get("fanout-groupID-key").and_then(plist::Value::as_string))
            .unwrap_or_default()
            .to_owned();

        let participant_id = dict
            .get("participant-id-key")
            .and_then(plist_as_u64);

        let mut uri_to_participant_id = BTreeMap::new();
        if let Some(m) = dict
            .get("uri-to-participant-id-key")
            .and_then(plist::Value::as_dictionary)
        {
            for (k, v) in m {
                if let Some(pid) = plist_as_u64(v) {
                    uri_to_participant_id.insert(k.clone(), pid);
                }
            }
        }

        let group_members = dict
            .get("fanout-groupMembers-key")
            .and_then(plist::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(plist::Value::as_string)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let prekey = dict
            .get("rtmpk")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec);
        let prekey_wrap_mode = dict.get("rtmpwm").and_then(plist_as_u64);
        let participant_data = dict
            .get("participant-data-key")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec);
        let join_notification = dict.get("join-notification-key").and_then(plist_as_u64);
        let client_context_data = dict
            .get("client-context-data-key")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec);
        let is_u_plus_one = dict
            .get("is-u-plus-one-key")
            .and_then(plist::Value::as_boolean);
        let wrapped_mkm = dict
            .get("rtmkm")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec);
        let wrapped_skm = dict
            .get("rtskm")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec);
        let mkm_target_uri = dict
            .get("rtallmkmuri")
            .and_then(plist::Value::as_string)
            .map(str::to_owned);

        const KNOWN: &[&str] = &[
            "s",
            "fanout-groupID-key",
            "participant-id-key",
            "uri-to-participant-id-key",
            "fanout-groupMembers-key",
            "rtmpk",
            "rtmpwm",
            "participant-data-key",
            "join-notification-key",
            "client-context-data-key",
            "is-u-plus-one-key",
            "rtmkm",
            "rtskm",
            "rtallmkmuri",
        ];
        let mut extra_fields = plist::Dictionary::new();
        for (k, v) in dict {
            if !KNOWN.contains(&k.as_str()) {
                extra_fields.insert(k.clone(), v.clone());
            }
        }

        Ok(Self {
            group_id,
            participant_id,
            uri_to_participant_id,
            group_members,
            prekey,
            prekey_wrap_mode,
            participant_data,
            join_notification,
            client_context_data,
            is_u_plus_one,
            wrapped_mkm,
            wrapped_skm,
            mkm_target_uri,
            extra_fields,
        })
    }

    /// Decode `client-context-data-key` as a protobuf [`ConversationParticipantDidJoinContext`].
    pub fn decode_join_context(&self) -> Result<Option<ConversationParticipantDidJoinContext>> {
        let Some(ref raw) = self.client_context_data else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Ok(None);
        }
        let ctx = ConversationParticipantDidJoinContext::decode(raw.as_slice()).map_err(|e| {
            IMessageError::Protocol(format!(
                "decode ConversationParticipantDidJoinContext: {e}"
            ))
        })?;
        Ok(Some(ctx))
    }
}

/// Infer [`AvMode`] (`Audio` vs `Video`) from a decoded `ConversationParticipantDidJoinContext`.
pub fn resolve_join_av_mode(context: Option<&ConversationParticipantDidJoinContext>) -> AvMode {
    let Some(ctx) = context else {
        return AvMode::Audio;
    };
    if let Some(ref msg) = ctx.message {
        let mode = AvMode::from_proto(msg.av_mode);
        if mode != AvMode::None {
            return mode;
        }
    }
    if ctx.video == Some(true) || ctx.video_enabled == Some(true) {
        AvMode::Video
    } else {
        AvMode::Audio
    }
}

/// Evaluate Apple's native incoming-call ring condition for a `c = 207` Join message:
/// `sender != target` and (`message.type == Invitation` OR (`message.type == Unknown` with
/// no active participants)).
pub fn is_ring_invitation(
    context: Option<&ConversationParticipantDidJoinContext>,
    sender: Option<&str>,
    target: Option<&str>,
) -> bool {
    if let (Some(s), Some(t)) = (sender, target) {
        if !s.is_empty() && s.eq_ignore_ascii_case(t) {
            return false;
        }
    }
    let Some(ctx) = context else {
        return false;
    };
    let Some(ref msg) = ctx.message else {
        return false;
    };
    match ConversationMessageType::try_from(msg.r#type).ok() {
        Some(ConversationMessageType::Invitation) => true,
        Some(ConversationMessageType::Unknown) => msg.active_participants.is_empty(),
        _ => false,
    }
}

/// Compute the APNs outer `"cc"` control code for an outgoing `c = 242` [`ConversationMessage`].
///
/// Uses `20001` for `LetMeInDelegation (14)` and `msg.type` for all other control types.
pub fn control_code_for_message(msg: &ConversationMessage) -> u64 {
    if msg.r#type == ConversationMessageType::LetMeInDelegation as i32 {
        CC_LET_ME_IN_DELEGATION
    } else {
        msg.r#type.max(0) as u64
    }
}

/// Build a `c = 242` `Decline (9)` control message for `group_id`.
pub fn build_decline_message(group_id: impl Into<String>) -> ConversationMessage {
    ConversationMessage {
        version: 1,
        r#type: ConversationMessageType::Decline as i32,
        conversation_group_uuid_string: group_id.into(),
        ..Default::default()
    }
}

/// Build a `c = 242` `RespondedElsewhere (6)` control message (`disconnected_reason = 4`)
/// sent to own devices when answering a call to stop them from ringing.
pub fn build_responded_elsewhere_message(group_id: impl Into<String>) -> ConversationMessage {
    ConversationMessage {
        version: 1,
        r#type: ConversationMessageType::RespondedElsewhere as i32,
        conversation_group_uuid_string: group_id.into(),
        disconnected_reason: DISCONNECTED_REASON_RESPONDED_ELSEWHERE,
        ..Default::default()
    }
}

/// Build a `c = 242` `RequestVideoUpgrade (22)` control message.
pub fn build_request_video_upgrade_message(group_id: impl Into<String>) -> ConversationMessage {
    ConversationMessage {
        version: 1,
        r#type: ConversationMessageType::RequestVideoUpgrade as i32,
        conversation_group_uuid_string: group_id.into(),
        av_mode: Some(AvMode::Video.as_i32()),
        ..Default::default()
    }
}

/// Build a `c = 242` `ParticipantUpdated (33)` control message carrying updated `av_mode` and `avc_data`.
pub fn build_participant_updated_message(
    group_id: impl Into<String>,
    mut participant: ConversationParticipant,
    av_mode: AvMode,
) -> ConversationMessage {
    participant.av_mode = Some(av_mode.as_i32());
    ConversationMessage {
        version: 1,
        r#type: ConversationMessageType::ParticipantUpdated as i32,
        conversation_group_uuid_string: group_id.into(),
        active_participants: vec![participant],
        av_mode: Some(av_mode.as_i32()),
        ..Default::default()
    }
}

/// Parameters for constructing outgoing `c = 207` Join / Ring / Accept messages.
#[derive(Clone, Debug)]
pub struct FaceTimeJoinParams {
    pub group_id: String,
    pub report_id: Option<String>,
    pub av_mode: AvMode,
    pub participant_id: Option<u64>,
    pub uri_to_participant_id: BTreeMap<String, u64>,
    pub members: Vec<String>,
    pub prekey: Option<Vec<u8>>,
    pub participant_data: Option<Vec<u8>>,
    pub active_participants: Vec<ConversationParticipant>,
    pub messages_group_uuid: Option<String>,
    pub messages_group_name: Option<String>,
}

impl FaceTimeJoinParams {
    /// Create minimal join/ring parameters for a call with `group_id`, `members`, and `av_mode`.
    pub fn new(group_id: impl Into<String>, members: Vec<String>, av_mode: AvMode) -> Self {
        Self {
            group_id: group_id.into(),
            report_id: None,
            av_mode,
            participant_id: None,
            uri_to_participant_id: BTreeMap::new(),
            members,
            prekey: None,
            participant_data: None,
            active_participants: Vec::new(),
            messages_group_uuid: None,
            messages_group_name: None,
        }
    }

    /// Build the [`ConversationParticipantDidJoinContext`] protobuf for either a ringing
    /// peer (`ring = true` -> `Invitation (1)`) or non-ringing/self join (`ring = false` -> `Unknown (0)`).
    pub fn build_join_context(&self, ring: bool) -> ConversationParticipantDidJoinContext {
        let is_video = self.av_mode.is_video();
        let report_data = self.report_id.as_ref().map(|id| ConversationReport {
            conversation_id: id.clone(),
            timebase: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
        });
        let msg_type = if ring {
            ConversationMessageType::Invitation
        } else {
            ConversationMessageType::Unknown
        };
        let embedded = ConversationMessage {
            version: 1,
            r#type: msg_type as i32,
            active_participants: self.active_participants.clone(),
            conversation_group_uuid_string: self.group_id.clone(),
            report_data,
            av_mode: Some(self.av_mode.as_i32()),
            ..Default::default()
        };
        ConversationParticipantDidJoinContext {
            version: 1,
            members: self
                .members
                .iter()
                .map(|u| member_from_uri(u, None))
                .collect(),
            message: Some(embedded),
            messages_group_uuid_string: self.messages_group_uuid.clone().unwrap_or_default(),
            messages_group_name: self.messages_group_name.clone().unwrap_or_default(),
            video: Some(is_video),
            video_enabled: Some(is_video),
            provider_identifier: FACETIME_PROVIDER_IDENTIFIER.to_owned(),
            is_gondola_calling_available: true,
            is_gft_downgrade_to_one_to_one_available: Some(true),
            is_u_plus_n_downgrade_available: Some(true),
            supports_leave_context: Some(true),
            ..Default::default()
        }
    }

    /// Build the complete [`FTWireMessage`] for `c = 207`.
    pub fn build_wire_message(&self, ring: bool) -> FTWireMessage {
        let ctx = self.build_join_context(ring);
        FTWireMessage::join(
            &self.group_id,
            self.participant_id,
            self.uri_to_participant_id.clone(),
            self.members.clone(),
            self.prekey.clone(),
            self.participant_data.clone(),
            &ctx,
        )
    }
}

// ---------------------------------------------------------------------------
// QuickRelay Allocation Response (`com.apple.private.alloy.quickrelay`)
// ---------------------------------------------------------------------------

/// One peer device entry inside a QuickRelay allocation response's `"qal"` array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickRelayParticipant {
    /// Assigned QuickRelay participant ID (`"qri"`).
    pub participant_id: i64,
    /// Participant handle URI (`"tP"`).
    pub uri: String,
    /// Device APNs push token (`"t"`).
    pub push_token: Vec<u8>,
}

/// Parsed asynchronous QuickRelay allocation response received on APNs topic
/// `com.apple.private.alloy.quickrelay`.
#[derive(Clone, PartialEq, Eq)]
pub struct QuickRelayAllocation {
    /// Correlating request UUID (`"U"`).
    pub request_uuid: Option<String>,
    /// Raw session UUID bytes (`"qids"`).
    pub session_id: Vec<u8>,
    /// Uppercase formatted session UUID derived from `qids`.
    pub session_uuid: String,
    /// Our assigned QuickRelay participant ID (`"qri"`).
    pub participant_id: i64,
    /// Assigned participant allocations (`"qal"`).
    pub participants: Vec<QuickRelayParticipant>,
    /// Relay server IP address (`"qrip"`, 4-byte IPv4 or 16-byte IPv6).
    pub relay_ip: IpAddr,
    /// Relay server UDP port (`"qrp"`).
    pub relay_port: u16,
    /// Opaque QuickRelay session token (`"qrst"`).
    pub session_token: Vec<u8>,
    /// 20-byte QuickRelay session key (`"qrsk"`, redacted in `Debug`).
    pub session_key: Vec<u8>,
    /// QuickRelay relay server identifier (`"qrsi"`).
    pub relay_id: Vec<u8>,
    /// Optional status code (`"s"`), `0` on success.
    pub status: Option<i64>,
}

impl std::fmt::Debug for QuickRelayAllocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickRelayAllocation")
            .field("request_uuid", &self.request_uuid)
            .field("session_uuid", &self.session_uuid)
            .field("participant_id", &self.participant_id)
            .field("participants_len", &self.participants.len())
            .field("relay_ip", &self.relay_ip)
            .field("relay_port", &self.relay_port)
            .field("session_token_len", &self.session_token.len())
            .field("session_key", &"<redacted>")
            .field("relay_id_len", &self.relay_id.len())
            .field("status", &self.status)
            .finish()
    }
}

impl QuickRelayAllocation {
    /// Return the relay server UDP socket address (`relay_ip:relay_port`).
    pub fn relay_socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.relay_ip, self.relay_port)
    }

    /// Parse a QuickRelay allocation response from raw binary or XML plist bytes.
    pub fn from_plist_bytes(bytes: &[u8]) -> Result<Self> {
        let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
            gzip_decompress(bytes)?
        } else {
            bytes.to_vec()
        };
        let val: plist::Value = plist::from_bytes(&raw)
            .map_err(|e| IMessageError::Plist(format!("QuickRelay response plist: {e}")))?;
        let dict = val
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("QuickRelay response is not a dict".into()))?;
        Self::from_plist_dict(dict)
    }

    /// Parse a QuickRelay allocation response from a decoded plist dictionary.
    pub fn from_plist_dict(dict: &plist::Dictionary) -> Result<Self> {
        let status = dict.get("s").and_then(plist::Value::as_signed_integer);
        if let Some(st) = status {
            if st != 0 {
                return Err(IMessageError::Protocol(format!(
                    "QuickRelay allocation failed with status {st}"
                )));
            }
        }

        let request_uuid = dict
            .get("U")
            .and_then(plist::Value::as_data)
            .map(uuid_string)
            .or_else(|| dict.get("U").and_then(plist::Value::as_string).map(str::to_owned));

        let (session_id, session_uuid) = match dict.get("qids") {
            Some(v) if v.as_data().is_some() => {
                let data = v.as_data().unwrap().to_vec();
                let formatted = uuid_string(&data);
                (data, formatted)
            }
            Some(v) if v.as_string().is_some() => {
                let s = v.as_string().unwrap().to_owned();
                let bytes = crate::messages::parse_uuid_bytes(&s)
                    .map(|b| b.to_vec())
                    .unwrap_or_else(|_| s.as_bytes().to_vec());
                (bytes, s)
            }
            _ => {
                return Err(IMessageError::Protocol(
                    "QuickRelay response missing 'qids'".into(),
                ));
            }
        };

        let participant_id = dict
            .get("qri")
            .and_then(plist_as_i64)
            .ok_or_else(|| IMessageError::Protocol("QuickRelay response missing 'qri'".into()))?;

        let mut participants = Vec::new();
        if let Some(qal) = dict.get("qal").and_then(plist::Value::as_array) {
            for item in qal {
                let Some(entry) = item.as_dictionary() else {
                    continue;
                };
                let Some(pid) = entry.get("qri").and_then(plist_as_i64) else {
                    continue;
                };
                let uri = entry
                    .get("tP")
                    .and_then(plist::Value::as_string)
                    .unwrap_or_default()
                    .to_owned();
                let push_token = entry
                    .get("t")
                    .and_then(plist::Value::as_data)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default();
                participants.push(QuickRelayParticipant {
                    participant_id: pid,
                    uri,
                    push_token,
                });
            }
        }

        let relay_ip = match dict.get("qrip") {
            Some(v) if v.as_data().is_some() => {
                let b = v.as_data().unwrap();
                if b.len() == 4 {
                    IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
                } else if b.len() == 16 {
                    let arr: [u8; 16] = b.try_into().unwrap();
                    IpAddr::V6(Ipv6Addr::from(arr))
                } else {
                    return Err(IMessageError::Protocol(format!(
                        "QuickRelay 'qrip' must be 4 or 16 bytes (got {})",
                        b.len()
                    )));
                }
            }
            Some(v) if v.as_string().is_some() => v
                .as_string()
                .unwrap()
                .parse::<IpAddr>()
                .map_err(|e| IMessageError::Protocol(format!("QuickRelay 'qrip' parse: {e}")))?,
            _ => {
                return Err(IMessageError::Protocol(
                    "QuickRelay response missing 'qrip'".into(),
                ));
            }
        };

        let relay_port_u64 = dict
            .get("qrp")
            .and_then(plist_as_u64)
            .ok_or_else(|| IMessageError::Protocol("QuickRelay response missing 'qrp'".into()))?;
        let relay_port = u16::try_from(relay_port_u64).map_err(|_| {
            IMessageError::Protocol(format!("QuickRelay 'qrp' out of u16 range: {relay_port_u64}"))
        })?;

        let session_token = dict
            .get("qrst")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| IMessageError::Protocol("QuickRelay response missing 'qrst'".into()))?;

        let session_key = dict
            .get("qrsk")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| IMessageError::Protocol("QuickRelay response missing 'qrsk'".into()))?;

        let relay_id = match dict.get("qrsi") {
            Some(v) if v.as_data().is_some() => v.as_data().unwrap().to_vec(),
            Some(v) if v.as_string().is_some() => v.as_string().unwrap().as_bytes().to_vec(),
            _ => Vec::new(),
        };

        Ok(Self {
            request_uuid,
            session_id,
            session_uuid,
            participant_id,
            participants,
            relay_ip,
            relay_port,
            session_token,
            session_key,
            relay_id,
            status,
        })
    }
}

// ---------------------------------------------------------------------------
// Incoming FaceTime APNs Events
// ---------------------------------------------------------------------------

/// Envelope metadata attached to incoming FaceTime APNs signaling events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaceTimeEventMeta {
    pub sender: Option<String>,
    pub target_uri: Option<String>,
    pub sender_token: Option<Vec<u8>>,
    pub uuid: Option<String>,
    pub timestamp_ns: Option<u64>,
    pub verified: Option<bool>,
}

/// Incoming FaceTime signaling or QuickRelay allocation event routed from APNs topics
/// `com.apple.private.alloy.facetime.multi`, `com.apple.private.alloy.facetime.video`,
/// and `com.apple.private.alloy.quickrelay`.
#[derive(Clone, Debug)]
pub enum FaceTimeEvent {
    /// Asynchronous QuickRelay allocation response (`com.apple.private.alloy.quickrelay`).
    QuickRelayAllocation(QuickRelayAllocation),
    /// `c = 207` Join / Ring notification.
    Join {
        topic: String,
        wire: FTWireMessage,
        context: Option<ConversationParticipantDidJoinContext>,
        av_mode: AvMode,
        is_ring: bool,
        is_initiator: bool,
        meta: FaceTimeEventMeta,
    },
    /// `c = 208` Leave / Cancel / Hang Up notification.
    Leave {
        topic: String,
        wire: FTWireMessage,
        meta: FaceTimeEventMeta,
    },
    /// `c = 209` Group conversation update (`AddMember` / `RemoveMember`).
    Update {
        topic: String,
        wire: FTWireMessage,
        meta: FaceTimeEventMeta,
    },
    /// `c = 210` Ephemeral PreKey broadcast.
    PreKey {
        topic: String,
        wire: FTWireMessage,
        meta: FaceTimeEventMeta,
    },
    /// `c = 211` Unicast wrapped MKM / SKM media & session keys.
    WrappedKeys {
        topic: String,
        wire: FTWireMessage,
        meta: FaceTimeEventMeta,
    },
    /// `c = 242` Control `ConversationMessage` (`Invitation`, `Decline`, `RespondedElsewhere`,
    /// `LinkCreated`, `RequestVideoUpgrade`, `ParticipantUpdated`, `LetMeInRequest`/`Response`, etc.).
    Control {
        topic: String,
        message: ConversationMessage,
        control_code: Option<i64>,
        meta: FaceTimeEventMeta,
    },
    /// `c = 255` Delivery confirmation on a FaceTime topic.
    SendConfirm {
        topic: String,
        uuid: Option<String>,
        status: i64,
    },
    /// `c = 120` Server error on a FaceTime topic.
    Error {
        topic: String,
        for_uuid: Option<String>,
        status: Option<i64>,
        error: Option<String>,
    },
    /// Unrecognized command on a FaceTime topic.
    Unknown {
        topic: String,
        command: i64,
        raw: plist::Dictionary,
    },
}

fn plist_as_u64(v: &plist::Value) -> Option<u64> {
    v.as_unsigned_integer()
        .or_else(|| v.as_signed_integer().and_then(|n| u64::try_from(n).ok()))
}

fn plist_as_i64(v: &plist::Value) -> Option<i64> {
    v.as_signed_integer()
        .or_else(|| v.as_unsigned_integer().and_then(|n| i64::try_from(n).ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facetime_link_url_generation_and_parsing_roundtrip() {
        let link = FaceTimeLink::generate(
            "pseud:AbCdEf123456",
            "11111111-2222-4333-8444-555555555555",
            365 * 86_400,
        )
        .unwrap();
        assert_eq!(link.pseudonym, "pseud:AbCdEf123456");
        assert_eq!(link.pseudonym_bare(), "AbCdEf123456");
        assert!(matches!(link.public_key[0], 0x02 | 0x03));

        let url = link.url();
        assert!(
            url.starts_with("https://facetime.apple.com/join#v=1&p=AbCdEf123456&k="),
            "unexpected URL: {url}"
        );
        assert!(
            !url.contains('=' ) || url.matches('=').count() == 3,
            "k must be URL_SAFE_NO_PAD base64: {url}"
        );

        let (parsed_pseud, parsed_pub) = FaceTimeLink::parse_url(&url).unwrap();
        assert_eq!(parsed_pseud, "pseud:AbCdEf123456");
        assert_eq!(parsed_pub, link.public_key);

        // LinkCreated proto message
        let created = link.build_link_created_message(Some(handle_from_uri("tel:+14155550100")));
        assert_eq!(created.r#type, ConversationMessageType::LinkCreated as i32);
        let proto_link = created.link.expect("ConversationLink present");
        assert_eq!(proto_link.pseudonym, "pseud:AbCdEf123456");
        assert_eq!(proto_link.public_key, link.public_key);
        assert_eq!(
            proto_link.group_uuid_string,
            "11111111-2222-4333-8444-555555555555"
        );
        assert!(proto_link.is_activated);

        // Reject invalid off-curve key
        let bad_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x04u8; 33]);
        assert!(FaceTimeLink::parse_url(&format!(
            "https://facetime.apple.com/join#v=1&p=abc&k={bad_key}"
        ))
        .is_err());
    }

    #[test]
    fn let_me_in_request_and_response_ecdh_hkdf_aes_gcm_roundtrip() {
        let link = FaceTimeLink::generate(
            "pseud:GondolaTestLink",
            "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
            86_400,
        )
        .unwrap();

        // Joiner builds and encrypts LetMeInRequest
        let join_req = ConversationMessage {
            version: 1,
            r#type: ConversationMessageType::LetMeInRequest as i32,
            nickname: Some("Guest Alice".into()),
            ..Default::default()
        };
        let (enc_req, joiner_priv) = encrypt_let_me_in_request(&link.public_key, &join_req).unwrap();
        assert_eq!(enc_req.public_key.len(), 33);
        assert!(enc_req.conversation_message_bytes.len() > 28);

        // Outer c=242 wrapper
        let wrapped_req = wrap_encrypted_control_message(
            ConversationMessageType::LetMeInRequest,
            enc_req.clone(),
        );
        let wire_bytes = wrapped_req.encode_to_vec();
        let decoded_outer = ConversationMessage::decode(wire_bytes.as_slice()).unwrap();
        assert_eq!(
            decoded_outer.r#type,
            ConversationMessageType::EncryptedMessage as i32
        );
        assert_eq!(
            decoded_outer.enclosed_encrypted_type,
            ConversationMessageType::LetMeInRequest as i32
        );

        // Host decrypts LetMeInRequest
        let decrypted = link
            .decrypt_let_me_in_request(decoded_outer.encrypted_message.as_ref().unwrap())
            .unwrap();
        assert_eq!(decrypted.message.nickname.as_deref(), Some("Guest Alice"));
        assert_eq!(decrypted.peer_public_key.as_slice(), enc_req.public_key.as_slice());

        // Tampered ciphertext must fail authentication
        let mut tampered = enc_req.clone();
        *tampered.conversation_message_bytes.last_mut().unwrap() ^= 0xFF;
        assert!(link.decrypt_let_me_in_request(&tampered).is_err());

        // Host builds & encrypts LetMeInResponse approval
        let resp_msg = link.build_let_me_in_response(true, Some(handle_from_uri("mailto:host@example.com")));
        let enc_resp = link
            .encrypt_let_me_in_response(&decrypted.peer_public_key, &resp_msg)
            .unwrap();
        assert_eq!(enc_resp.public_key, link.public_key);

        // Joiner decrypts LetMeInResponse
        let decrypted_resp = decrypt_let_me_in_response(&joiner_priv, &enc_resp).unwrap();
        assert_eq!(
            decrypted_resp.r#type,
            ConversationMessageType::LetMeInResponse as i32
        );
        assert_eq!(decrypted_resp.is_let_me_in_approved, Some(true));
        assert_eq!(
            decrypted_resp.conversation_group_uuid_string,
            "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"
        );
        let resp_link = decrypted_resp.link.expect("approved response carries link");
        assert_eq!(resp_link.pseudonym, "pseud:GondolaTestLink");
        assert!(resp_link.is_activated);
    }

    #[test]
    fn ft_wire_message_join_leave_update_prekey_wrapped_keys_roundtrip() {
        let mut uri_map = BTreeMap::new();
        uri_map.insert("tel:+14155550100".into(), 1001);
        uri_map.insert("mailto:bob@example.com".into(), 2002);

        let mut params = FaceTimeJoinParams::new(
            "12345678-1234-4123-8123-123456789ABC",
            vec!["tel:+14155550100".into(), "mailto:bob@example.com".into()],
            AvMode::Video,
        );
        params.participant_id = Some(1001);
        params.uri_to_participant_id = uri_map.clone();
        params.prekey = Some(vec![0x04; 65]);
        params.participant_data = Some(vec![0xAA, 0xBB, 0xCC]);

        // c=207 Join / Ring (video)
        let join_wire = params.build_wire_message(true);
        let bplist = join_wire.encode_bplist();
        let decoded = FTWireMessage::decode_plist(&bplist).unwrap();
        assert_eq!(decoded.group_id, "12345678-1234-4123-8123-123456789ABC");
        assert_eq!(decoded.participant_id, Some(1001));
        assert_eq!(decoded.uri_to_participant_id, uri_map);
        assert_eq!(decoded.prekey.as_deref(), Some(&[0x04u8; 65][..]));
        assert_eq!(decoded.prekey_wrap_mode, Some(1));
        assert_eq!(decoded.participant_data.as_deref(), Some(&[0xAA, 0xBB, 0xCC][..]));
        assert_eq!(decoded.join_notification, Some(1));

        let ctx = decoded.decode_join_context().unwrap().unwrap();
        assert_eq!(ctx.provider_identifier, FACETIME_PROVIDER_IDENTIFIER);
        assert_eq!(ctx.video, Some(true));
        assert_eq!(ctx.video_enabled, Some(true));
        assert_eq!(resolve_join_av_mode(Some(&ctx)), AvMode::Video);
        assert!(is_ring_invitation(
            Some(&ctx),
            Some("tel:+14155550100"),
            Some("mailto:bob@example.com"),
        ));
        assert!(!is_ring_invitation(
            Some(&ctx),
            Some("tel:+14155550100"),
            Some("tel:+14155550100"),
        ));

        // Audio mode check
        let audio_params = FaceTimeJoinParams::new(
            "12345678-1234-4123-8123-123456789ABC",
            vec!["tel:+14155550100".into()],
            AvMode::Audio,
        );
        let audio_ctx = audio_params
            .build_wire_message(true)
            .decode_join_context()
            .unwrap()
            .unwrap();
        assert_eq!(audio_ctx.video, Some(false));
        assert_eq!(resolve_join_av_mode(Some(&audio_ctx)), AvMode::Audio);

        // c=208 Leave
        let leave_wire = FTWireMessage::leave("GRP-1", Some(1001));
        let dec_leave = FTWireMessage::decode_plist(&leave_wire.encode_bplist()).unwrap();
        assert_eq!(dec_leave.join_notification, Some(2));
        assert_eq!(
            dec_leave.client_context_data.as_deref(),
            Some(LEAVE_CLIENT_CONTEXT_DATA)
        );

        // c=209 Update
        let upd_wire = FTWireMessage::update(
            "GRP-1",
            Some(1001),
            vec!["tel:+14155550100".into()],
            true,
            None,
        );
        let dec_upd = FTWireMessage::decode_plist(&upd_wire.encode_bplist()).unwrap();
        assert_eq!(dec_upd.join_notification, Some(3));
        assert_eq!(dec_upd.is_u_plus_one, Some(true));

        // c=210 PreKey
        let pk_wire = FTWireMessage::prekey("GRP-1", Some(1001), vec![0x04; 65]);
        let dec_pk = FTWireMessage::decode_plist(&pk_wire.encode_bplist()).unwrap();
        assert_eq!(dec_pk.prekey_wrap_mode, Some(1));
        assert_eq!(dec_pk.prekey.as_deref(), Some(&[0x04u8; 65][..]));

        // c=211 Wrapped keys
        let wk_wire = FTWireMessage::wrapped_keys(
            "GRP-1",
            Some(1001),
            Some(vec![0x11; 40]),
            Some(vec![0x22; 40]),
            Some("mailto:bob@example.com".into()),
        );
        let dec_wk = FTWireMessage::decode_plist(&wk_wire.encode_bplist()).unwrap();
        assert_eq!(dec_wk.wrapped_mkm.as_deref(), Some(&[0x11u8; 40][..]));
        assert_eq!(dec_wk.wrapped_skm.as_deref(), Some(&[0x22u8; 40][..]));
        assert_eq!(dec_wk.mkm_target_uri.as_deref(), Some("mailto:bob@example.com"));

        // Control code mapping
        let deleg = ConversationMessage {
            r#type: ConversationMessageType::LetMeInDelegation as i32,
            ..Default::default()
        };
        assert_eq!(control_code_for_message(&deleg), CC_LET_ME_IN_DELEGATION);
        assert_eq!(control_code_for_message(&build_decline_message("GRP-1")), 9);
        assert_eq!(
            control_code_for_message(&build_responded_elsewhere_message("GRP-1")),
            6
        );
    }

    #[test]
    fn quickrelay_allocation_plist_parser() {
        let req_uuid = [0x11u8; 16];
        let sess_uuid = [0x22u8; 16];
        let bplist = write_bplist(&BValue::Dict(vec![
            ("U".into(), BValue::data(&req_uuid)),
            ("qids".into(), BValue::data(&sess_uuid)),
            ("qri".into(), BValue::UInt(9001)),
            (
                "qal".into(),
                BValue::Array(vec![
                    BValue::Dict(vec![
                        ("qri".into(), BValue::UInt(9001)),
                        ("tP".into(), BValue::str("tel:+14155550100")),
                        ("t".into(), BValue::data(&[0xAA; 32])),
                    ]),
                    BValue::Dict(vec![
                        ("qri".into(), BValue::UInt(9002)),
                        ("tP".into(), BValue::str("mailto:bob@example.com")),
                        ("t".into(), BValue::data(&[0xBB; 32])),
                    ]),
                ]),
            ),
            ("qrip".into(), BValue::data(&[17, 253, 14, 9])),
            ("qrp".into(), BValue::UInt(3478)),
            ("qrst".into(), BValue::data(b"relay-session-token")),
            ("qrsk".into(), BValue::data(&[0x77; 20])),
            ("qrsi".into(), BValue::data(b"qr-relay-01")),
            ("s".into(), BValue::UInt(0)),
        ]));

        let alloc = QuickRelayAllocation::from_plist_bytes(&bplist).unwrap();
        assert_eq!(alloc.request_uuid.as_deref(), Some(uuid_string(&req_uuid).as_str()));
        assert_eq!(alloc.session_id, sess_uuid);
        assert_eq!(alloc.session_uuid, uuid_string(&sess_uuid));
        assert_eq!(alloc.participant_id, 9001);
        assert_eq!(alloc.participants.len(), 2);
        assert_eq!(alloc.participants[1].participant_id, 9002);
        assert_eq!(alloc.participants[1].uri, "mailto:bob@example.com");
        assert_eq!(alloc.participants[1].push_token, vec![0xBB; 32]);
        assert_eq!(alloc.relay_ip, IpAddr::V4(Ipv4Addr::new(17, 253, 14, 9)));
        assert_eq!(alloc.relay_port, 3478);
        assert_eq!(
            alloc.relay_socket_addr(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(17, 253, 14, 9)), 3478)
        );
        assert_eq!(alloc.session_token, b"relay-session-token");
        assert_eq!(alloc.session_key, vec![0x77; 20]);
        assert_eq!(alloc.relay_id, b"qr-relay-01");
        assert_eq!(alloc.status, Some(0));

        // Debug must redact session_key
        let dbg = format!("{alloc:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("777777"));

        // Non-zero status must return error
        let err_bplist = write_bplist(&BValue::Dict(vec![("s".into(), BValue::UInt(500))]));
        assert!(QuickRelayAllocation::from_plist_bytes(&err_bplist).is_err());
    }
}
