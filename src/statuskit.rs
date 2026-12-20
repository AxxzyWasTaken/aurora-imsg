//! Apple Focus / Availability StatusKit protocol (`src/statuskit.rs`).
//!
//! # Purpose
//!
//! Implements the wire payload and encrypted channel layer of Apple's
//! `StatusKit.framework` (`com.apple.statuskit` / `com.apple.availability`),
//! used by iMessage to broadcast and observe Do Not Disturb / Focus status
//! ("Notifications Silenced") across trusted contacts:
//!
//! - [`AvailabilityStatus`]: Focus / availability payload (`a` = available flag,
//!   optional expiration timestamp, status UUID, creation timestamp).
//! - [`StatusPublishRequest`]: Mirrors `SKStatusPublishRequest`
//!   (`statusUniqueIdentifier`, `dateCreated`, `isScheduledRequest`,
//!   `isSecondaryDeviceRepublish`, `statusPayload`).
//! - [`StatusChannelKey`] & [`StatusKitManager`]: AES-256-GCM encryption and
//!   decryption of status updates per shared channel key, plus per-contact
//!   availability cache.

use crate::error::{IMessageError, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// APNs topic used for StatusKit channel notifications.
pub const TOPIC_STATUSKIT: &str = "com.apple.statuskit";
/// StatusKit status type identifier for Focus / Notifications Silenced.
pub const STATUS_TYPE_AVAILABILITY: &str = "com.apple.availability";

/// Focus / Availability status payload (`SKStatusPayload` dictionary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilityStatus {
    /// `true` = available (Focus off); `false` = Notifications Silenced (Focus active).
    pub is_available: bool,
    /// Optional Focus mode display identifier (e.g. `"com.apple.donotdisturb.mode.default"`).
    pub focus_mode_id: Option<String>,
    /// Optional Unix timestamp in seconds when this status expires.
    pub expires_at_s: Option<u64>,
    /// Payload schema version (default `1`).
    pub version: u32,
}

impl AvailabilityStatus {
    pub fn available() -> Self {
        Self {
            is_available: true,
            focus_mode_id: None,
            expires_at_s: None,
            version: 1,
        }
    }

    pub fn silenced(focus_mode_id: Option<String>, expires_at_s: Option<u64>) -> Self {
        Self {
            is_available: false,
            focus_mode_id,
            expires_at_s,
            version: 1,
        }
    }

    /// Encode as a binary plist (`SKStatusPayload`).
    pub fn to_bplist(&self) -> Vec<u8> {
        use crate::messages::BValue;
        let mut entries = vec![
            ("a".into(), BValue::Bool(self.is_available)),
            ("v".into(), BValue::UInt(self.version as u64)),
        ];
        if let Some(mode) = &self.focus_mode_id {
            entries.push(("m".into(), BValue::str(mode)));
        }
        if let Some(exp) = self.expires_at_s {
            entries.push(("e".into(), BValue::UInt(exp)));
        }
        crate::messages::write_bplist(&BValue::Dict(entries))
    }

    /// Decode from a binary plist (`SKStatusPayload`).
    pub fn from_bplist(bytes: &[u8]) -> Result<Self> {
        let v: plist::Value = plist::from_bytes(bytes)
            .map_err(|e| IMessageError::Plist(format!("StatusKit payload: {e}")))?;
        let d = v
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("StatusKit payload not a dict".into()))?;
        let is_available = d
            .get("a")
            .and_then(plist::Value::as_boolean)
            .ok_or_else(|| IMessageError::Plist("StatusKit payload missing 'a'".into()))?;
        Ok(Self {
            is_available,
            focus_mode_id: d.get("m").and_then(plist::Value::as_string).map(str::to_owned),
            expires_at_s: d.get("e").and_then(plist::Value::as_unsigned_integer),
            version: d
                .get("v")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(1) as u32,
        })
    }
}

/// Mirrors `SKStatusPublishRequest` from macOS 26.5.2 `StatusKit.framework`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusPublishRequest {
    pub status_unique_id: String,
    pub status_type: String,
    pub date_created_s: u64,
    pub is_scheduled_request: bool,
    pub is_secondary_device_republish: bool,
    pub payload_bytes: Vec<u8>,
}

/// Shared 32-byte channel encryption key distributed to contacts allowed to
/// observe our Focus status (or received from a contact).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct StatusChannelKey {
    pub channel_id: String,
    pub key: [u8; 32],
}

impl std::fmt::Debug for StatusChannelKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatusChannelKey")
            .field("channel_id", &self.channel_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl StatusChannelKey {
    pub fn generate(channel_id: impl Into<String>) -> Self {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self {
            channel_id: channel_id.into(),
            key,
        }
    }
}

/// Wire envelope of an encrypted StatusKit update on a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedStatusUpdate {
    pub channel_id: String,
    pub status_type: String,
    pub status_unique_id: String,
    pub date_created_s: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl EncryptedStatusUpdate {
    fn aad(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.channel_id.len() + self.status_type.len() + self.status_unique_id.len() + 16,
        );
        out.extend_from_slice(b"SKv1|");
        out.extend_from_slice(self.channel_id.as_bytes());
        out.push(b'|');
        out.extend_from_slice(self.status_type.as_bytes());
        out.push(b'|');
        out.extend_from_slice(self.status_unique_id.as_bytes());
        out.extend_from_slice(&self.date_created_s.to_be_bytes());
        out
    }

    pub fn to_bplist(&self) -> Vec<u8> {
        use crate::messages::BValue;
        crate::messages::write_bplist(&BValue::Dict(vec![
            ("ch".into(), BValue::str(&self.channel_id)),
            ("st".into(), BValue::str(&self.status_type)),
            ("id".into(), BValue::str(&self.status_unique_id)),
            ("ts".into(), BValue::UInt(self.date_created_s)),
            ("iv".into(), BValue::data(&self.nonce)),
            ("ct".into(), BValue::data(&self.ciphertext)),
        ]))
    }

    pub fn from_bplist(bytes: &[u8]) -> Result<Self> {
        let v: plist::Value = plist::from_bytes(bytes)
            .map_err(|e| IMessageError::Plist(format!("StatusKit update: {e}")))?;
        let d = v
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("StatusKit update not a dict".into()))?;
        let get_s = |k: &str| {
            d.get(k)
                .and_then(plist::Value::as_string)
                .map(str::to_owned)
                .ok_or_else(|| IMessageError::Plist(format!("StatusKit update missing {k}")))
        };
        let iv = d
            .get("iv")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| IMessageError::Plist("StatusKit update missing iv".into()))?;
        let nonce: [u8; 12] = iv
            .try_into()
            .map_err(|_| IMessageError::Plist("StatusKit update iv not 12 bytes".into()))?;
        Ok(Self {
            channel_id: get_s("ch")?,
            status_type: get_s("st")?,
            status_unique_id: get_s("id")?,
            date_created_s: d
                .get("ts")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0),
            nonce,
            ciphertext: d
                .get("ct")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| IMessageError::Plist("StatusKit update missing ct".into()))?,
        })
    }
}

/// Encrypt a [`StatusPublishRequest`] under a [`StatusChannelKey`].
pub fn seal_status_update(
    channel: &StatusChannelKey,
    req: &StatusPublishRequest,
) -> Result<EncryptedStatusUpdate> {
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut upd = EncryptedStatusUpdate {
        channel_id: channel.channel_id.clone(),
        status_type: req.status_type.clone(),
        status_unique_id: req.status_unique_id.clone(),
        date_created_s: req.date_created_s,
        nonce,
        ciphertext: Vec::new(),
    };
    let aad = upd.aad();
    let cipher = Aes256Gcm::new_from_slice(&channel.key)
        .map_err(|e| IMessageError::Crypto(format!("StatusKit key: {e}")))?;
    upd.ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &req.payload_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| IMessageError::Crypto("StatusKit encrypt failed".into()))?;
    Ok(upd)
}

/// Decrypt an [`EncryptedStatusUpdate`] using its [`StatusChannelKey`].
pub fn open_status_update(
    channel: &StatusChannelKey,
    upd: &EncryptedStatusUpdate,
) -> Result<Vec<u8>> {
    if channel.channel_id != upd.channel_id {
        return Err(IMessageError::Crypto("StatusKit channel_id mismatch".into()));
    }
    let aad = upd.aad();
    let cipher = Aes256Gcm::new_from_slice(&channel.key)
        .map_err(|e| IMessageError::Crypto(format!("StatusKit key: {e}")))?;
    cipher
        .decrypt(
            Nonce::from_slice(&upd.nonce),
            Payload {
                msg: &upd.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| IMessageError::Crypto("StatusKit decrypt failed".into()))
}

/// Tracks subscribed contact channels and caches each contact's latest Focus status.
#[derive(Default)]
pub struct StatusKitManager {
    /// Contact URI -> their StatusKit channel key.
    channels: HashMap<String, StatusChannelKey>,
    /// Contact URI -> latest verified `AvailabilityStatus`.
    cached_availability: HashMap<String, AvailabilityStatus>,
}

impl StatusKitManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&mut self, handle: impl Into<String>, key: StatusChannelKey) {
        self.channels.insert(handle.into(), key);
    }

    pub fn apply_update(
        &mut self,
        handle: &str,
        upd: &EncryptedStatusUpdate,
    ) -> Result<AvailabilityStatus> {
        let key = self.channels.get(handle).ok_or_else(|| {
            IMessageError::Crypto(format!("no StatusKit channel key for {handle}"))
        })?;
        let plain = open_status_update(key, upd)?;
        let status = AvailabilityStatus::from_bplist(&plain)?;
        self.cached_availability
            .insert(handle.to_owned(), status.clone());
        Ok(status)
    }

    pub fn availability(&self, handle: &str) -> Option<&AvailabilityStatus> {
        self.cached_availability.get(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuskit_focus_availability_roundtrips_and_rejects_tamper() {
        let ch = StatusChannelKey::generate("CH-FOCUS-1");
        let status = AvailabilityStatus::silenced(
            Some("com.apple.donotdisturb.mode.default".into()),
            Some(1_760_000_000),
        );
        let req = StatusPublishRequest {
            status_unique_id: "STATUS-UUID-1".into(),
            status_type: STATUS_TYPE_AVAILABILITY.into(),
            date_created_s: 1_759_990_000,
            is_scheduled_request: false,
            is_secondary_device_republish: false,
            payload_bytes: status.to_bplist(),
        };
        let enc = seal_status_update(&ch, &req).unwrap();
        let wire = enc.to_bplist();
        let dec = EncryptedStatusUpdate::from_bplist(&wire).unwrap();

        let mut mgr = StatusKitManager::new();
        mgr.subscribe("mailto:alice@example.com", ch);
        let applied = mgr.apply_update("mailto:alice@example.com", &dec).unwrap();
        assert_eq!(applied, status);
        assert!(!mgr.availability("mailto:alice@example.com").unwrap().is_available);

        // Tampered channel metadata must fail AEAD authentication.
        let mut bad = dec;
        bad.date_created_s += 1;
        assert!(mgr.apply_update("mailto:alice@example.com", &bad).is_err());
    }
}
