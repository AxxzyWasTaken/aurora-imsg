//! Crate-wide error type.
//!
//! [`IMessageError`] variants name the failing layer, matching the module
//! structure: SRP math, HTTP transport, plist (de)serialization, crypto,
//! anisette provisioning, GrandSlam auth, 2FA, CloudKit, and IDS.
//! [`Result`] is the alias every fallible API in the crate returns.

use thiserror::Error;

/// The single error type for all modules. String payloads carry the
/// failing operation or the server's error detail.
#[derive(Error)]
pub enum IMessageError {
    /// SRP-6a computation failed (`src/srp.rs`).
    #[error("SRP error: {0}")]
    Srp(String),

    /// HTTP transport failed.
    #[error("Network error: {0}")]
    Network(String),
    /// Local I/O failed (state files, fixtures, helper subprocesses).
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// plist encode/decode failed (all Apple endpoints speak plist).
    #[error("Plist error: {0}")]
    Plist(String),

    /// Cryptographic operation failed (decrypt, sign, key unwrap).
    #[error("Crypto error: {0}")]
    Crypto(String),

    /// Anisette data could not be obtained (`src/anisette.rs`).
    #[error("Anisette error: {0}")]
    Anisette(String),

    /// GrandSlam rejected the login or the response was malformed.
    #[error("Authentication failed: {0}")]
    Auth(String),

    /// The account requires trusted-device 2FA before login completes.
    #[error("2FA required")]
    TwoFactorRequired,

    /// The submitted 2FA code was rejected.
    #[error("2FA rejected: {0}")]
    TwoFactorRejected(String),

    /// CloudKit gateway or web-services call failed.
    #[error("CloudKit error: {0}")]
    CloudKit(String),

    /// IDS authentication or registration failed (`src/ids.rs`).
    #[error("IDS error: {0}")]
    Ids(String),

    /// NAC validation-data generation or certificate verification failed.
    #[error("NAC error: {0}")]
    Nac(String),

    /// APNs courier framing, enrollment, or transport error.
    #[error("APNs error: {0}")]
    Apns(String),

    /// Escrow / keychain recovery error.
    #[error("Escrow error: {0}")]
    Escrow(String),

    /// Tetra / PQ3 session or ratchet error.
    #[error("Tetra error: {0}")]
    Tetra(String),

    /// Incoming Tetra / PQ3 packet matched a live session ratchet generation,
    /// but its symmetric message key was already consumed (duplicate APNs delivery).
    #[error("Tetra message key already consumed")]
    TetraKeyConsumed,

    /// Incoming Tetra / PQ3 packet could not be decrypted by any active session
    /// and does not carry a valid 1568-byte ML-KEM-1024 initiation (ratchet desync
    /// or missing persisted session).
    ///
    /// Both `Display` and `Debug` intentionally redact peer URIs and push tokens
    /// so logs and `ReceivedEvent::DecodeError` never leak PII.
    #[error("Tetra ratchet desync: {reason}")]
    TetraRatchetDesync {
        reason: String,
        peer_token: Vec<u8>,
        peer_uri: Option<String>,
        session_token: Vec<u8>,
    },

    /// Local persistent store read/write error.
    #[error("Storage error: {0}")]
    Storage(String),

    /// Wire protocol violation or downgrade rejection.
    #[error("Protocol error: {0}")]
    Protocol(String),
}

impl std::fmt::Debug for IMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Srp(s) => f.debug_tuple("Srp").field(s).finish(),
            Self::Network(s) => f.debug_tuple("Network").field(s).finish(),
            Self::Io(e) => f.debug_tuple("Io").field(e).finish(),
            Self::Plist(s) => f.debug_tuple("Plist").field(s).finish(),
            Self::Crypto(s) => f.debug_tuple("Crypto").field(s).finish(),
            Self::Anisette(s) => f.debug_tuple("Anisette").field(s).finish(),
            Self::Auth(s) => f.debug_tuple("Auth").field(s).finish(),
            Self::TwoFactorRequired => f.write_str("TwoFactorRequired"),
            Self::TwoFactorRejected(s) => f.debug_tuple("TwoFactorRejected").field(s).finish(),
            Self::CloudKit(s) => f.debug_tuple("CloudKit").field(s).finish(),
            Self::Ids(s) => f.debug_tuple("Ids").field(s).finish(),
            Self::Nac(s) => f.debug_tuple("Nac").field(s).finish(),
            Self::Apns(s) => f.debug_tuple("Apns").field(s).finish(),
            Self::Escrow(s) => f.debug_tuple("Escrow").field(s).finish(),
            Self::Tetra(s) => f.debug_tuple("Tetra").field(s).finish(),
            Self::TetraKeyConsumed => f.write_str("TetraKeyConsumed"),
            Self::TetraRatchetDesync {
                reason,
                peer_token,
                peer_uri,
                session_token,
            } => f
                .debug_struct("TetraRatchetDesync")
                .field("reason", reason)
                .field("peer_token_len", &peer_token.len())
                .field("has_peer_uri", &peer_uri.is_some())
                .field("session_token_len", &session_token.len())
                .finish(),
            Self::Storage(s) => f.debug_tuple("Storage").field(s).finish(),
            Self::Protocol(s) => f.debug_tuple("Protocol").field(s).finish(),
        }
    }
}

/// Crate-local result alias.
pub type Result<T> = std::result::Result<T, IMessageError>;
