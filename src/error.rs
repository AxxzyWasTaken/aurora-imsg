//! Crate-wide error type.
//!
//! [`IMessageError`] variants name the failing layer, matching the module
//! structure: SRP math, HTTP transport, plist (de)serialization, crypto,
//! anisette provisioning, GrandSlam auth, 2FA, CloudKit, and IDS.
//! [`Result`] is the alias every fallible API in the crate returns.

use thiserror::Error;

/// The single error type for all modules. String payloads carry the
/// failing operation or the server's error detail.
#[derive(Error, Debug)]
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

    /// Local persistent store read/write error.
    #[error("Storage error: {0}")]
    Storage(String),

    /// Wire protocol violation or downgrade rejection.
    #[error("Protocol error: {0}")]
    Protocol(String),
}

/// Crate-local result alias.
pub type Result<T> = std::result::Result<T, IMessageError>;
