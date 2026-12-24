//! Native Apple Silicon Linux hardware Secure Enclave BAA attestation and signing.
//!
//! Provides direct `/dev/sep-key` hardware key creation, attestation, and ECDSA
//! P-256 signing, automatic hardware ID discovery from DAK attestation + Device
//! Tree, Apple Humbug BAA certificate minting (`com.apple.identityservicesd` and
//! `com.apple.apsd`), persistent auto-renewing storage, and a Unix domain socket
//! daemon/client (`aurora-baa-signer`).

pub mod humbug;
pub mod hw;
pub mod rpc;
pub mod sep;
pub mod store;

pub use humbug::{BaaProfile, MintedCertChain};
pub use hw::{DeviceHardwareInfo, SepHardwareIds};
pub use rpc::{
    resolve_socket_path, AuroraBaaClient, DaemonStatus, DEFAULT_SOCKET_PATH, SOCKET_ENV_VAR,
};
pub use sep::{SepKeyBackend, SepKeyDevice, SepKeyInfo};
pub use store::{BaaStore, StoreStatus, DEFAULT_STATE_DIR};
