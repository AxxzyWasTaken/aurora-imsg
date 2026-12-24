//! `imsg`: pure-Rust iMessage protocol client and library.
#![recursion_limit = "4096"]
//!
//! Implements the wire-visible behavior of Apple's iMessage stack in pure Rust:
//! ADI provisioning, Anisette OTP, NAC validation data, GrandSlam SRP-6a + 2FA,
//! MME delegate login, IDS registration with pluggable SEP BAA signing, APNs
//! packed courier transport, NGM-EC and PQ3/Tetra ratchets, MMCS attachments,
//! CloudKit Messages-in-iCloud, PCS/CKKS/Keychain recovery, Key Transparency,
//! Group Sender-Keys, silent-SMS phone registration, StatusKit, and balloons.
//!
//! See `docs/README.md` for the full protocol cookbook.

pub mod error;
#[cfg(not(feature = "adi-wasm"))]
pub mod srp;
#[cfg(not(feature = "adi-wasm"))]
pub mod anisette;
#[cfg(not(feature = "adi-wasm"))]
pub mod nac;
#[cfg(not(feature = "adi-wasm"))]
pub mod nac_direct;
#[cfg(not(feature = "adi-wasm"))]
pub mod nac_sign_direct;
#[cfg(not(feature = "adi-wasm"))]
pub mod nac_v7;
#[cfg(not(feature = "adi-wasm"))]
pub mod client;
#[cfg(not(feature = "adi-wasm"))]
pub mod store;
#[cfg(not(feature = "adi-wasm"))]
pub use client::{AuthOutcome, Client};
#[cfg(not(feature = "adi-wasm"))]
pub use store::LocalStore;
#[cfg(not(feature = "adi-wasm"))]
pub use apns::{
    Courier, CourierLifecycle, DEFAULT_APNS_TOPICS, TOPIC_FACETIME_MULTI, TOPIC_FACETIME_VIDEO,
    TOPIC_MADRID, TOPIC_PRIVATE_IDS, TOPIC_QUICKRELAY,
};
#[cfg(not(feature = "adi-wasm"))]
pub use csr::IdsRegistrationRsaKeyPair;
#[cfg(not(feature = "adi-wasm"))]
pub use facetime::{
    AvMode, FTWireMessage, FaceTimeEvent, FaceTimeEventMeta, FaceTimeJoinParams, FaceTimeLink,
    QuickRelayAllocation, QuickRelayParticipant,
};
#[cfg(not(feature = "adi-wasm"))]
pub use ids::{
    register_all_handles, register_all_handles_for_services, AliasProvisionOperation,
    BaaCertChain, BaaSigner, CourierServerBag, DeviceIdentity, IdsClient, IdsClientDataValue,
    IdsServerBag, IdsServiceConfig, MultiHandleRegistration, RegistrationRenewal, RemoteBaaSigner,
    FACETIME_ESS_SERVICE, FACETIME_MULTI_SERVICE, MADRID_SERVICE,
};
#[cfg(not(feature = "adi-wasm"))]
pub use messages::{IMMessage, Messenger, MinEncryption, PeerCapabilities, ReceivedEvent};
mod adi_tables;
pub mod adi_otp_direct;
pub mod adi_provision_direct;
pub mod nacclean;
#[cfg(feature = "adi-wasm")]
pub mod wasm_api;
#[cfg(not(feature = "adi-wasm"))]
pub mod grandslam;
#[cfg(not(feature = "adi-wasm"))]
pub mod mme;
#[cfg(not(feature = "adi-wasm"))]
pub mod cloudkit;
#[cfg(not(feature = "adi-wasm"))]
pub mod adi_provision;
#[cfg(not(feature = "adi-wasm"))]
pub mod csr;
#[cfg(not(feature = "adi-wasm"))]
pub mod ids;
#[cfg(not(feature = "adi-wasm"))]
pub mod aurora_baa;
#[cfg(not(feature = "adi-wasm"))]
pub use aurora_baa::{AuroraBaaClient, BaaProfile};
#[cfg(not(feature = "adi-wasm"))]
pub mod apns;
#[cfg(not(feature = "adi-wasm"))]
pub mod messages;
#[cfg(not(feature = "adi-wasm"))]
pub mod message_ops;
#[cfg(not(feature = "adi-wasm"))]
pub mod ngm;
#[cfg(not(feature = "adi-wasm"))]
pub mod ngm_ec;
#[cfg(not(feature = "adi-wasm"))]
pub mod tetra;
#[cfg(not(feature = "adi-wasm"))]
pub mod tetra_session;
#[cfg(not(feature = "adi-wasm"))]
pub mod mmcs;
#[cfg(not(feature = "adi-wasm"))]
pub mod mmcs_upload;
#[cfg(not(feature = "adi-wasm"))]
pub mod pcs;
#[cfg(not(feature = "adi-wasm"))]
pub mod pcs_zone;
#[cfg(not(feature = "adi-wasm"))]
pub mod pcs_sync;
#[cfg(not(feature = "adi-wasm"))]
pub mod keychain;
#[cfg(not(feature = "adi-wasm"))]
pub mod ckks;
#[cfg(not(feature = "adi-wasm"))]
pub mod escrow;
#[cfg(not(feature = "adi-wasm"))]
pub mod srp_escrow;
#[cfg(not(feature = "adi-wasm"))]
pub mod keyvault;
#[cfg(not(feature = "adi-wasm"))]
pub mod recover;
#[cfg(not(feature = "adi-wasm"))]
pub mod escrow_client;
#[cfg(not(feature = "adi-wasm"))]
pub mod escrow_enroll;
#[cfg(not(feature = "adi-wasm"))]
pub mod keychain_recovery;
#[cfg(not(feature = "adi-wasm"))]
pub mod keychain_items;
#[cfg(not(feature = "adi-wasm"))]
pub mod pcs_envelope;
#[cfg(not(feature = "adi-wasm"))]
pub mod octagon_join;
#[cfg(not(feature = "adi-wasm"))]
pub mod p256;
#[cfg(not(feature = "adi-wasm"))]
pub mod p384;
#[cfg(not(feature = "adi-wasm"))]
pub mod nsarchive;
#[cfg(not(feature = "adi-wasm"))]
pub mod photos;
#[cfg(not(feature = "adi-wasm"))]
pub mod cloud_records;
#[cfg(not(feature = "adi-wasm"))]
pub mod msgtext;
#[cfg(not(feature = "adi-wasm"))]
pub mod tls;
#[cfg(not(feature = "adi-wasm"))]
pub mod kt;
#[cfg(not(feature = "adi-wasm"))]
pub mod sender_key;
#[cfg(not(feature = "adi-wasm"))]
pub mod sms_reg;
#[cfg(not(feature = "adi-wasm"))]
pub mod statuskit;
#[cfg(not(feature = "adi-wasm"))]
pub mod balloons;
#[cfg(not(feature = "adi-wasm"))]
pub mod carddav;
#[cfg(not(feature = "adi-wasm"))]
pub mod nicknames;
#[cfg(not(feature = "adi-wasm"))]
pub mod apple_import;
#[cfg(not(feature = "adi-wasm"))]
pub mod facetime;

#[cfg(not(feature = "adi-wasm"))]
pub mod cloudkit_proto {
    include!(concat!(env!("OUT_DIR"), "/apple_ckdp.rs"));
}

#[cfg(not(feature = "adi-wasm"))]
pub mod mmcs_proto {
    include!(concat!(env!("OUT_DIR"), "/apple_mmcs.rs"));
}

#[cfg(not(feature = "adi-wasm"))]
pub mod facetime_proto {
    include!(concat!(env!("OUT_DIR"), "/apple_facetime.rs"));
}

pub use error::{IMessageError, Result};
#[cfg(not(feature = "adi-wasm"))]
pub use srp::SrpClient;
#[cfg(not(feature = "adi-wasm"))]
pub use anisette::{AnisetteConfig, AnisetteData, AnisetteProvider, DirectAnisette};
#[cfg(not(feature = "adi-wasm"))]
pub use nac::{NacProvider, SubprocessNacProvider, PureRustNacProvider};
#[cfg(not(feature = "adi-wasm"))]
pub use csr::IdsRegistrationKeyPair;
#[cfg(not(feature = "adi-wasm"))]
pub use grandslam::{GrandSlamClient, LoginSession};
#[cfg(not(feature = "adi-wasm"))]
pub use mme::{MmeClient, CloudKitSession};
#[cfg(not(feature = "adi-wasm"))]
pub use cloudkit::{CloudKitClient, DatabaseScope};
