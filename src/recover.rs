//! End-to-end Apple SecureBackup Escrow SRP-2048 recovery flow.
//!
//! Orchestrates Apple's real CloudServices protocol:
//! `GETRECORDS` -> `SRP_INIT` (`/escrowproxy/api/srp_init`) -> RFC 5054
//! 2048-bit SRP-6a `M1` -> KeyVault `BlobA5` -> `RECOVER`
//! (`/escrowproxy/api/recover`) -> strict `M2` verification -> Layer-1 outer
//! decryption (`v2` AES-256-GCM / `v0` AES-256-CBC) -> Layer-2 `BlobA0`
//! (`PBKDF2-HMAC-SHA256` + `AES-128-CBC`) -> `BottledPeerEntropy` plist ->
//! `OTBottle` key extraction (`RecoveredBottleKeys`).

use crate::cloudkit_proto::OtBottle;
use crate::error::{IMessageError, Result};
use crate::escrow::{
    decrypt_escrow_blob, decrypt_escrow_gcm_any_iv, decrypt_ot_bottle_with_adsid,
    derive_escrow_record_key, parse_escrow_record_plist, EscrowCipherMode, RecoveredBottleKeys,
    SecureBackupBottle, ESCROW_RECORD_KEY_INFO,
};
use crate::escrow_client::{
    build_recover_blob, generate_transaction_uuid, is_escrow_auth_failure, EscrowProxyClient,
    EscrowRecordSummary, EscrowRequestHeaders, RecoverResponse, DEFAULT_PCS_ESCROW_LABEL,
    ESCROW_PET_AUTH_REQUIRED_MSG, ICDP_RECORD_LABEL_PREFIX,
};
use crate::keyvault::{
    unpack_keyvault_message, INNER_RECORD_HEADER_LEN, INNER_RECORD_SECTIONS, INNER_VAULT_TAG,
};
use crate::srp_escrow::{derive_passcode_key, EscrowSrp2048Client, EscrowSrpClient};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use prost::Message;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// Default PBKDF2-HMAC-SHA256 iteration count when omitted by the server.
pub const DEFAULT_ESCROW_PBKDF2_ROUNDS: u32 = 20_000;
/// Maximum allowed PBKDF2 iteration count in a decrypted `BlobA0` header.
const MAX_INNER_PBKDF2_ROUNDS: u32 = 10_000_000;

/// User secret presented for iCloud Keychain Escrow SRP recovery.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum RecoverySecret {
    /// Device passcode or iCloud Security Code (UTF-8).
    Passcode(String),
    /// 28-character Apple Account Recovery Key (`XXXX-XXXX-...`).
    RecoveryKey(String),
}

impl fmt::Debug for RecoverySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passcode(_) => f.write_str("RecoverySecret::Passcode(<redacted>)"),
            Self::RecoveryKey(_) => f.write_str("RecoverySecret::RecoveryKey(<redacted>)"),
        }
    }
}

impl RecoverySecret {
    /// Return normalized UTF-8 secret bytes suitable for PBKDF2 derivation.
    pub fn normalized_bytes(&self) -> Vec<u8> {
        match self {
            Self::Passcode(p) => p.as_bytes().to_vec(),
            Self::RecoveryKey(rk) => normalize_recovery_key(rk).into_bytes(),
        }
    }
}

/// Normalize an Apple 28-character Recovery Key by removing hyphens/whitespace
/// and converting ASCII letters to uppercase.
pub fn normalize_recovery_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Configuration for [`recover_escrow_bottle`].
#[derive(Clone, Debug)]
pub struct EscrowRecoveryConfig {
    /// Account DSID (fallback SRP username `I` when `SRP_INIT` omits `dsid`).
    pub dsid: String,
    /// Optional account `adsid` (GUID-like alternate DSID) used as HKDF-SHA384
    /// salt when decrypting an `OTBottle` with `BottledPeerEntropy`.
    pub adsid: Option<String>,
    /// Specific escrow record ID (or label) to recover; when `None`, the first
    /// eligible modern iCDP record returned by `GETRECORDS` is selected.
    pub record_id: Option<String>,
    /// SecureBackup record label used for `GETRECORDS` (defaults to
    /// [`DEFAULT_PCS_ESCROW_LABEL`]).
    pub label: String,
    /// Passcode or Apple Recovery Key.
    pub secret: RecoverySecret,
    /// Optional external `OTBottle` bytes (for example fetched from CloudKit
    /// `com.apple.security.keychain`) to decrypt with the recovered escrow
    /// entropy when the escrow record does not inline the bottle.
    pub external_ot_bottle: Option<Vec<u8>>,
    /// Refuse to spend an attempt if `remaining_attempts <= min_remaining_attempts`.
    /// Defaults to `1` so the caller does not accidentally trigger server-side
    /// escrow wipe on the final try.
    pub min_remaining_attempts: u32,
}

impl EscrowRecoveryConfig {
    /// Create a recovery configuration using the default PCS escrow label and
    /// safe `min_remaining_attempts = 1`.
    pub fn new(dsid: impl Into<String>, secret: RecoverySecret) -> Self {
        Self {
            dsid: dsid.into(),
            adsid: None,
            record_id: None,
            label: DEFAULT_PCS_ESCROW_LABEL.to_string(),
            secret,
            external_ot_bottle: None,
            min_remaining_attempts: 1,
        }
    }
}

/// Output of a completed Escrow SRP recovery exchange.
#[derive(ZeroizeOnDrop)]
pub struct EscrowRecoveryResult {
    #[zeroize(skip)]
    pub record_id: String,
    pub srp_session_key: [u8; 32],
    pub escrow_bottle: SecureBackupBottle,
    pub bottle_keys: Option<RecoveredBottleKeys>,
}

impl fmt::Debug for EscrowRecoveryResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscrowRecoveryResult")
            .field("record_id", &self.record_id)
            .field("srp_session_key", &"<redacted>")
            .field("escrow_bottle", &self.escrow_bottle)
            .field("has_bottle_keys", &self.bottle_keys.is_some())
            .finish()
    }
}

/// Select the target escrow record from a `GETRECORDS` list and enforce the
/// remaining-attempt safety threshold.
pub fn select_escrow_record<'a>(
    records: &'a [EscrowRecordSummary],
    preferred_id: Option<&str>,
    min_remaining_attempts: u32,
) -> Result<&'a EscrowRecordSummary> {
    let rec = if let Some(id) = preferred_id {
        records
            .iter()
            .find(|r| r.record_id == id || r.label == id)
            .ok_or_else(|| IMessageError::Escrow(format!("escrow record '{id}' not found")))?
    } else {
        let is_primary_icdp = |r: &&EscrowRecordSummary| {
            r.label.starts_with(ICDP_RECORD_LABEL_PREFIX) && !r.label.ends_with(".double")
        };
        records
            .iter()
            .find(|r| {
                is_primary_icdp(r)
                    && r.remaining_attempts.unwrap_or(u32::MAX) > min_remaining_attempts
            })
            .or_else(|| {
                records
                    .iter()
                    .find(|r| r.remaining_attempts.unwrap_or(u32::MAX) > min_remaining_attempts)
            })
            .or_else(|| records.first())
            .ok_or_else(|| IMessageError::Escrow("account has no escrow records".into()))?
    };

    if let Some(rem) = rec.remaining_attempts {
        if rem <= min_remaining_attempts {
            return Err(IMessageError::Escrow(format!(
                "refusing escrow attempt on record {}: only {rem} attempt(s) remaining (safety floor {min_remaining_attempts})",
                rec.record_id
            )));
        }
    }
    Ok(rec)
}

/// Execute the full single-shot online Escrow SRP-2048 recovery flow against
/// Apple's sharded `escrowProxyUrl` (`/escrowproxy/api/get_records`,
/// `/escrowproxy/api/srp_init`, `/escrowproxy/api/recover`).
///
/// # Safety
/// - Strictly **single-shot**: performs at most one `SRP_INIT` and one
///   `RECOVER` POST, with **zero automatic retries**.
/// - Enforces `config.min_remaining_attempts` (default `1`) before sending
///   `SRP_INIT` / `RECOVER`.
/// - Authenticates server `M2` in constant time before decrypting any payload.
pub fn recover_escrow_bottle(
    client: &EscrowProxyClient,
    headers: &EscrowRequestHeaders,
    config: &EscrowRecoveryConfig,
) -> Result<EscrowRecoveryResult> {
    let records = client.get_records(headers, &config.label)?;
    recover_escrow_bottle_with_records(client, headers, config, &records)
}

/// Execute the single-shot online Escrow SRP-2048 recovery flow (`SRP_INIT` +
/// `RECOVER`) using pre-fetched `GETRECORDS` summaries.
///
/// This allows callers to fetch `GETRECORDS` using `X-MobileMe-AuthToken` while
/// authenticating `SRP_INIT` and `RECOVER` with a `BasicPet` [`EscrowProxyClient`].
///
/// # Safety
/// - Strictly **single-shot**: performs at most one `SRP_INIT` and one
///   `RECOVER` POST, with **zero automatic retries**.
/// - Maps HTTP 401 / `-3001` auth failures on `SRP_INIT` (0 passcode attempts
///   consumed) to an actionable [`IMessageError::Auth`] error; `RECOVER` errors
///   are NEVER remapped to auth/reauth errors.
pub fn recover_escrow_bottle_with_records(
    client: &EscrowProxyClient,
    headers: &EscrowRequestHeaders,
    config: &EscrowRecoveryConfig,
    records: &[EscrowRecordSummary],
) -> Result<EscrowRecoveryResult> {
    let chosen = select_escrow_record(
        records,
        config.record_id.as_deref(),
        config.min_remaining_attempts,
    )?;

    let recovery_label = if chosen.label.is_empty() {
        config.label.as_str()
    } else {
        chosen.label.as_str()
    };

    let mut secret_bytes = config.secret.normalized_bytes();
    if secret_bytes.is_empty() {
        secret_bytes.zeroize();
        return Err(IMessageError::Escrow(
            "refusing escrow recovery with an empty secret".into(),
        ));
    }

    let txn_uuid = generate_transaction_uuid();
    let mut srp = EscrowSrp2048Client::new()?;

    // 1. SRP_INIT (POST /escrowproxy/api/srp_init) — consumes 0 escrow attempts on HTTP 401.
    let init = match client.srp_init(headers, recovery_label, srp.public_a(), &txn_uuid) {
        Ok(resp) => resp,
        Err(err) => {
            secret_bytes.zeroize();
            if is_escrow_auth_failure(&err) {
                return Err(IMessageError::Auth(ESCROW_PET_AUTH_REQUIRED_MSG.into()));
            }
            return Err(err);
        }
    };

    // 2. Compute RFC 5054 2048-bit SRP-6a proof M1 and session key K
    //    using the DSID returned by SRP_INIT (or config.dsid fallback).
    let username = init
        .dsid
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&config.dsid);
    let proof = match srp.process_challenge(
        username.as_bytes(),
        &secret_bytes,
        &init.srp_salt,
        &init.srp_b,
    ) {
        Ok(p) => p,
        Err(err) => {
            secret_bytes.zeroize();
            return Err(err);
        }
    };

    // 3. Build BlobA5 and execute single-shot RECOVER (POST /escrowproxy/api/recover).
    let recover_blob = match build_recover_blob(
        &init.header,
        init.club_type_id,
        &init.exchange_token,
        &proof.client_m1,
    ) {
        Ok(b) => b,
        Err(err) => {
            secret_bytes.zeroize();
            return Err(err);
        }
    };

    let rec_resp = match client.recover(
        headers,
        recovery_label,
        &recover_blob,
        init.club_type_id,
        &txn_uuid,
    ) {
        Ok(r) => r,
        Err(err) => {
            secret_bytes.zeroize();
            return Err(err);
        }
    };

    // 4. Strictly authenticate server M2 before touching the encrypted blob.
    if let Err(err) = srp.verify_server_m2(&rec_resp.srp_m2) {
        secret_bytes.zeroize();
        return Err(err);
    }

    let result = decrypt_keyvault_recovery_payload(
        &chosen.record_id,
        chosen.bottle_id.as_deref(),
        proof.session_key,
        &rec_resp,
        &secret_bytes,
        config.external_ot_bottle.as_deref(),
        config.adsid.as_deref(),
    );
    secret_bytes.zeroize();
    result
}

/// Decrypt an authenticated Apple CloudServices `RECOVER` [`RecoverResponse`]
/// offline:
/// 1. Outer layer (`record_version == 2`: AES-256-GCM; `record_version == 0`: AES-256-CBC)
///    under the 32-byte SRP session key `K` -> inner `BlobA0` KeyVault message.
/// 2. Inner `BlobA0` layer: `PBKDF2-HMAC-SHA256(secret, salt2, rounds, 16)` +
///    `AES-128-CBC(iv = salt2[..16])` -> binary plist containing `BottledPeerEntropy`.
/// 3. Optional `OTBottle` decryption when inline or external bottle bytes are available.
pub fn decrypt_keyvault_recovery_payload(
    record_id: &str,
    fallback_bottle_id: Option<&str>,
    srp_session_key: [u8; 32],
    rec_resp: &RecoverResponse,
    secret_bytes: &[u8],
    external_ot_bottle: Option<&[u8]>,
    adsid: Option<&str>,
) -> Result<EscrowRecoveryResult> {
    // Layer 1: decrypt outer KeyVault payload using SRP session key K.
    let mut outer_plain = match rec_resp.record_version {
        2 => decrypt_escrow_gcm_any_iv(
            &srp_session_key,
            &rec_resp.iv,
            &rec_resp.ciphertext,
            &[],
        )?,
        0 => {
            if rec_resp.iv.len() == 16 && rec_resp.ciphertext.len() >= 16 {
                aes256_cbc_decrypt(&srp_session_key, &rec_resp.iv, &rec_resp.ciphertext)?
            } else if rec_resp.ciphertext.len() == 16 && rec_resp.iv.len() >= 16 {
                // Tolerate legacy section swap without ever retrying the network call.
                aes256_cbc_decrypt(&srp_session_key, &rec_resp.ciphertext, &rec_resp.iv)?
            } else {
                return Err(IMessageError::Escrow(format!(
                    "escrow v0 CBC outer payload has invalid IV ({}) / CT ({}) lengths",
                    rec_resp.iv.len(),
                    rec_resp.ciphertext.len()
                )));
            }
        }
        other => {
            return Err(IMessageError::Escrow(format!(
                "unsupported escrow record version {other} in RECOVER respBlob"
            )));
        }
    };

    // Layer 2: unpack inner BlobA0 (`header_len = 16`, 6 sections or 5 without timestamp).
    let (inner_header, inner_sections) = unpack_keyvault_message(
        &outer_plain,
        INNER_RECORD_HEADER_LEN,
        INNER_RECORD_SECTIONS,
    )
    .or_else(|_| unpack_keyvault_message(&outer_plain, INNER_RECORD_HEADER_LEN, 5))?;
    outer_plain.zeroize();

    let inner_magic = u32::from_be_bytes([
        inner_header[0],
        inner_header[1],
        inner_header[2],
        inner_header[3],
    ]);
    if inner_magic != INNER_VAULT_TAG {
        return Err(IMessageError::Escrow(format!(
            "unexpected inner BlobA0 magic {inner_magic} (expected {INNER_VAULT_TAG})"
        )));
    }
    let rounds = u32::from_be_bytes([
        inner_header[8],
        inner_header[9],
        inner_header[10],
        inner_header[11],
    ]);
    if rounds == 0 || rounds > MAX_INNER_PBKDF2_ROUNDS {
        return Err(IMessageError::Escrow(format!(
            "invalid inner BlobA0 PBKDF2 iteration count: {rounds}"
        )));
    }
    let salt2 = &inner_sections[1];
    let enc_record = &inner_sections[3];
    if salt2.len() < 16 {
        return Err(IMessageError::Escrow(format!(
            "inner BlobA0 salt too short ({} bytes, need >= 16)",
            salt2.len()
        )));
    }

    let mut kek = derive_passcode_key(secret_bytes, salt2, rounds, 16)?;
    let mut record_plist_bytes = aes128_cbc_decrypt(&kek, &salt2[..16], enc_record)?;
    kek.zeroize();

    let mut escrow_bottle = parse_escrow_record_plist(&record_plist_bytes)?;
    record_plist_bytes.zeroize();

    if escrow_bottle.bottle_id.is_none() {
        escrow_bottle.bottle_id = fallback_bottle_id.map(str::to_owned);
    }

    let bottle_bytes = escrow_bottle
        .ot_bottle_bytes
        .as_deref()
        .or(external_ot_bottle);
    let bottle_keys = match (bottle_bytes, escrow_bottle.bottle_entropy.as_deref()) {
        (Some(raw_bottle), Some(entropy)) => {
            let ot_bottle = OtBottle::decode(raw_bottle)
                .map_err(|e| IMessageError::Escrow(format!("decode OTBottle: {e}")))?;
            Some(decrypt_ot_bottle_with_adsid(&ot_bottle, entropy, adsid)?)
        }
        _ => None,
    };

    Ok(EscrowRecoveryResult {
        record_id: record_id.to_string(),
        srp_session_key,
        escrow_bottle,
        bottle_keys,
    })
}

/// Pure-offline recovery helper executing the full Apple SRP-2048 challenge,
/// `M2` verification, KeyVault `BlobA6`/`BlobA0` decryption, and `OTBottle`
/// key extraction.
#[allow(clippy::too_many_arguments)]
pub fn recover_offline_from_srp2048_exchange(
    srp: &mut EscrowSrp2048Client,
    record_id: &str,
    username: &[u8],
    secret_bytes: &[u8],
    salt: &[u8],
    server_b: &[u8],
    rec_resp: &RecoverResponse,
    external_ot_bottle: Option<&[u8]>,
    adsid: Option<&str>,
) -> Result<EscrowRecoveryResult> {
    let proof = srp.process_challenge(username, secret_bytes, salt, server_b)?;
    srp.verify_server_m2(&rec_resp.srp_m2)?;
    decrypt_keyvault_recovery_payload(
        record_id,
        None,
        proof.session_key,
        rec_resp,
        secret_bytes,
        external_ot_bottle,
        adsid,
    )
}

fn aes256_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(IMessageError::Escrow(format!(
            "escrow AES-256-CBC ciphertext invalid length {}",
            ct.len()
        )));
    }
    let dec = Aes256CbcDec::new_from_slices(key, iv)
        .map_err(|e| IMessageError::Crypto(format!("escrow AES-256-CBC init: {e}")))?;
    dec.decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| IMessageError::Escrow("escrow AES-256-CBC PKCS#7 unpad failed".into()))
}

fn aes128_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(IMessageError::Escrow(format!(
            "escrow AES-128-CBC ciphertext invalid length {}",
            ct.len()
        )));
    }
    let dec = Aes128CbcDec::new_from_slices(key, iv)
        .map_err(|e| IMessageError::Crypto(format!("escrow AES-128-CBC init: {e}")))?;
    dec.decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| IMessageError::Escrow("escrow AES-128-CBC PKCS#7 unpad failed".into()))
}

/// Complete recovery offline from a verified SRP session key and encrypted
/// `recoveryBlob` (decrypting the escrow plist and `OTBottle`).
pub fn finish_recovery_decryption(
    record_id: &str,
    srp_session_key: [u8; 32],
    recovery_blob: &[u8],
    external_ot_bottle: Option<&[u8]>,
) -> Result<EscrowRecoveryResult> {
    let mut record_key = derive_escrow_record_key(&srp_session_key, ESCROW_RECORD_KEY_INFO)?;
    let mut plaintext = decrypt_escrow_blob(
        &record_key,
        recovery_blob,
        record_id.as_bytes(),
        EscrowCipherMode::Aes256Gcm,
    )
    .or_else(|_| decrypt_escrow_blob(&record_key, recovery_blob, &[], EscrowCipherMode::Aes256Gcm))
    .or_else(|_| decrypt_escrow_blob(&record_key, recovery_blob, &[], EscrowCipherMode::Aes256Cbc))
    .or_else(|_| {
        decrypt_escrow_blob(
            &srp_session_key,
            recovery_blob,
            &[],
            EscrowCipherMode::Aes256Gcm,
        )
    })
    .or_else(|_| {
        decrypt_escrow_blob(
            &srp_session_key,
            recovery_blob,
            &[],
            EscrowCipherMode::Aes256Cbc,
        )
    })?;
    record_key.zeroize();

    let escrow_bottle = parse_escrow_record_plist(&plaintext)?;
    plaintext.zeroize();

    let bottle_bytes = escrow_bottle
        .ot_bottle_bytes
        .as_deref()
        .or(external_ot_bottle);
    let bottle_keys = match (bottle_bytes, escrow_bottle.bottle_entropy.as_deref()) {
        (Some(raw_bottle), Some(entropy)) => {
            let ot_bottle = OtBottle::decode(raw_bottle)
                .map_err(|e| IMessageError::Escrow(format!("decode OTBottle: {e}")))?;
            Some(decrypt_ot_bottle_with_adsid(&ot_bottle, entropy, None)?)
        }
        _ => None,
    };

    Ok(EscrowRecoveryResult {
        record_id: record_id.to_string(),
        srp_session_key,
        escrow_bottle,
        bottle_keys,
    })
}

/// Pure-offline recovery helper executing SRP challenge processing, `M2`
/// verification, escrow blob decryption, and `OTBottle` extraction.
pub fn recover_offline_from_exchange(
    srp: &mut EscrowSrpClient,
    record_id: &str,
    salt: &[u8],
    server_b: &[u8],
    server_m2: &[u8],
    recovery_blob: &[u8],
    external_ot_bottle: Option<&[u8]>,
) -> Result<EscrowRecoveryResult> {
    let proof = srp.process_challenge(salt, server_b)?;
    srp.verify_server_m2(server_m2)?;
    finish_recovery_decryption(record_id, proof.session_key, recovery_blob, external_ot_bottle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escrow::{encrypt_escrow_blob, seal_ot_bottle};
    use crate::srp_escrow::{
        compute_multiplier_k, compute_verifier, generator_g, modulus_n, pad_512,
    };
    use num_bigint::BigUint;
    use sha2::{Digest, Sha256};

    #[test]
    fn recovery_key_normalization_strips_dashes_and_uppercases() {
        assert_eq!(
            normalize_recovery_key("abcd-efgh-1234-5678-ijkl-mnop-qrst"),
            "ABCDEFGH12345678IJKLMNOPQRST"
        );
    }

    #[test]
    fn select_record_enforces_attempt_safety_floor() {
        let low = EscrowRecordSummary {
            record_id: "rec-low".into(),
            label: DEFAULT_PCS_ESCROW_LABEL.into(),
            bottle_id: None,
            remaining_attempts: Some(1),
            silent_attempt_allowed: false,
            srp_salt: None,
            pbkdf2_rounds: None,
            club_cert_der: None,
            metadata: plist::Dictionary::new(),
        };
        assert!(select_escrow_record(&[low.clone()], Some("rec-low"), 1).is_err());
        assert!(select_escrow_record(&[low], Some("rec-low"), 0).is_ok());
    }

    #[test]
    fn end_to_end_offline_srp_to_ot_bottle_recovery() {
        let dsid = "555123456";
        let record_id = "ESCROW-REC-77";
        let salt = [0x44u8; 32];
        let rounds = 500u32;
        let passcode = RecoverySecret::Passcode("987654".into());

        let derived = derive_passcode_key(&passcode.normalized_bytes(), &salt, rounds, 32).unwrap();
        let verifier = compute_verifier(dsid.as_bytes(), &derived, &salt);

        let mut client =
            EscrowSrpClient::with_ephemeral(dsid.as_bytes().to_vec(), derived, &[0x21u8; 32])
                .unwrap();

        // Simulate Escrow Proxy server SRP computation.
        let n = modulus_n();
        let g = generator_g();
        let k = compute_multiplier_k();
        let v = BigUint::from_bytes_be(&verifier);
        let b = BigUint::from_bytes_be(&[0x33u8; 32]);
        let a_val = BigUint::from_bytes_be(client.public_a());
        let pub_b = ((&k * &v) + g.modpow(&b, &n)) % &n;
        let b_pad = pad_512(&pub_b);
        let u = BigUint::from_bytes_be(&Sha256::digest([&client.public_a()[..], &b_pad[..]].concat()));
        let s = ((&a_val * v.modpow(&u, &n)) % &n).modpow(&b, &n);
        let session_key: [u8; 32] = Sha256::digest(pad_512(&s)).into();

        let h_n = Sha256::digest(pad_512(&n));
        let h_g = Sha256::digest(pad_512(&g));
        let mut h_xor = [0u8; 32];
        for i in 0..32 {
            h_xor[i] = h_n[i] ^ h_g[i];
        }
        let mut m1_h = Sha256::new();
        m1_h.update(h_xor);
        m1_h.update(Sha256::digest(dsid.as_bytes()));
        m1_h.update(salt);
        m1_h.update(client.public_a());
        m1_h.update(b_pad);
        m1_h.update(session_key);
        let m1: [u8; 32] = m1_h.finalize().into();

        let mut m2_h = Sha256::new();
        m2_h.update(client.public_a());
        m2_h.update(m1);
        m2_h.update(session_key);
        let m2: [u8; 32] = m2_h.finalize().into();

        // Seal an OTBottle inside an escrow record plist encrypted under K.
        let sig_scalar = [0x15u8; 48];
        let enc_scalar = [0x26u8; 48];
        let bottle_entropy = [0x99u8; 32];
        let ot_bottle = seal_ot_bottle(
            "SHA256:recoveredpeer",
            "bottle-77",
            &sig_scalar,
            &enc_scalar,
            &bottle_entropy,
            None,
            None,
        )
        .unwrap();

        let mut record_dict = plist::Dictionary::new();
        record_dict.insert("bottleID".into(), plist::Value::String("bottle-77".into()));
        record_dict.insert(
            "escrowedKey".into(),
            plist::Value::Data(bottle_entropy.to_vec()),
        );
        record_dict.insert(
            "bottle".into(),
            plist::Value::Data(ot_bottle.encode_to_vec()),
        );
        let mut record_bplist = Vec::new();
        plist::to_writer_binary(&mut record_bplist, &plist::Value::Dictionary(record_dict))
            .unwrap();

        let record_key = derive_escrow_record_key(&session_key, ESCROW_RECORD_KEY_INFO).unwrap();
        let recovery_blob = encrypt_escrow_blob(
            &record_key,
            &record_bplist,
            record_id.as_bytes(),
            EscrowCipherMode::Aes256Gcm,
        )
        .unwrap();

        let result = recover_offline_from_exchange(
            &mut client,
            record_id,
            &salt,
            &b_pad,
            &m2,
            &recovery_blob,
            None,
        )
        .unwrap();

        let keys = result.bottle_keys.as_ref().unwrap();
        assert_eq!(keys.peer_id, "SHA256:recoveredpeer");
        assert_eq!(keys.signing_private_scalar().unwrap(), sig_scalar);
        assert_eq!(keys.encryption_private_scalar().unwrap(), enc_scalar);
    }

    #[test]
    fn end_to_end_apple_srp2048_keyvault_v2_gcm_and_v0_cbc_recovery() {
        use crate::cloudkit_proto::{
            ot_bottle::OtAuthenticatedCiphertext, OtInternalBottle, OtPrivateKey,
        };
        use crate::escrow::{
            derive_apple_ot_bottle_key, encrypt_escrow_gcm_with_iv, OT_PRIVATE_KEY_TYPE_P384,
        };
        use crate::escrow_client::{parse_recover_response, parse_srp_init_response};
        use crate::keyvault::{
            pack_keyvault_message, KeyVaultSection, KEYVAULT_MAGIC_RECOVER_RESP,
            KEYVAULT_MAGIC_SRP_INIT_RESP, RECOVER_RESP_HEADER_LEN_V0, RECOVER_RESP_HEADER_LEN_V2,
            SRP_INIT_RESP_HEADER_LEN,
        };
        use crate::p384;
        use crate::srp_escrow::{
            compute_multiplier_k_2048, compute_verifier_2048, generator_g_2048, modulus_n_2048,
            pad_256, trim_be,
        };
        use base64::Engine as _;
        use cbc::cipher::BlockEncryptMut;

        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
        type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

        let dsid = "1122334455";
        let adsid = "000123-ABCD-EF01-2345-6789ABCDEF01";
        let passcode = b"246810";
        let srp_salt = [0x31u8; 16];
        let inner_salt = [0x62u8; 32];
        let inner_rounds = 1_000u32;

        // Build target OTBottle encrypted with Apple's HKDF-SHA384(adsid, "Escrow Symmetric Key").
        let sig_scalar = [0x15u8; 48];
        let enc_scalar = [0x26u8; 48];
        let bottle_entropy = [0x99u8; 72];
        let mut sig_x963 = p384::public_from_scalar(&sig_scalar);
        sig_x963.extend_from_slice(&sig_scalar);
        let mut enc_x963 = p384::public_from_scalar(&enc_scalar);
        enc_x963.extend_from_slice(&enc_scalar);
        let internal_bottle = OtInternalBottle {
            signing_key: Some(OtPrivateKey {
                key_type: Some(OT_PRIVATE_KEY_TYPE_P384),
                key_data: Some(sig_x963),
            }),
            encryption_key: Some(OtPrivateKey {
                key_type: Some(OT_PRIVATE_KEY_TYPE_P384),
                key_data: Some(enc_x963),
            }),
        };
        let ot_key = derive_apple_ot_bottle_key(&bottle_entropy, adsid).unwrap();
        let ot_iv = [0x4Cu8; 32];
        let ot_ct_tag =
            encrypt_escrow_gcm_with_iv(&ot_key, &ot_iv, &internal_bottle.encode_to_vec(), &[])
                .unwrap();
        let ot_split = ot_ct_tag.len() - 16;
        let ot_bottle = OtBottle {
            peer_id: Some("SHA256:apple-peer-2048".into()),
            bottle_id: Some("bottle-uuid-2048".into()),
            escrowed_signing_key: None,
            escrowed_encryption_key: None,
            peer_signing_key: Some(p384::public_from_scalar(&sig_scalar)),
            peer_encryption_key: Some(p384::public_from_scalar(&enc_scalar)),
            ciphertext: Some(OtAuthenticatedCiphertext {
                ciphertext: Some(ot_ct_tag[..ot_split].to_vec()),
                authentication_code: Some(ot_ct_tag[ot_split..].to_vec()),
                initialization_vector: Some(ot_iv.to_vec()),
            }),
        };

        // Build inner binary plist with Apple's real `BottledPeerEntropy` key.
        let mut inner_plist = plist::Dictionary::new();
        inner_plist.insert(
            "BottledPeerEntropy".into(),
            plist::Value::Data(bottle_entropy.to_vec()),
        );
        let mut inner_plist_bytes = Vec::new();
        plist::to_writer_binary(&mut inner_plist_bytes, &plist::Value::Dictionary(inner_plist))
            .unwrap();

        let kek = derive_passcode_key(passcode, &inner_salt, inner_rounds, 16).unwrap();
        let enc_inner_plist = Aes128CbcEnc::new_from_slices(&kek, &inner_salt[..16])
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(&inner_plist_bytes);

        let mut blob_a0_hdr = vec![0u8; INNER_RECORD_HEADER_LEN];
        blob_a0_hdr[0..4].copy_from_slice(&INNER_VAULT_TAG.to_be_bytes());
        blob_a0_hdr[8..12].copy_from_slice(&inner_rounds.to_be_bytes());
        blob_a0_hdr[12..16].copy_from_slice(&10u32.to_be_bytes());
        let verifier = compute_verifier_2048(dsid.as_bytes(), passcode, &srp_salt);
        let blob_a0 = pack_keyvault_message(
            &blob_a0_hdr,
            &[
                KeyVaultSection::new(dsid.as_bytes().to_vec()),
                KeyVaultSection::new(inner_salt.to_vec()),
                KeyVaultSection::new(verifier.clone()),
                KeyVaultSection::new(enc_inner_plist),
                KeyVaultSection::new(b"com.apple.icdp.record.SHA256:peer".to_vec()),
                KeyVaultSection::new(b"2026-12-24 00:00:00".to_vec()),
            ],
        )
        .unwrap();

        for (club_type_id, record_version) in [(Some(1i64), 2u32), (Some(0i64), 0u32)] {
            let mut client = EscrowSrp2048Client::with_ephemeral(&[0x23u8; 32]).unwrap();

            // Simulate Apple HSM SRP-2048 server.
            let n = modulus_n_2048();
            let g = generator_g_2048();
            let k = compute_multiplier_k_2048();
            let v = BigUint::from_bytes_be(&verifier);
            let b_priv = BigUint::from_bytes_be(&[0x37u8; 32]);
            let a_val = BigUint::from_bytes_be(client.public_a());
            let pub_b = ((&k * &v) + g.modpow(&b_priv, &n)) % &n;
            let b_trim = trim_be(&pub_b);
            let a_trim = trim_be(&a_val);

            let mut init_hdr = vec![0u8; SRP_INIT_RESP_HEADER_LEN];
            init_hdr[0..4].copy_from_slice(&KEYVAULT_MAGIC_SRP_INIT_RESP.to_be_bytes());
            init_hdr[8..24].copy_from_slice(&[0x81u8; 16]);
            let init_resp_blob = pack_keyvault_message(
                &init_hdr,
                &[
                    KeyVaultSection::new(vec![0x55u8; 16]),
                    KeyVaultSection::new(srp_salt.to_vec()),
                    KeyVaultSection::new(b_trim.clone()),
                ],
            )
            .unwrap();
            let mut init_plist = plist::Dictionary::new();
            init_plist.insert("status".into(), plist::Value::Integer(0.into()));
            init_plist.insert("dsid".into(), plist::Value::String(dsid.into()));
            if let Some(ct) = club_type_id {
                init_plist.insert("clubTypeID".into(), plist::Value::Integer(ct.into()));
            }
            init_plist.insert(
                "respBlob".into(),
                plist::Value::String(
                    base64::engine::general_purpose::STANDARD.encode(&init_resp_blob),
                ),
            );
            let init = parse_srp_init_response(&init_plist).unwrap();

            // Server derives K, M1, M2 and seals BlobA0.
            let u = BigUint::from_bytes_be(&Sha256::digest([&a_trim[..], &b_trim[..]].concat()));
            let s = ((&a_val * v.modpow(&u, &n)) % &n).modpow(&b_priv, &n);
            let session_key: [u8; 32] = Sha256::digest(trim_be(&s)).into();
            let h_n = Sha256::digest(pad_256(&n));
            let h_g = Sha256::digest(pad_256(&g));
            let mut h_xor = [0u8; 32];
            for i in 0..32 {
                h_xor[i] = h_n[i] ^ h_g[i];
            }
            let m1: [u8; 32] = Sha256::digest(
                [
                    &h_xor[..],
                    &Sha256::digest(dsid.as_bytes())[..],
                    &srp_salt[..],
                    &a_trim[..],
                    &b_trim[..],
                    &session_key[..],
                ]
                .concat(),
            )
            .into();
            let m2: [u8; 32] = Sha256::digest([&a_trim[..], &m1[..], &session_key[..]].concat()).into();

            let outer_iv = [0x91u8; 16];
            let outer_ct = if record_version == 2 {
                encrypt_escrow_gcm_with_iv(&session_key, &outer_iv, &blob_a0, &[]).unwrap()
            } else {
                Aes256CbcEnc::new_from_slices(&session_key, &outer_iv)
                    .unwrap()
                    .encrypt_padded_vec_mut::<Pkcs7>(&blob_a0)
            };

            let rec_hdr_len = if club_type_id == Some(1) {
                RECOVER_RESP_HEADER_LEN_V2
            } else {
                RECOVER_RESP_HEADER_LEN_V0
            };
            let mut rec_hdr = vec![0u8; rec_hdr_len];
            rec_hdr[0..4].copy_from_slice(&KEYVAULT_MAGIC_RECOVER_RESP.to_be_bytes());
            rec_hdr[4..8].copy_from_slice(&record_version.to_be_bytes());
            let rec_resp_blob = pack_keyvault_message(
                &rec_hdr,
                &[
                    KeyVaultSection::new(m2.to_vec()),
                    KeyVaultSection::new(outer_iv.to_vec()),
                    KeyVaultSection::new(outer_ct),
                ],
            )
            .unwrap();
            let mut rec_plist = plist::Dictionary::new();
            rec_plist.insert("status".into(), plist::Value::Integer(0.into()));
            rec_plist.insert(
                "respBlob".into(),
                plist::Value::String(
                    base64::engine::general_purpose::STANDARD.encode(&rec_resp_blob),
                ),
            );
            let parsed_rec = parse_recover_response(&rec_plist, club_type_id).unwrap();

            let result = recover_offline_from_srp2048_exchange(
                &mut client,
                "SHA256:apple-peer-2048",
                init.dsid.as_deref().unwrap().as_bytes(),
                passcode,
                &init.srp_salt,
                &init.srp_b,
                &parsed_rec,
                Some(&ot_bottle.encode_to_vec()),
                Some(adsid),
            )
            .unwrap();

            assert_eq!(
                result.escrow_bottle.bottle_entropy.as_deref(),
                Some(&bottle_entropy[..])
            );
            let keys = result.bottle_keys.as_ref().unwrap();
            assert_eq!(keys.peer_id, "SHA256:apple-peer-2048");
            assert_eq!(keys.signing_private_scalar().unwrap(), sig_scalar);
            assert_eq!(keys.encryption_private_scalar().unwrap(), enc_scalar);
        }
    }
}
