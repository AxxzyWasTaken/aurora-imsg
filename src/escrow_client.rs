//! HTTP plist client for Apple's sharded SecureBackup `escrowProxyUrl`.
//!
//! Speaks Apple's CloudServices XML plist escrow proxy protocol (`GETRECORDS`,
//! `SRP_INIT`, `RECOVER`, `ENROLL`) verified against iOS 18.2
//! `CloudServices.framework` (`EscrowGenericRequest`, `EscrowSRPRequest`,
//! `EscrowSRPResponse`, `EscrowRecoveryRequest`, `EscrowRecoveryResponse`)
//! using `X-MobileMe-AuthToken base64(dsid:mme_auth_token)` (for `GETRECORDS`)
//! and `Basic base64(apple_id_email:gsa_pet)` (required for `SRP_INIT` and
//! `RECOVER` on iCDP / Octagon records), Anisette device headers, and a TLS
//! agent with HTTP redirects disabled (`redirects(0)`).

use crate::error::{IMessageError, Result};
use crate::keyvault::{
    pack_keyvault_message, unpack_keyvault_message, KeyVaultSection, KEYVAULT_MAGIC_RECOVER_REQ,
    RECOVER_REQ_TOKEN_FOOTPRINT, RECOVER_RESP_HEADER_LEN_V0, RECOVER_RESP_HEADER_LEN_V2,
    RECOVER_RESP_SECTIONS, SRP_INIT_RESP_HEADER_LEN, SRP_INIT_RESP_SECTIONS,
};
use base64::Engine as _;
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default SecureBackup Escrow record label for `GETRECORDS` (matching Apple's
/// `EscrowAccountInfoRequest`, which returns all iCDP / Octagon device records).
pub const DEFAULT_PCS_ESCROW_LABEL: &str = "com.apple.securebackup.record";
/// Protocol version word sent in Escrow Proxy plist requests (`LakituRequest.protocolVersion`).
pub const ESCROW_PROTOCOL_VERSION: i64 = 1;
/// Default `userActionLabel` sent in Escrow Proxy plist requests.
pub const DEFAULT_ESCROW_USER_ACTION: &str = "com.apple.sbd: escrow recovery";
/// Legacy Stingray / ProtectedCloudStorage record label.
pub const LEGACY_STINGRAY_ESCROW_LABEL: &str = "com.apple.protectedcloudstorage.record";
/// Prefix for modern iCDP / Octagon device escrow record labels.
pub const ICDP_RECORD_LABEL_PREFIX: &str = "com.apple.icdp.record.";

/// User-Agent sent by Apple's SecureBackup daemon (`sbd`) to Escrow Proxy.
pub const ESCROW_USER_AGENT: &str = "com.apple.sbd/638.100.48 com.apple.iCloudHelper/282";
/// Trailing AuthKit client tag used by `sbd` in `X-MMe-Client-Info` for `BasicPet` requests.
pub const ESCROW_SBD_CLIENT_INFO_TAG: &str = "<com.apple.AuthKit/1 (com.apple.sbd/638.100.48)>";

/// Authentication scheme used for Apple Escrow Proxy HTTP calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowAuthMode {
    /// `Authorization: X-MobileMe-AuthToken base64(dsid:mme_auth_token)` (used for `GETRECORDS`).
    MobileMeAuthToken,
    /// `Authorization: Basic base64(apple_id_email:gsa_pet)` (required by Apple for `SRP_INIT`
    /// and `RECOVER` on iCDP / Octagon records).
    BasicPet,
}

/// Format an `X-MMe-Client-Info` value for Apple's `sbd` daemon by replacing any trailing
/// `<com.apple.AuthKit/1 (...)>` component with `<com.apple.AuthKit/1 (com.apple.sbd/638.100.48)>`.
pub fn format_sbd_client_info(client_info: &str) -> String {
    let trimmed = client_info.trim();
    if trimmed.is_empty() {
        let (hw, ver, build) = crate::ids::device_hw_ver_build();
        return format!("<{hw}> <Mac OS X;{ver};{build}> {ESCROW_SBD_CLIENT_INFO_TAG}");
    }
    if let Some(idx) = trimmed.rfind("<com.apple.AuthKit/") {
        return format!("{}{}", &trimmed[..idx], ESCROW_SBD_CLIENT_INFO_TAG);
    }
    format!("{trimmed} {ESCROW_SBD_CLIENT_INFO_TAG}")
}

/// Actionable error message returned when `SRP_INIT` requires a fresh GSA PET token
/// (0 escrow passcode attempts consumed).
pub const ESCROW_PET_AUTH_REQUIRED_MSG: &str = "Escrow unlock requires a fresh Apple ID sign-in token (PET expires after ~10 min). Enter your Apple ID password or run `imsg login` first.";

/// Return `true` when an Escrow Proxy error indicates HTTP 401 / Apple errorCode `-3001`
/// authentication failure (for example an expired GSA PET token on `SRP_INIT`, which consumes
/// 0 escrow passcode attempts).
pub fn is_escrow_auth_failure(err: &IMessageError) -> bool {
    match err {
        IMessageError::Escrow(msg) | IMessageError::Network(msg) => {
            msg.contains("HTTP 401")
                || msg.contains("errorCode=-3001")
                || msg.contains("Authentication failed")
        }
        IMessageError::Auth(_) => true,
        _ => false,
    }
}

/// Return `true` when `err` indicates that iCloud Keychain Escrow unlock requires a fresh
/// GSA PET token before `SRP_INIT` (0 passcode attempts consumed).
pub fn is_pet_reauth_required(err: &IMessageError) -> bool {
    matches!(
        err,
        IMessageError::Auth(msg)
            if msg.contains("fresh Apple ID sign-in token") || msg.contains("PET expires")
    )
}

/// Anisette and client identification headers attached to Escrow Proxy calls.
#[derive(Clone, Debug, Default)]
pub struct EscrowRequestHeaders {
    pub machine_id: String,
    pub one_time_password: String,
    pub routing_info: String,
    pub local_user_uuid: String,
    pub device_id: String,
    pub client_info: String,
    pub client_time: String,
    pub timezone: String,
    pub locale: String,
    pub serial_number: Option<String>,
}

impl EscrowRequestHeaders {
    /// Construct [`EscrowRequestHeaders`] from fresh [`crate::anisette::AnisetteData`].
    pub fn from_anisette(ani: &crate::anisette::AnisetteData) -> Self {
        Self {
            machine_id: ani.machine_id.clone(),
            one_time_password: ani.one_time_password.clone(),
            routing_info: ani.routing_info_decimal(),
            local_user_uuid: ani.local_user_uuid.clone(),
            device_id: ani.device_id.clone(),
            client_info: ani.client_info_or_default(),
            client_time: ani.client_time.clone(),
            timezone: ani.timezone.clone(),
            locale: ani.locale.clone(),
            serial_number: (!ani.serial_number.is_empty()).then(|| ani.serial_number.clone()),
        }
    }

    /// Convert into HTTP `(header_name, value)` pairs matching Apple's
    /// `AKAppleIDSession` / `EscrowSecurityAlert` wire format.
    pub fn to_http_headers(&self) -> Vec<(&'static str, String)> {
        let mut h = Vec::with_capacity(11);
        if !self.one_time_password.is_empty() {
            h.push(("X-Apple-I-MD", self.one_time_password.clone()));
        }
        if !self.machine_id.is_empty() {
            h.push(("X-Apple-I-MD-M", self.machine_id.clone()));
        }
        if !self.routing_info.is_empty() {
            h.push(("X-Apple-I-MD-RINFO", self.routing_info.clone()));
        }
        if !self.local_user_uuid.is_empty() {
            h.push(("X-Apple-I-MD-LU", self.local_user_uuid.clone()));
        }
        if !self.device_id.is_empty() {
            h.push(("X-Mme-Device-Id", self.device_id.clone()));
        }
        if !self.client_info.is_empty() {
            h.push(("X-MMe-Client-Info", self.client_info.clone()));
        }
        if !self.client_time.is_empty() {
            h.push(("X-Apple-I-Client-Time", self.client_time.clone()));
        }
        if !self.timezone.is_empty() {
            h.push(("X-Apple-I-TimeZone", self.timezone.clone()));
        }
        if !self.locale.is_empty() {
            h.push(("X-Apple-Locale", self.locale.clone()));
        }
        if let Some(ref serial) = self.serial_number {
            if !serial.is_empty() {
                h.push(("X-Apple-I-SRL-NO", serial.clone()));
            }
        }
        h
    }
}

/// Summary of a single SecureBackup escrow record returned by `GETRECORDS`.
#[derive(Clone, Debug)]
pub struct EscrowRecordSummary {
    pub record_id: String,
    pub label: String,
    pub bottle_id: Option<String>,
    pub remaining_attempts: Option<u32>,
    pub silent_attempt_allowed: bool,
    pub srp_salt: Option<Vec<u8>>,
    pub pbkdf2_rounds: Option<u32>,
    pub club_cert_der: Option<Vec<u8>>,
    pub metadata: plist::Dictionary,
}

/// Server challenge returned by `POST /escrowproxy/api/srp_init` (`SRP_INIT`).
#[derive(Clone, Debug)]
pub struct SrpInitResponse {
    /// DSID returned by the server (authoritative SRP username `I` when present).
    pub dsid: Option<String>,
    /// HSM club type (`Some(1)` selects v2 AES-256-GCM recovery framing).
    pub club_type_id: Option<i64>,
    /// Optional password KDF iteration count (used by AppleID/Guitarfish flows).
    pub iterations: Option<u32>,
    /// Optional password KDF protocol identifier (e.g. `"s2k"` / `"s2k_fo"`).
    pub proto: Option<String>,
    /// Optional SMS bypass token (`phoneNumberToken`).
    pub bypass_token: Option<String>,
    /// Raw decoded bytes of `respBlob`.
    pub resp_blob: Vec<u8>,
    /// 24-byte KeyVault header extracted from `respBlob` (`magic=164`, version, 16-byte nonce).
    pub header: Vec<u8>,
    /// Section 0: exchange token / club identifier echoed back in `RECOVER`.
    pub exchange_token: Vec<u8>,
    /// Section 1: SRP salt bytes.
    pub srp_salt: Vec<u8>,
    /// Section 2: SRP server public value `B`.
    pub srp_b: Vec<u8>,
    pub raw: plist::Dictionary,
}

/// Server proof and encrypted recovery payload returned by `POST /escrowproxy/api/recover` (`RECOVER`).
#[derive(Clone, Debug)]
pub struct RecoverResponse {
    /// Raw decoded bytes of `respBlob`.
    pub resp_blob: Vec<u8>,
    /// KeyVault header extracted from `respBlob` (40 bytes for `clubTypeID == 1`, else 24 bytes).
    pub header: Vec<u8>,
    /// Outer record encryption version (`header[4..8]`: `0` = AES-256-CBC, `2` = AES-256-GCM).
    pub record_version: u32,
    /// Section 0: server SRP evidence `M2` (32 bytes).
    pub srp_m2: Vec<u8>,
    /// Section 1: outer cipher IV / GCM nonce.
    pub iv: Vec<u8>,
    /// Section 2: outer encrypted `BlobA0` payload (with trailing 16-byte GCM tag for v2).
    pub ciphertext: Vec<u8>,
    pub remaining_attempts: Option<u32>,
    pub metadata: plist::Dictionary,
    pub raw: plist::Dictionary,
}

/// Server acknowledgement returned by `ENROLL`.
#[derive(Clone, Debug)]
pub struct EnrollResponse {
    pub record_id: Option<String>,
    pub status: i64,
    pub raw: plist::Dictionary,
}

/// Blocking HTTP plist client for Apple's sharded `escrowProxyUrl`.
#[derive(ZeroizeOnDrop)]
pub struct EscrowProxyClient {
    #[zeroize(skip)]
    base_url: String,
    #[zeroize(skip)]
    principal: String,
    token: String,
    #[zeroize(skip)]
    auth_mode: EscrowAuthMode,
    #[zeroize(skip)]
    agent: ureq::Agent,
}

impl std::fmt::Debug for EscrowProxyClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EscrowProxyClient")
            .field("base_url", &self.base_url)
            .field("principal", &self.principal)
            .field("auth_mode", &self.auth_mode)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl EscrowProxyClient {
    /// Create a new Escrow Proxy client targeting an Apple-hosted
    /// `escrowProxyUrl` (for example `https://pXX-escrowproxy.icloud.com`) using
    /// `Authorization: X-MobileMe-AuthToken base64(dsid:mme_auth_token)`.
    ///
    /// Enforces HTTPS on an Apple domain (`*.icloud.com` or `*.apple.com`) and
    /// disables HTTP redirects (`redirects(0)`) to prevent credential leakage.
    pub fn new(escrow_proxy_url: &str, dsid: &str, mme_auth_token: &str) -> Result<Self> {
        let trimmed = escrow_proxy_url.trim().trim_end_matches('/');
        validate_apple_escrow_url(trimmed)?;
        Ok(Self {
            base_url: trimmed.to_string(),
            principal: dsid.to_string(),
            token: mme_auth_token.to_string(),
            auth_mode: EscrowAuthMode::MobileMeAuthToken,
            agent: crate::tls::apple_no_redirect_agent(),
        })
    }

    /// Create a new Escrow Proxy client authenticating with
    /// `Authorization: Basic base64(apple_id_email:pet_token)` as required by Apple's
    /// `/escrowproxy/api/srp_init` and `/escrowproxy/api/recover` endpoints on iCDP
    /// records.
    ///
    /// Enforces HTTPS on an Apple domain (`*.icloud.com` or `*.apple.com`) and
    /// disables HTTP redirects (`redirects(0)`).
    pub fn new_with_pet(
        escrow_proxy_url: &str,
        apple_id_email: &str,
        pet_token: &str,
    ) -> Result<Self> {
        let trimmed = escrow_proxy_url.trim().trim_end_matches('/');
        validate_apple_escrow_url(trimmed)?;
        let email = apple_id_email.trim();
        let email = email.strip_prefix("mailto:").unwrap_or(email);
        if email.is_empty() {
            return Err(IMessageError::Auth(
                "Escrow unlock requires an Apple ID email address".into(),
            ));
        }
        let pet = pet_token.trim();
        if pet.is_empty() {
            return Err(IMessageError::Auth(ESCROW_PET_AUTH_REQUIRED_MSG.into()));
        }
        Ok(Self {
            base_url: trimmed.to_string(),
            principal: email.to_string(),
            token: pet.to_string(),
            auth_mode: EscrowAuthMode::BasicPet,
            agent: crate::tls::apple_no_redirect_agent(),
        })
    }

    /// Return the validated sharded Escrow Proxy base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Return the account DSID (or Apple ID email for `BasicPet`) bound to this client.
    pub fn dsid(&self) -> &str {
        &self.principal
    }

    /// Return the principal (`dsid` for `MobileMeAuthToken`, `apple_id_email` for `BasicPet`).
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// Return the configured [`EscrowAuthMode`].
    pub fn auth_mode(&self) -> EscrowAuthMode {
        self.auth_mode
    }

    /// Build the full ordered HTTP header list for an Escrow Proxy request.
    pub fn build_request_headers(&self, headers: &EscrowRequestHeaders) -> Vec<(&'static str, String)> {
        let mut auth_raw = format!("{}:{}", self.principal, self.token);
        let mut encoded = base64::engine::general_purpose::STANDARD.encode(auth_raw.as_bytes());
        auth_raw.zeroize();
        let auth_header = match self.auth_mode {
            EscrowAuthMode::MobileMeAuthToken => format!("X-MobileMe-AuthToken {encoded}"),
            EscrowAuthMode::BasicPet => format!("Basic {encoded}"),
        };
        encoded.zeroize();

        let mut out = Vec::with_capacity(16);
        out.push(("Authorization", auth_header));
        out.push(("Content-Type", "application/x-apple-plist".to_string()));
        out.push(("Accept", "application/x-apple-plist".to_string()));
        out.push(("User-Agent", ESCROW_USER_AGENT.to_string()));
        out.push(("x-apple-i-device-type", "1".to_string()));

        let mut saw_client_info = false;
        for (name, value) in headers.to_http_headers() {
            if name == "X-MMe-Client-Info" {
                saw_client_info = true;
                if self.auth_mode == EscrowAuthMode::BasicPet {
                    out.push((name, format_sbd_client_info(&value)));
                    continue;
                }
            }
            out.push((name, value));
        }
        if !saw_client_info && self.auth_mode == EscrowAuthMode::BasicPet {
            out.push(("X-MMe-Client-Info", format_sbd_client_info("")));
        }
        out
    }

    /// Fetch available escrow records via `POST /escrowproxy/api/get_records` (`GETRECORDS`).
    ///
    /// Read-only; never consumes a recovery attempt.
    pub fn get_records(
        &self,
        headers: &EscrowRequestHeaders,
        label: &str,
    ) -> Result<Vec<EscrowRecordSummary>> {
        let txn = generate_transaction_uuid();
        let req = build_get_records_plist_with_txn(label, &txn);
        let resp = self.post_plist("/escrowproxy/api/get_records", headers, &req)?;
        parse_get_records_response(&resp)
    }

    /// Initiate an Escrow SRP-2048 recovery exchange via `POST /escrowproxy/api/srp_init`
    /// (`SRP_INIT`).
    pub fn srp_init(
        &self,
        headers: &EscrowRequestHeaders,
        label: &str,
        srp_public_a: &[u8],
        transaction_uuid: &str,
    ) -> Result<SrpInitResponse> {
        let req = build_srp_init_plist(label, srp_public_a, transaction_uuid);
        let resp = self.post_plist("/escrowproxy/api/srp_init", headers, &req)?;
        parse_srp_init_response(&resp)
    }

    /// Submit the framed KeyVault `BlobA5` SRP proof via `POST /escrowproxy/api/recover`
    /// (`RECOVER`) and receive `(M2, iv, ciphertext)` inside `respBlob`.
    ///
    /// Single-shot: never retries on error.
    pub fn recover(
        &self,
        headers: &EscrowRequestHeaders,
        label: &str,
        recover_blob: &[u8],
        club_type_id: Option<i64>,
        transaction_uuid: &str,
    ) -> Result<RecoverResponse> {
        let req = build_recover_plist(label, recover_blob, transaction_uuid);
        let resp = self.post_plist("/escrowproxy/api/recover", headers, &req)?;
        parse_recover_response(&resp, club_type_id)
    }

    /// Enroll a new outer Escrow Vault frame via `ENROLL`.
    pub fn enroll(
        &self,
        headers: &EscrowRequestHeaders,
        label: &str,
        outer_vault_blob: &[u8],
        metadata: &plist::Dictionary,
        record_id: Option<&str>,
    ) -> Result<EnrollResponse> {
        let req = build_enroll_plist(label, outer_vault_blob, metadata, record_id);
        let resp = self.post_plist("/escrowproxy/api/enroll", headers, &req)?;
        parse_enroll_response(&resp)
    }

    fn post_plist(
        &self,
        path: &str,
        headers: &EscrowRequestHeaders,
        body: &plist::Dictionary,
    ) -> Result<plist::Dictionary> {
        let url = format!("{}{}", self.base_url, path);
        let mut xml_body = Vec::new();
        plist::to_writer_xml(&mut xml_body, &plist::Value::Dictionary(body.clone()))
            .map_err(|e| IMessageError::Plist(format!("encode escrow request plist: {e}")))?;

        let mut req_headers = self.build_request_headers(headers);
        let mut req = self.agent.post(&url);
        for (name, value) in &req_headers {
            req = req.set(name, value);
        }
        for (name, value) in &mut req_headers {
            if *name == "Authorization" {
                value.zeroize();
            }
        }

        let response = match req.send_bytes(&xml_body) {
            Ok(resp) => resp,
            Err(ureq::Error::Status(status, err_resp)) => {
                let mut err_bytes = Vec::new();
                use std::io::Read as _;
                let _ = err_resp
                    .into_reader()
                    .take(256 * 1024)
                    .read_to_end(&mut err_bytes);
                if let Ok(val) = plist::from_bytes::<plist::Value>(&err_bytes) {
                    if let Some(err_dict) = val.as_dictionary() {
                        return Err(format_http_plist_error(path, status, err_dict));
                    }
                }
                return Err(IMessageError::Network(format!(
                    "escrow POST {path} failed: HTTP {status}"
                )));
            }
            Err(e) => {
                return Err(IMessageError::Network(format!(
                    "escrow POST {path} failed: {e}"
                )));
            }
        };
        let status = response.status();
        if (300..400).contains(&status) {
            return Err(IMessageError::Protocol(format!(
                "escrow proxy returned disallowed redirect HTTP {status}"
            )));
        }
        let mut resp_bytes = Vec::new();
        use std::io::Read as _;
        response
            .into_reader()
            .take(4 * 1024 * 1024)
            .read_to_end(&mut resp_bytes)
            .map_err(|e| IMessageError::Network(format!("read escrow response: {e}")))?;

        let val = plist::from_bytes::<plist::Value>(&resp_bytes)
            .map_err(|e| IMessageError::Plist(format!("decode escrow response plist: {e}")))?;
        let dict = val
            .into_dictionary()
            .ok_or_else(|| IMessageError::Plist("escrow response is not a plist dict".into()))?;
        check_escrow_status(&dict)?;
        Ok(dict)
    }
}

/// Validate that an `escrowProxyUrl` uses HTTPS on an Apple domain.
pub fn validate_apple_escrow_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| IMessageError::Protocol("escrowProxyUrl must use https://".into()))?;
    let host_port = rest.split('/').next().unwrap_or("");
    let host = host_port
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = host == "icloud.com"
        || host.ends_with(".icloud.com")
        || host == "apple.com"
        || host.ends_with(".apple.com");
    if !allowed {
        return Err(IMessageError::Protocol(format!(
            "refusing non-Apple escrowProxyUrl host '{host}'"
        )));
    }
    Ok(())
}

/// Generate a fresh uppercase UUIDv4 string for Escrow Proxy `transactionUUID`.
pub fn generate_transaction_uuid() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Build the XML plist request dictionary for `GETRECORDS` with a fresh `transactionUUID`.
pub fn build_get_records_plist(label: &str) -> plist::Dictionary {
    let txn = generate_transaction_uuid();
    build_get_records_plist_with_txn(label, &txn)
}

/// Build the XML plist request dictionary for `GETRECORDS` with an explicit `transactionUUID`.
pub fn build_get_records_plist_with_txn(
    label: &str,
    transaction_uuid: &str,
) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("command".into(), plist::Value::String("GETRECORDS".into()));
    d.insert("label".into(), plist::Value::String(label.into()));
    d.insert(
        "transactionUUID".into(),
        plist::Value::String(transaction_uuid.into()),
    );
    d.insert(
        "userActionLabel".into(),
        plist::Value::String(DEFAULT_ESCROW_USER_ACTION.into()),
    );
    d.insert(
        "version".into(),
        plist::Value::Integer(ESCROW_PROTOCOL_VERSION.into()),
    );
    d
}

/// Build the XML plist request dictionary for `SRP_INIT` (`POST /escrowproxy/api/srp_init`).
///
/// Matches Apple's `EscrowSRPRequest.bodyDictionary`: `blob` is encoded as a
/// standard Base64 `<string>` (NOT `<data>`).
pub fn build_srp_init_plist(
    label: &str,
    srp_init_blob: &[u8],
    transaction_uuid: &str,
) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("command".into(), plist::Value::String("SRP_INIT".into()));
    d.insert("label".into(), plist::Value::String(label.into()));
    d.insert(
        "blob".into(),
        plist::Value::String(base64::engine::general_purpose::STANDARD.encode(srp_init_blob)),
    );
    d.insert(
        "transactionUUID".into(),
        plist::Value::String(transaction_uuid.into()),
    );
    d.insert(
        "userActionLabel".into(),
        plist::Value::String(DEFAULT_ESCROW_USER_ACTION.into()),
    );
    d.insert(
        "version".into(),
        plist::Value::Integer(ESCROW_PROTOCOL_VERSION.into()),
    );
    d
}

/// Build the binary KeyVault `BlobA5` payload sent as base64 `blob` in `RECOVER`.
///
/// Copies the 24-byte `srp_init_header` from `SRP_INIT`'s `respBlob`, rewrites
/// bytes `0..4` to `165` (`0xA5`) and bytes `4..8` to `2` when `club_type_id == Some(1)`
/// (else `0`), preserves bytes `8..24` (the 16-byte server nonce/tag), and packs
/// `[exchange_token (20-byte footprint), M1]`.
pub fn build_recover_blob(
    srp_init_header: &[u8],
    club_type_id: Option<i64>,
    exchange_token: &[u8],
    srp_client_m1: &[u8],
) -> Result<Vec<u8>> {
    if srp_init_header.len() != SRP_INIT_RESP_HEADER_LEN {
        return Err(IMessageError::Escrow(format!(
            "SRP_INIT header must be {SRP_INIT_RESP_HEADER_LEN} bytes (got {})",
            srp_init_header.len()
        )));
    }
    let mut header = srp_init_header.to_vec();
    header[0..4].copy_from_slice(&KEYVAULT_MAGIC_RECOVER_REQ.to_be_bytes());
    let req_version: u32 = if club_type_id == Some(1) { 2 } else { 0 };
    header[4..8].copy_from_slice(&req_version.to_be_bytes());

    pack_keyvault_message(
        &header,
        &[
            KeyVaultSection::with_footprint(exchange_token.to_vec(), RECOVER_REQ_TOKEN_FOOTPRINT),
            KeyVaultSection::new(srp_client_m1.to_vec()),
        ],
    )
}

/// Build the XML plist request dictionary for `RECOVER` (`POST /escrowproxy/api/recover`).
///
/// Matches Apple's `EscrowRecoveryRequest.bodyDictionary`: `blob` is encoded as
/// a standard Base64 `<string>` (NOT `<data>`) and reuses the `transactionUUID`
/// from `SRP_INIT`.
pub fn build_recover_plist(
    label: &str,
    recover_blob: &[u8],
    transaction_uuid: &str,
) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("command".into(), plist::Value::String("RECOVER".into()));
    d.insert("label".into(), plist::Value::String(label.into()));
    d.insert(
        "blob".into(),
        plist::Value::String(base64::engine::general_purpose::STANDARD.encode(recover_blob)),
    );
    d.insert(
        "transactionUUID".into(),
        plist::Value::String(transaction_uuid.into()),
    );
    d.insert(
        "userActionLabel".into(),
        plist::Value::String(DEFAULT_ESCROW_USER_ACTION.into()),
    );
    d.insert(
        "version".into(),
        plist::Value::Integer(ESCROW_PROTOCOL_VERSION.into()),
    );
    d
}

/// Build the XML plist request dictionary for `ENROLL`.
pub fn build_enroll_plist(
    label: &str,
    outer_vault_blob: &[u8],
    metadata: &plist::Dictionary,
    record_id: Option<&str>,
) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("command".into(), plist::Value::String("ENROLL".into()));
    d.insert("label".into(), plist::Value::String(label.into()));
    d.insert(
        "blob".into(),
        plist::Value::Data(outer_vault_blob.to_vec()),
    );
    d.insert(
        "metadata".into(),
        plist::Value::Dictionary(metadata.clone()),
    );
    if let Some(rid) = record_id {
        d.insert("recordId".into(), plist::Value::String(rid.into()));
    }
    d.insert(
        "version".into(),
        plist::Value::Integer(ESCROW_PROTOCOL_VERSION.into()),
    );
    d
}

/// Check Apple's in-band Escrow Proxy status/error fields.
pub fn check_escrow_status(dict: &plist::Dictionary) -> Result<()> {
    let status = parse_i64_field(dict.get("status")).unwrap_or(0);
    let err_code = parse_i64_field(dict.get("errorCode")).unwrap_or(0);
    if status != 0 || err_code != 0 {
        let msg = dict
            .get("errorMessage")
            .or_else(|| dict.get("message"))
            .and_then(|v| v.as_string())
            .unwrap_or("unknown escrow error");
        let rem = parse_u32_field(dict.get("remainingAttempts"))
            .map(|n| format!(", remainingAttempts={n}"))
            .unwrap_or_default();
        return Err(IMessageError::Escrow(format!(
            "escrow proxy error (status={status}, errorCode={err_code}{rem}): {msg}"
        )));
    }
    Ok(())
}

fn format_http_plist_error(path: &str, http_status: u16, dict: &plist::Dictionary) -> IMessageError {
    let status = parse_i64_field(dict.get("status")).unwrap_or(0);
    let err_code = parse_i64_field(dict.get("errorCode")).unwrap_or(0);
    let msg = dict
        .get("errorMessage")
        .or_else(|| dict.get("message"))
        .and_then(|v| v.as_string())
        .unwrap_or("escrow proxy rejected request");
    let rem = parse_u32_field(dict.get("remainingAttempts"))
        .map(|n| format!(", remainingAttempts={n}"))
        .unwrap_or_default();
    IMessageError::Escrow(format!(
        "escrow POST {path} HTTP {http_status} (status={status}, errorCode={err_code}{rem}): {msg}"
    ))
}

fn parse_i64_field(val: Option<&plist::Value>) -> Option<i64> {
    match val? {
        plist::Value::Integer(i) => i.as_signed(),
        plist::Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Parse a `GETRECORDS` plist response into [`EscrowRecordSummary`] entries.
pub fn parse_get_records_response(dict: &plist::Dictionary) -> Result<Vec<EscrowRecordSummary>> {
    check_escrow_status(dict)?;
    let mut out = Vec::new();
    let Some(records) = dict
        .get("metadataList")
        .or_else(|| dict.get("records"))
        .or_else(|| dict.get("results"))
        .and_then(|v| v.as_array())
    else {
        return Ok(out);
    };

    for entry in records {
        let Some(rec) = entry.as_dictionary() else {
            continue;
        };
        let label = rec
            .get("label")
            .and_then(|v| v.as_string())
            .unwrap_or(DEFAULT_PCS_ESCROW_LABEL)
            .to_string();
        let record_id = rec
            .get("recordId")
            .or_else(|| rec.get("recordID"))
            .and_then(|v| v.as_string())
            .map(str::to_owned)
            .or_else(|| {
                label
                    .strip_prefix("com.apple.icdp.record.")
                    .map(|s| s.strip_suffix(".double").unwrap_or(s).to_owned())
            })
            .unwrap_or_else(|| label.clone());
        if record_id.is_empty() {
            continue;
        }
        let mut metadata = decode_record_metadata(rec.get("metadata"));
        if let Some(status_str) = rec.get("recordStatus").and_then(|v| v.as_string()) {
            if !metadata.contains_key("recordStatus") {
                metadata.insert(
                    "recordStatus".into(),
                    plist::Value::String(status_str.to_owned()),
                );
            }
        }
        let bottle_id = rec
            .get("bottleID")
            .or_else(|| metadata.get("bottleID"))
            .or_else(|| metadata.get("BottleID"))
            .and_then(|v| v.as_string())
            .map(str::to_owned);
        let remaining_attempts = parse_u32_field(rec.get("remainingAttempts"))
            .or_else(|| parse_u32_field(rec.get("SecureBackupRemainingAttempts")));
        let silent_attempt_allowed = parse_bool_field(rec.get("silentAttemptAllowed"));
        let srp_salt = extract_bytes_field(rec, "srpSalt")
            .or_else(|| extract_bytes_field(&metadata, "srpSalt"))
            .or_else(|| extract_bytes_field(&metadata, "salt"));
        let pbkdf2_rounds = parse_u32_field(rec.get("pbkdf2Iterations"))
            .or_else(|| parse_u32_field(metadata.get("pbkdf2Iterations")))
            .or_else(|| parse_u32_field(metadata.get("rounds")));
        let club_cert_der = extract_bytes_field(rec, "escrowCertificate")
            .or_else(|| extract_bytes_field(rec, "cert"));

        out.push(EscrowRecordSummary {
            record_id,
            label,
            bottle_id,
            remaining_attempts,
            silent_attempt_allowed,
            srp_salt,
            pbkdf2_rounds,
            club_cert_der,
            metadata,
        });
    }
    Ok(out)
}

fn decode_record_metadata(val: Option<&plist::Value>) -> plist::Dictionary {
    match val {
        Some(plist::Value::Dictionary(d)) => d.clone(),
        Some(plist::Value::Data(bytes)) => plist::from_bytes::<plist::Value>(bytes)
            .ok()
            .and_then(|v| v.into_dictionary())
            .unwrap_or_default(),
        Some(plist::Value::String(s)) => {
            let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            decode_b64_tolerant(&compact)
                .and_then(|bytes| plist::from_bytes::<plist::Value>(&bytes).ok())
                .and_then(|v| v.into_dictionary())
                .unwrap_or_default()
        }
        _ => plist::Dictionary::new(),
    }
}

fn parse_u32_field(val: Option<&plist::Value>) -> Option<u32> {
    match val? {
        plist::Value::Integer(i) => i.as_unsigned().and_then(|n| u32::try_from(n).ok()),
        plist::Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn parse_bool_field(val: Option<&plist::Value>) -> bool {
    match val {
        Some(plist::Value::Boolean(b)) => *b,
        Some(plist::Value::Integer(i)) => i.as_signed().unwrap_or(0) != 0,
        Some(plist::Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        }
        _ => false,
    }
}

/// Parse an `SRP_INIT` plist response (`EscrowSRPResponse`) and unpack its
/// binary KeyVault `respBlob` (`header_len = 24`, 3 sections: `[token, salt, B]`).
pub fn parse_srp_init_response(dict: &plist::Dictionary) -> Result<SrpInitResponse> {
    check_escrow_status(dict)?;
    let resp_blob = extract_bytes_field(dict, "respBlob")
        .ok_or_else(|| IMessageError::Escrow("SRP_INIT response missing respBlob".into()))?;
    let (header, sections) =
        unpack_keyvault_message(&resp_blob, SRP_INIT_RESP_HEADER_LEN, SRP_INIT_RESP_SECTIONS)?;
    let dsid = dict.get("dsid").and_then(|v| {
        v.as_string()
            .map(str::to_owned)
            .or_else(|| v.as_unsigned_integer().map(|n| n.to_string()))
            .or_else(|| v.as_signed_integer().map(|n| n.to_string()))
    });
    let club_type_id = parse_i64_field(dict.get("clubTypeID"));
    let iterations = parse_u32_field(dict.get("iterations"));
    let proto = dict
        .get("proto")
        .and_then(|v| v.as_string())
        .map(str::to_owned);
    let bypass_token = dict
        .get("phoneNumberToken")
        .and_then(|v| v.as_string())
        .map(str::to_owned);

    Ok(SrpInitResponse {
        dsid,
        club_type_id,
        iterations,
        proto,
        bypass_token,
        resp_blob,
        header,
        exchange_token: sections[0].clone(),
        srp_salt: sections[1].clone(),
        srp_b: sections[2].clone(),
        raw: dict.clone(),
    })
}

/// Parse a `RECOVER` plist response (`EscrowRecoveryResponse`) and unpack its
/// binary KeyVault `respBlob` (`header_len = 40` for `clubTypeID == Some(1)`,
/// else `24`, 3 sections: `[M2, iv, ciphertext]`).
pub fn parse_recover_response(
    dict: &plist::Dictionary,
    club_type_id: Option<i64>,
) -> Result<RecoverResponse> {
    check_escrow_status(dict)?;
    let resp_blob = extract_bytes_field(dict, "respBlob")
        .ok_or_else(|| IMessageError::Escrow("RECOVER response missing respBlob".into()))?;
    let primary_header_len = if club_type_id == Some(1) {
        RECOVER_RESP_HEADER_LEN_V2
    } else {
        RECOVER_RESP_HEADER_LEN_V0
    };
    let alt_header_len = if primary_header_len == RECOVER_RESP_HEADER_LEN_V2 {
        RECOVER_RESP_HEADER_LEN_V0
    } else {
        RECOVER_RESP_HEADER_LEN_V2
    };
    let (header, sections) =
        unpack_keyvault_message(&resp_blob, primary_header_len, RECOVER_RESP_SECTIONS)
            .or_else(|_| unpack_keyvault_message(&resp_blob, alt_header_len, RECOVER_RESP_SECTIONS))?;
    let record_version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let remaining_attempts = parse_u32_field(dict.get("remainingAttempts"));
    let metadata = decode_record_metadata(dict.get("metadata"));

    Ok(RecoverResponse {
        resp_blob,
        header,
        record_version,
        srp_m2: sections[0].clone(),
        iv: sections[1].clone(),
        ciphertext: sections[2].clone(),
        remaining_attempts,
        metadata,
        raw: dict.clone(),
    })
}

/// Parse an `ENROLL` plist response.
pub fn parse_enroll_response(dict: &plist::Dictionary) -> Result<EnrollResponse> {
    check_escrow_status(dict)?;
    let record_id = dict
        .get("recordId")
        .or_else(|| dict.get("recordID"))
        .and_then(|v| v.as_string())
        .map(str::to_owned);
    let status = dict
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(0);
    Ok(EnrollResponse {
        record_id,
        status,
        raw: dict.clone(),
    })
}

fn extract_bytes_field(dict: &plist::Dictionary, key: &str) -> Option<Vec<u8>> {
    let val = dict.get(key)?;
    if let Some(d) = val.as_data() {
        return Some(d.to_vec());
    }
    if let Some(s) = val.as_string() {
        let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        return decode_b64_tolerant(&compact);
    }
    None
}

fn decode_b64_tolerant(compact: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(compact.as_bytes()))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_apple_escrow_proxy_urls() {
        assert!(validate_apple_escrow_url("https://p42-escrowproxy.icloud.com").is_ok());
        assert!(validate_apple_escrow_url("https://escrowproxy.apple.com").is_ok());
        assert!(validate_apple_escrow_url("http://p42-escrowproxy.icloud.com").is_err());
        assert!(validate_apple_escrow_url("https://evil.example.com").is_err());
        assert!(validate_apple_escrow_url("https://icloud.com.evil.com").is_err());
    }

    #[test]
    fn srp_init_and_recover_plist_and_keyvault_roundtrip() {
        let txn = "11111111-2222-4333-8444-555555555555";
        let label = "com.apple.icdp.record.SHA256:abc123";
        let pub_a = vec![0xAAu8; 256];

        // 1. SRP_INIT request encodes `blob` as base64 String, command = "SRP_INIT".
        let req = build_srp_init_plist(label, &pub_a, txn);
        assert_eq!(
            req.get("command").and_then(|v| v.as_string()),
            Some("SRP_INIT")
        );
        assert_eq!(req.get("label").and_then(|v| v.as_string()), Some(label));
        assert_eq!(
            req.get("transactionUUID").and_then(|v| v.as_string()),
            Some(txn)
        );
        assert_eq!(
            req.get("version").and_then(|v| v.as_signed_integer()),
            Some(1)
        );
        let blob_str = req
            .get("blob")
            .and_then(|v| v.as_string())
            .expect("SRP_INIT blob must be base64 string");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(blob_str)
                .unwrap(),
            pub_a
        );

        // 2. SRP_INIT response unpacks 24-byte header + [exchange_token, salt, B].
        let mut init_hdr = vec![0u8; SRP_INIT_RESP_HEADER_LEN];
        init_hdr[0..4].copy_from_slice(&164u32.to_be_bytes());
        init_hdr[4..8].copy_from_slice(&0u32.to_be_bytes());
        init_hdr[8..24].copy_from_slice(&[0x77u8; 16]);
        let token = vec![0x11u8; 16];
        let salt = vec![0x22u8; 16];
        let server_b = vec![0x33u8; 256];
        let init_resp_blob = pack_keyvault_message(
            &init_hdr,
            &[
                KeyVaultSection::new(token.clone()),
                KeyVaultSection::new(salt.clone()),
                KeyVaultSection::new(server_b.clone()),
            ],
        )
        .unwrap();

        let mut init_resp = plist::Dictionary::new();
        init_resp.insert("status".into(), plist::Value::Integer(0.into()));
        init_resp.insert("dsid".into(), plist::Value::String("987654321".into()));
        init_resp.insert("clubTypeID".into(), plist::Value::Integer(1.into()));
        init_resp.insert(
            "respBlob".into(),
            plist::Value::String(
                base64::engine::general_purpose::STANDARD.encode(&init_resp_blob),
            ),
        );
        let parsed_init = parse_srp_init_response(&init_resp).unwrap();
        assert_eq!(parsed_init.dsid.as_deref(), Some("987654321"));
        assert_eq!(parsed_init.club_type_id, Some(1));
        assert_eq!(parsed_init.exchange_token, token);
        assert_eq!(parsed_init.srp_salt, salt);
        assert_eq!(parsed_init.srp_b, server_b);

        // 3. RECOVER request BlobA5 rewrites magic=165, version=2 (clubTypeID=1), keeps nonce.
        let m1 = vec![0x44u8; 32];
        let rec_blob = build_recover_blob(
            &parsed_init.header,
            parsed_init.club_type_id,
            &parsed_init.exchange_token,
            &m1,
        )
        .unwrap();
        let (rec_req_hdr, rec_req_secs) = unpack_keyvault_message(&rec_blob, 24, 2).unwrap();
        assert_eq!(&rec_req_hdr[0..4], &165u32.to_be_bytes());
        assert_eq!(&rec_req_hdr[4..8], &2u32.to_be_bytes());
        assert_eq!(&rec_req_hdr[8..24], &[0x77u8; 16]);
        assert_eq!(rec_req_secs[0], token);
        assert_eq!(rec_req_secs[1], m1);

        let rec_plist = build_recover_plist(label, &rec_blob, txn);
        assert_eq!(
            rec_plist.get("command").and_then(|v| v.as_string()),
            Some("RECOVER")
        );
        assert!(rec_plist.get("blob").and_then(|v| v.as_string()).is_some());

        // 4. RECOVER response unpacks 40-byte header for clubTypeID=1 + [M2, iv, ct].
        let mut rec_resp_hdr = vec![0u8; RECOVER_RESP_HEADER_LEN_V2];
        rec_resp_hdr[0..4].copy_from_slice(&166u32.to_be_bytes());
        rec_resp_hdr[4..8].copy_from_slice(&2u32.to_be_bytes());
        let m2 = vec![0x55u8; 32];
        let iv = vec![0x66u8; 16];
        let ct = vec![0x88u8; 64];
        let rec_resp_blob = pack_keyvault_message(
            &rec_resp_hdr,
            &[
                KeyVaultSection::new(m2.clone()),
                KeyVaultSection::new(iv.clone()),
                KeyVaultSection::new(ct.clone()),
            ],
        )
        .unwrap();
        let mut rec_resp = plist::Dictionary::new();
        rec_resp.insert("status".into(), plist::Value::Integer(0.into()));
        rec_resp.insert(
            "respBlob".into(),
            plist::Value::String(
                base64::engine::general_purpose::STANDARD.encode(&rec_resp_blob),
            ),
        );
        let parsed_rec = parse_recover_response(&rec_resp, Some(1)).unwrap();
        assert_eq!(parsed_rec.record_version, 2);
        assert_eq!(parsed_rec.srp_m2, m2);
        assert_eq!(parsed_rec.iv, iv);
        assert_eq!(parsed_rec.ciphertext, ct);

        // 5. Non-zero error code fails closed.
        let mut err_resp = plist::Dictionary::new();
        err_resp.insert("status".into(), plist::Value::Integer(1.into()));
        err_resp.insert("errorCode".into(), plist::Value::Integer((-1001i64).into()));
        err_resp.insert(
            "errorMessage".into(),
            plist::Value::String("invalid SRP proof".into()),
        );
        assert!(parse_recover_response(&err_resp, Some(1)).is_err());
    }

    #[test]
    fn auth_headers_match_mobileme_and_basic_pet_sbd_wire_format() {
        let headers = EscrowRequestHeaders {
            machine_id: "MID==".into(),
            one_time_password: "OTP==".into(),
            routing_info: "17106176".into(),
            local_user_uuid: "LUUID".into(),
            device_id: "DEV-UUID".into(),
            client_info: "<Mac16,5> <Mac OS X;15.0;24A335> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                .into(),
            client_time: "2026-12-24T00:00:00Z".into(),
            timezone: "UTC".into(),
            locale: "en_US".into(),
            serial_number: None,
        };

        // 1. MobileMeAuthToken mode -> X-MobileMe-AuthToken base64(dsid:mme_token)
        let mme_client =
            EscrowProxyClient::new("https://p42-escrowproxy.icloud.com", "123456789", "mme-tok")
                .unwrap();
        assert_eq!(mme_client.auth_mode(), EscrowAuthMode::MobileMeAuthToken);
        let mme_hdrs = mme_client.build_request_headers(&headers);
        let find = |list: &[(&str, String)], key: &str| -> Option<String> {
            list.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
        };
        let expected_mme = format!(
            "X-MobileMe-AuthToken {}",
            base64::engine::general_purpose::STANDARD.encode("123456789:mme-tok")
        );
        assert_eq!(find(&mme_hdrs, "Authorization"), Some(expected_mme));
        assert_eq!(find(&mme_hdrs, "User-Agent"), Some(ESCROW_USER_AGENT.to_string()));
        assert_eq!(find(&mme_hdrs, "x-apple-i-device-type"), Some("1".to_string()));
        assert_eq!(
            find(&mme_hdrs, "X-MMe-Client-Info"),
            Some("<Mac16,5> <Mac OS X;15.0;24A335> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".into())
        );

        // 2. BasicPet mode -> Basic base64(email:pet), sbd User-Agent & sbd X-MMe-Client-Info
        let pet_client = EscrowProxyClient::new_with_pet(
            "https://p42-escrowproxy.icloud.com",
            "mailto:user@icloud.com",
            "PET-SECRET-123",
        )
        .unwrap();
        assert_eq!(pet_client.auth_mode(), EscrowAuthMode::BasicPet);
        assert_eq!(pet_client.principal(), "user@icloud.com");
        let pet_hdrs = pet_client.build_request_headers(&headers);
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("user@icloud.com:PET-SECRET-123")
        );
        assert_eq!(find(&pet_hdrs, "Authorization"), Some(expected_basic));
        assert_eq!(find(&pet_hdrs, "User-Agent"), Some(ESCROW_USER_AGENT.to_string()));
        assert_eq!(find(&pet_hdrs, "x-apple-i-device-type"), Some("1".to_string()));
        assert_eq!(
            find(&pet_hdrs, "X-MMe-Client-Info"),
            Some("<Mac16,5> <Mac OS X;15.0;24A335> <com.apple.AuthKit/1 (com.apple.sbd/638.100.48)>".into())
        );

        // 3. Reject empty email / empty PET cleanly
        assert!(EscrowProxyClient::new_with_pet("https://p42-escrowproxy.icloud.com", "", "pet").is_err());
        assert!(EscrowProxyClient::new_with_pet("https://p42-escrowproxy.icloud.com", "user@icloud.com", "   ").is_err());

        // 4. Error classifier detects HTTP 401 / -3001 auth failure, not wrong-passcode -1001
        let auth_err = IMessageError::Escrow(
            "escrow POST /escrowproxy/api/srp_init HTTP 401 (status=1, errorCode=-3001): Authentication failed".into(),
        );
        let wrong_pw = IMessageError::Escrow(
            "escrow POST /escrowproxy/api/recover HTTP 400 (status=1, errorCode=-1001, remainingAttempts=9): invalid SRP proof".into(),
        );
        assert!(is_escrow_auth_failure(&auth_err));
        assert!(!is_escrow_auth_failure(&wrong_pw));
    }
}
