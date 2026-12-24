//! HTTP plist client for Apple's sharded SecureBackup `escrowProxyUrl`.
//!
//! Speaks Apple's XML plist escrow proxy protocol (`GETRECORDS`,
//! `STARTRECOVERY`, `RECOVER`, `ENROLL`) using `Basic base64(dsid:PET)`
//! authentication, Anisette device headers, and a TLS agent with HTTP
//! redirects disabled (`redirects(0)`).

use crate::error::{IMessageError, Result};
use base64::Engine as _;
use zeroize::ZeroizeOnDrop;

/// Default SecureBackup record label for Protected Cloud Storage / iCloud Keychain.
/// Default SecureBackup Escrow record label for `GETRECORDS` (matching Apple's
/// `EscrowAccountInfoRequest`, which returns all iCDP / Octagon device records).
pub const DEFAULT_PCS_ESCROW_LABEL: &str = "com.apple.securebackup.record";
/// Protocol version word sent in Escrow Proxy plist requests.
pub const ESCROW_PROTOCOL_VERSION: i64 = 1;

const ESCROW_USER_AGENT: &str = "EscrowSecurityAlert/1.0 CFNetwork/1408.0.4 Darwin/22.5.0";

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

/// Server challenge returned by `STARTRECOVERY`.
#[derive(Clone, Debug)]
pub struct StartRecoveryResponse {
    pub srp_salt: Vec<u8>,
    pub srp_b: Vec<u8>,
    pub session_id: Option<String>,
    pub pbkdf2_rounds: Option<u32>,
    pub remaining_attempts: Option<u32>,
    pub raw: plist::Dictionary,
}

/// Server proof and encrypted recovery payload returned by `RECOVER`.
#[derive(Clone, Debug)]
pub struct RecoverResponse {
    pub srp_m2: Vec<u8>,
    pub recovery_blob: Vec<u8>,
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
    dsid: String,
    pet_token: String,
    #[zeroize(skip)]
    agent: ureq::Agent,
}

impl std::fmt::Debug for EscrowProxyClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EscrowProxyClient")
            .field("base_url", &self.base_url)
            .field("dsid", &self.dsid)
            .field("pet_token", &"<redacted>")
            .finish()
    }
}

impl EscrowProxyClient {
    /// Create a new Escrow Proxy client targeting an Apple-hosted
    /// `escrowProxyUrl` (for example `https://pXX-escrowproxy.icloud.com`).
    ///
    /// Enforces HTTPS on an Apple domain (`*.icloud.com` or `*.apple.com`) and
    /// disables HTTP redirects (`redirects(0)`) to prevent credential leakage.
    pub fn new(escrow_proxy_url: &str, dsid: &str, pet_token: &str) -> Result<Self> {
        let trimmed = escrow_proxy_url.trim().trim_end_matches('/');
        validate_apple_escrow_url(trimmed)?;
        Ok(Self {
            base_url: trimmed.to_string(),
            dsid: dsid.to_string(),
            pet_token: pet_token.to_string(),
            agent: crate::tls::apple_no_redirect_agent(),
        })
    }

    /// Return the validated sharded Escrow Proxy base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Return the account DSID bound to this client.
    pub fn dsid(&self) -> &str {
        &self.dsid
    }

    /// Fetch available escrow records via `GETRECORDS`.
    pub fn get_records(
        &self,
        headers: &EscrowRequestHeaders,
        label: &str,
    ) -> Result<Vec<EscrowRecordSummary>> {
        let req = build_get_records_plist(label);
        let resp = self.post_plist("/escrowproxy/api/get_records", headers, &req)?;
        parse_get_records_response(&resp)
    }

    /// Start an Escrow SRP-4096 recovery exchange via `STARTRECOVERY`.
    pub fn start_recovery(
        &self,
        headers: &EscrowRequestHeaders,
        record_id: &str,
        label: &str,
        srp_public_a: &[u8],
    ) -> Result<StartRecoveryResponse> {
        let req = build_start_recovery_plist(record_id, label, srp_public_a);
        let resp = self.post_plist("/escrowproxy/api/start_recovery", headers, &req)?;
        parse_start_recovery_response(&resp)
    }

    /// Submit the SRP client evidence `M1` via `RECOVER` and receive `(M2, recoveryBlob)`.
    pub fn recover(
        &self,
        headers: &EscrowRequestHeaders,
        record_id: &str,
        label: &str,
        srp_client_m1: &[u8],
        session_id: Option<&str>,
    ) -> Result<RecoverResponse> {
        let req = build_recover_plist(record_id, label, srp_client_m1, session_id);
        let resp = self.post_plist("/escrowproxy/api/recover", headers, &req)?;
        parse_recover_response(&resp)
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

        let auth_raw = format!("{}:{}", self.dsid, self.pet_token);
        let auth_header = format!(
            "X-MobileMe-AuthToken {}",
            base64::engine::general_purpose::STANDARD.encode(auth_raw.as_bytes())
        );

        let mut req = self
            .agent
            .post(&url)
            .set("Authorization", &auth_header)
            .set("Content-Type", "application/x-apple-plist")
            .set("Accept", "application/x-apple-plist")
            .set("User-Agent", ESCROW_USER_AGENT);
        for (name, value) in headers.to_http_headers() {
            req = req.set(name, &value);
        }

        let response = req.send_bytes(&xml_body).map_err(|e| {
            IMessageError::Network(format!("escrow POST {path} failed: {e}"))
        })?;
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

/// Build the XML plist request dictionary for `GETRECORDS`.
pub fn build_get_records_plist(label: &str) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("command".into(), plist::Value::String("GETRECORDS".into()));
    d.insert("label".into(), plist::Value::String(label.into()));
    d.insert(
        "version".into(),
        plist::Value::Integer(ESCROW_PROTOCOL_VERSION.into()),
    );
    d
}

/// Build the XML plist request dictionary for `STARTRECOVERY`.
pub fn build_start_recovery_plist(
    record_id: &str,
    label: &str,
    srp_public_a: &[u8],
) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert(
        "command".into(),
        plist::Value::String("STARTRECOVERY".into()),
    );
    d.insert("recordId".into(), plist::Value::String(record_id.into()));
    d.insert("label".into(), plist::Value::String(label.into()));
    d.insert(
        "srpInit".into(),
        plist::Value::Data(srp_public_a.to_vec()),
    );
    d.insert(
        "version".into(),
        plist::Value::Integer(ESCROW_PROTOCOL_VERSION.into()),
    );
    d
}

/// Build the XML plist request dictionary for `RECOVER`.
pub fn build_recover_plist(
    record_id: &str,
    label: &str,
    srp_client_m1: &[u8],
    session_id: Option<&str>,
) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("command".into(), plist::Value::String("RECOVER".into()));
    d.insert("recordId".into(), plist::Value::String(record_id.into()));
    d.insert("label".into(), plist::Value::String(label.into()));
    d.insert(
        "srpProof".into(),
        plist::Value::Data(srp_client_m1.to_vec()),
    );
    if let Some(sid) = session_id {
        d.insert("sessionId".into(), plist::Value::String(sid.into()));
    }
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
    let status = dict
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(0);
    let err_code = dict
        .get("errorCode")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(0);
    if status != 0 || err_code != 0 {
        let msg = dict
            .get("errorMessage")
            .or_else(|| dict.get("message"))
            .and_then(|v| v.as_string())
            .unwrap_or("unknown escrow error");
        return Err(IMessageError::Escrow(format!(
            "escrow proxy error (status={status}, errorCode={err_code}): {msg}"
        )));
    }
    Ok(())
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
        let metadata = decode_record_metadata(rec.get("metadata"));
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
            base64::engine::general_purpose::STANDARD
                .decode(compact.as_bytes())
                .ok()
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

/// Parse a `STARTRECOVERY` plist response.
pub fn parse_start_recovery_response(dict: &plist::Dictionary) -> Result<StartRecoveryResponse> {
    check_escrow_status(dict)?;
    let srp_salt = extract_bytes_field(dict, "srpSalt")
        .or_else(|| extract_bytes_field(dict, "salt"))
        .ok_or_else(|| IMessageError::Escrow("STARTRECOVERY response missing srpSalt".into()))?;
    let srp_b = extract_bytes_field(dict, "srpB")
        .or_else(|| extract_bytes_field(dict, "B"))
        .ok_or_else(|| IMessageError::Escrow("STARTRECOVERY response missing srpB".into()))?;
    let session_id = dict
        .get("sessionId")
        .or_else(|| dict.get("sessionID"))
        .and_then(|v| v.as_string())
        .map(str::to_owned);
    let pbkdf2_rounds = dict
        .get("pbkdf2Iterations")
        .or_else(|| dict.get("rounds"))
        .and_then(|v| v.as_unsigned_integer())
        .and_then(|n| u32::try_from(n).ok());
    let remaining_attempts = dict
        .get("remainingAttempts")
        .and_then(|v| v.as_unsigned_integer())
        .and_then(|n| u32::try_from(n).ok());

    Ok(StartRecoveryResponse {
        srp_salt,
        srp_b,
        session_id,
        pbkdf2_rounds,
        remaining_attempts,
        raw: dict.clone(),
    })
}

/// Parse a `RECOVER` plist response.
pub fn parse_recover_response(dict: &plist::Dictionary) -> Result<RecoverResponse> {
    check_escrow_status(dict)?;
    let srp_m2 = extract_bytes_field(dict, "srpM2")
        .or_else(|| extract_bytes_field(dict, "M2"))
        .ok_or_else(|| IMessageError::Escrow("RECOVER response missing srpM2".into()))?;
    let recovery_blob = extract_bytes_field(dict, "recoveryBlob")
        .or_else(|| extract_bytes_field(dict, "blob"))
        .ok_or_else(|| IMessageError::Escrow("RECOVER response missing recoveryBlob".into()))?;
    let remaining_attempts = dict
        .get("remainingAttempts")
        .and_then(|v| v.as_unsigned_integer())
        .and_then(|n| u32::try_from(n).ok());
    let metadata = dict
        .get("metadata")
        .and_then(|v| v.as_dictionary())
        .cloned()
        .unwrap_or_default();

    Ok(RecoverResponse {
        srp_m2,
        recovery_blob,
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
        return base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .ok();
    }
    None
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
    fn plist_builders_and_response_parsers_roundtrip() {
        let req = build_start_recovery_plist("REC-1", DEFAULT_PCS_ESCROW_LABEL, &[0xAA; 512]);
        assert_eq!(
            req.get("command").and_then(|v| v.as_string()),
            Some("STARTRECOVERY")
        );
        assert_eq!(req.get("recordId").and_then(|v| v.as_string()), Some("REC-1"));

        let mut start_resp = plist::Dictionary::new();
        start_resp.insert("status".into(), plist::Value::Integer(0.into()));
        start_resp.insert("srpSalt".into(), plist::Value::Data(vec![1u8; 32]));
        start_resp.insert("srpB".into(), plist::Value::Data(vec![2u8; 512]));
        start_resp.insert("sessionId".into(), plist::Value::String("sess-99".into()));
        start_resp.insert("pbkdf2Iterations".into(), plist::Value::Integer(20000.into()));
        let parsed = parse_start_recovery_response(&start_resp).unwrap();
        assert_eq!(parsed.srp_salt.len(), 32);
        assert_eq!(parsed.srp_b.len(), 512);
        assert_eq!(parsed.session_id.as_deref(), Some("sess-99"));
        assert_eq!(parsed.pbkdf2_rounds, Some(20000));

        // Non-zero error code fails closed.
        let mut err_resp = plist::Dictionary::new();
        err_resp.insert("status".into(), plist::Value::Integer(1.into()));
        err_resp.insert("errorCode".into(), plist::Value::Integer((-1001i64).into()));
        err_resp.insert(
            "errorMessage".into(),
            plist::Value::String("invalid SRP proof".into()),
        );
        assert!(parse_recover_response(&err_resp).is_err());
    }
}
