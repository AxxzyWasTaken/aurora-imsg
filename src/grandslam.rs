//! Apple GrandSlam (`GsService2`) SRP-6a login, trusted-device 2FA, and
//! per-service token exchange (`AppleIDAuthSupport`).
//!
//! All HTTP calls target `https://gsa.apple.com` pinned exclusively to Apple's
//! private Root CA (`crate::tls::apple_root_only_agent`, redirects disabled),
//! enforce bounded response reads, handle gzip-compressed responses, and
//! zeroize session secrets on drop.

use crate::anisette::{AnisetteData, AnisetteProvider};
use crate::error::{IMessageError, Result};
use crate::srp::{hmac_sha256, SrpClient};
use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use aes_gcm::{
    aead::{consts::U16, Aead, KeyInit, Payload},
    AesGcm, Nonce,
};
use base64::Engine as _;
use flate2::read::GzDecoder;
use std::collections::HashMap;
use std::io::Read;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Production GrandSlam SRP and app-tokens endpoint.
pub const GSA_URL: &str = "https://gsa.apple.com/grandslam/GsService2";

/// Trusted-device 2FA push trigger endpoint.
pub const GSA_TRUSTED_DEVICE_URL: &str = "https://gsa.apple.com/auth/verify/trusteddevice";

/// Trusted-device 6-digit security code validation endpoint.
pub const GSA_VALIDATE_2FA_URL: &str = "https://gsa.apple.com/grandslam/GsService2/validate";

/// Maximum compressed or decompressed GSA HTTP response size (4 MiB).
const MAX_GSA_BODY_BYTES: usize = 4 * 1024 * 1024;

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes256Gcm16 = AesGcm<aes::Aes256, U16>;

/// Authenticated GrandSlam session produced by [`GrandSlamClient::login`].
///
/// Secret fields are scrubbed on drop.
#[derive(Clone)]
pub struct LoginSession {
    pub dsid: String,
    pub adsid: String,
    pub idms_token: String,
    pub pet_token: String,
    pub session_key: Vec<u8>,
    pub cookie: String,
    pub service_tokens: HashMap<String, Vec<u8>>,
    pub needs_2fa: bool,
    pub identity_token: String,
}

impl Zeroize for LoginSession {
    fn zeroize(&mut self) {
        self.dsid.zeroize();
        self.adsid.zeroize();
        self.idms_token.zeroize();
        self.pet_token.zeroize();
        self.session_key.zeroize();
        self.cookie.zeroize();
        for token in self.service_tokens.values_mut() {
            token.zeroize();
        }
        self.service_tokens.clear();
        self.needs_2fa = false;
        self.identity_token.zeroize();
    }
}

impl Drop for LoginSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for LoginSession {}

impl std::fmt::Debug for LoginSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginSession")
            .field("dsid", &self.dsid)
            .field("adsid", &self.adsid)
            .field("needs_2fa", &self.needs_2fa)
            .field("service_tokens_count", &self.service_tokens.len())
            .field("idms_token", &"<redacted>")
            .field("pet_token", &"<redacted>")
            .field("session_key", &"<redacted>")
            .field("cookie", &"<redacted>")
            .field("identity_token", &"<redacted>")
            .finish()
    }
}

/// Blocking GrandSlam (`GsService2`) HTTP client.
pub struct GrandSlamClient {
    agent: ureq::Agent,
    gsa_url: String,
}

impl GrandSlamClient {
    /// Create a GrandSlam client pinned exclusively to Apple's Root CA with
    /// HTTP redirects disabled.
    pub fn new() -> Self {
        Self {
            agent: crate::tls::apple_root_only_agent(),
            gsa_url: GSA_URL.to_string(),
        }
    }

    /// Perform the two-step GrandSlam SRP-6a authentication (`o="init"` then
    /// `o="complete"`), verify `M2`, decrypt `spd`, and return a [`LoginSession`].
    ///
    /// When the account requires trusted-device 2FA, returns a session with
    /// `needs_2fa == true`; callers should invoke [`Self::trigger_2fa`],
    /// [`Self::submit_2fa`], and then call [`Self::login`] again.
    pub fn login(
        &self,
        email: &str,
        password: &str,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<LoginSession> {
        let mut srp = SrpClient::new();

        // Step 1: o = "init"
        let ani_init = anisette.get_data()?;
        let mut init_req = plist::Dictionary::new();
        init_req.insert("o".into(), plist::Value::String("init".into()));
        init_req.insert("u".into(), plist::Value::String(email.to_string()));
        init_req.insert(
            "ps".into(),
            plist::Value::Array(vec![
                plist::Value::String("s2k".into()),
                plist::Value::String("s2k_fo".into()),
            ]),
        );
        init_req.insert(
            "A2k".into(),
            plist::Value::Data(srp.public_key_bytes().to_vec()),
        );
        init_req.insert(
            "cpd".into(),
            plist::Value::Dictionary(build_cpd(&ani_init)),
        );

        let (init_resp, _) = self.post_gsa(&ani_init, init_req, "init")?;
        let sp = init_resp
            .get("sp")
            .and_then(|v| v.as_string())
            .ok_or_else(|| IMessageError::Auth("GSA init response missing 'sp'".into()))?
            .to_string();
        let salt = init_resp
            .get("s")
            .and_then(|v| v.as_data())
            .ok_or_else(|| IMessageError::Auth("GSA init response missing 's' (salt)".into()))?;
        let iterations_i64 = init_resp
            .get("i")
            .and_then(|v| v.as_signed_integer())
            .ok_or_else(|| {
                IMessageError::Auth("GSA init response missing 'i' (iterations)".into())
            })?;
        let iterations = u32::try_from(iterations_i64).map_err(|_| {
            IMessageError::Auth(format!("GSA init returned out-of-range iterations {iterations_i64}"))
        })?;
        let server_b = init_resp
            .get("B")
            .and_then(|v| v.as_data())
            .ok_or_else(|| IMessageError::Auth("GSA init response missing 'B'".into()))?;
        let init_cookie = init_resp
            .get("c")
            .and_then(|v| v.as_string())
            .ok_or_else(|| IMessageError::Auth("GSA init response missing 'c' (cookie)".into()))?
            .to_string();

        // Step 2: derive proof M1 & shared key K, then POST o = "complete"
        let proof = srp.process_challenge(email, password, salt, iterations, server_b, &sp)?;

        let ani_complete = anisette.get_data()?;
        let mut comp_req = plist::Dictionary::new();
        comp_req.insert("o".into(), plist::Value::String("complete".into()));
        comp_req.insert("u".into(), plist::Value::String(email.to_string()));
        comp_req.insert("c".into(), plist::Value::String(init_cookie.clone()));
        comp_req.insert("M1".into(), plist::Value::Data(proof.m1.to_vec()));
        comp_req.insert(
            "cpd".into(),
            plist::Value::Dictionary(build_cpd(&ani_complete)),
        );

        let (comp_resp, pe_header) = self.post_gsa(&ani_complete, comp_req, "complete")?;

        // Verify server proof M2 before touching any decrypted payload.
        let server_m2 = comp_resp
            .get("M2")
            .and_then(|v| v.as_data())
            .ok_or_else(|| IMessageError::Auth("GSA complete response missing 'M2'".into()))?;
        srp.verify_server_proof(server_m2)?;

        // Check secondary auth requirement in Status.au.
        let auth_action = comp_resp
            .get("Status")
            .and_then(|v| v.as_dictionary())
            .and_then(|s| s.get("au"))
            .and_then(|v| v.as_string());
        let needs_2fa = matches!(
            auth_action,
            Some("trustedDeviceSecondaryAuth") | Some("secondaryAuth")
        );

        // Decrypt spd (AES-256-CBC with HMAC-derived key & IV).
        let enc_spd = comp_resp
            .get("spd")
            .and_then(|v| v.as_data())
            .ok_or_else(|| IMessageError::Auth("GSA complete response missing 'spd'".into()))?;
        let spd = decrypt_spd(&proof.session_key, enc_spd)?;

        let adsid = spd
            .get("adsid")
            .and_then(|v| v.as_string())
            .unwrap_or_default()
            .to_string();
        let dsid = spd
            .get("DsPrsId")
            .and_then(|v| {
                v.as_string()
                    .map(str::to_string)
                    .or_else(|| v.as_signed_integer().map(|n| n.to_string()))
            })
            .unwrap_or_default();
        let idms_token = spd
            .get("GsIdmsToken")
            .and_then(|v| v.as_string())
            .unwrap_or_default()
            .to_string();
        let session_key = spd
            .get("sk")
            .and_then(|v| v.as_data())
            .map(|b| b.to_vec())
            .unwrap_or_default();
        let cookie = spd
            .get("c")
            .and_then(|v| v.as_string())
            .map(str::to_string)
            .unwrap_or(init_cookie);

        let service_tokens = extract_token_map(&spd);

        // Prefer X-Apple-PE-Token HTTP header over spd["t"]["com.apple.gs.idms.pet"].
        let pet_token = pe_header
            .as_deref()
            .and_then(decode_pe_token_header)
            .or_else(|| {
                service_tokens
                    .get("com.apple.gs.idms.pet")
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(str::to_string)
            })
            .unwrap_or_default();

        let identity_token = if !adsid.is_empty() && !idms_token.is_empty() {
            base64::engine::general_purpose::STANDARD
                .encode(format!("{adsid}:{idms_token}").as_bytes())
        } else {
            String::new()
        };

        Ok(LoginSession {
            dsid,
            adsid,
            idms_token,
            pet_token,
            session_key,
            cookie,
            service_tokens,
            needs_2fa,
            identity_token,
        })
    }

    /// Trigger the Apple trusted-device 2FA push notification.
    ///
    /// Note: Apple's `/auth/verify/trusteddevice` commonly responds with HTTP
    /// 401 even when the push notification is sent successfully; HTTP 401 is
    /// therefore treated as an expected outcome.
    pub fn trigger_2fa(
        &self,
        session: &LoginSession,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<()> {
        if session.identity_token.is_empty() {
            return Err(IMessageError::Auth(
                "cannot trigger 2FA: missing X-Apple-Identity-Token".into(),
            ));
        }
        let ani = anisette.get_data()?;
        let req = apply_gsa_2fa_headers(self.agent.get(GSA_TRUSTED_DEVICE_URL), &ani)
            .set("X-Apple-Identity-Token", &session.identity_token);
        match req.call() {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(401, _)) => Ok(()),
            Err(ureq::Error::Status(code, resp)) => {
                let detail = read_response_bytes(resp)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                Err(IMessageError::Auth(format!(
                    "trigger 2FA failed with HTTP {code}: {}",
                    detail.trim()
                )))
            }
            Err(ureq::Error::Transport(e)) => {
                Err(IMessageError::Network(format!("trigger 2FA transport: {e}")))
            }
        }
    }

    /// Submit the 6-digit trusted-device 2FA verification code to GrandSlam.
    pub fn submit_2fa(
        &self,
        code: &str,
        session: &LoginSession,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<()> {
        let cleaned: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if cleaned.len() != 6 || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IMessageError::TwoFactorRejected(
                "verification code must be 6 digits".into(),
            ));
        }
        if session.identity_token.is_empty() {
            return Err(IMessageError::Auth(
                "cannot submit 2FA: missing X-Apple-Identity-Token".into(),
            ));
        }
        let ani = anisette.get_data()?;
        let req = apply_gsa_2fa_headers(self.agent.get(GSA_VALIDATE_2FA_URL), &ani)
            .set("X-Apple-Identity-Token", &session.identity_token)
            .set("security-code", &cleaned);
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, resp)) => {
                let body = read_response_bytes(resp).unwrap_or_default();
                if let Some((ec, em)) = extract_status_from_plist_bytes(&body) {
                    return Err(IMessageError::TwoFactorRejected(describe_gsa_status(ec, &em)));
                }
                return Err(IMessageError::TwoFactorRejected(format!(
                    "HTTP {code} rejecting 2FA code"
                )));
            }
            Err(ureq::Error::Transport(e)) => {
                return Err(IMessageError::Network(format!("submit 2FA transport: {e}")));
            }
        };
        let body = read_response_bytes(resp)?;
        if let Some((ec, em)) = extract_status_from_plist_bytes(&body) {
            if ec != 0 {
                return Err(IMessageError::TwoFactorRejected(describe_gsa_status(ec, &em)));
            }
        }
        Ok(())
    }

    /// Request per-service GrandSlam tokens (`o = "apptokens"`) and decrypt the
    /// AES-256-GCM `et` response dictionary.
    pub fn fetch_app_tokens(
        &self,
        session: &LoginSession,
        apps: &[&str],
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<HashMap<String, Vec<u8>>> {
        if session.session_key.len() != 32 {
            return Err(IMessageError::Auth(format!(
                "apptokens requires 32-byte session_key, got {}",
                session.session_key.len()
            )));
        }
        if apps.is_empty() {
            return Ok(HashMap::new());
        }

        let mut checksum_input = Vec::new();
        checksum_input.extend_from_slice(b"apptokens");
        checksum_input.extend_from_slice(session.adsid.as_bytes());
        for app in apps {
            checksum_input.extend_from_slice(app.as_bytes());
        }
        let checksum = hmac_sha256(&session.session_key, &checksum_input);

        let ani = anisette.get_data()?;
        let mut req = plist::Dictionary::new();
        req.insert("o".into(), plist::Value::String("apptokens".into()));
        req.insert("u".into(), plist::Value::String(session.adsid.clone()));
        req.insert(
            "app".into(),
            plist::Value::Array(
                apps.iter()
                    .map(|a| plist::Value::String((*a).to_string()))
                    .collect(),
            ),
        );
        req.insert("t".into(), plist::Value::String(session.idms_token.clone()));
        req.insert("c".into(), plist::Value::String(session.cookie.clone()));
        req.insert("checksum".into(), plist::Value::Data(checksum.to_vec()));
        req.insert("cpd".into(), plist::Value::Dictionary(build_cpd(&ani)));

        let (resp_dict, _) = self.post_gsa(&ani, req, "apptokens")?;
        let et = resp_dict
            .get("et")
            .and_then(|v| v.as_data())
            .ok_or_else(|| IMessageError::Auth("GSA apptokens response missing 'et'".into()))?;
        let decrypted = decrypt_et(&session.session_key, et)?;
        Ok(extract_token_map(&decrypted))
    }

    fn post_gsa(
        &self,
        ani: &AnisetteData,
        request_dict: plist::Dictionary,
        stage: &str,
    ) -> Result<(plist::Dictionary, Option<String>)> {
        let mut header = plist::Dictionary::new();
        header.insert("Version".into(), plist::Value::String("1.0.1".into()));

        let mut root = plist::Dictionary::new();
        root.insert("Header".into(), plist::Value::Dictionary(header));
        root.insert("Request".into(), plist::Value::Dictionary(request_dict));

        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &plist::Value::Dictionary(root))
            .map_err(|e| IMessageError::Plist(format!("encode GSA {stage} request plist: {e}")))?;

        let req = apply_gsa_headers(self.agent.post(&self.gsa_url), ani)
            .set("Content-Type", "text/x-xml-plist");

        let resp = match req.send_bytes(&body) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let err_bytes = read_response_bytes(r).unwrap_or_default();
                if let Some((ec, em)) = extract_status_from_plist_bytes(&err_bytes) {
                    return Err(IMessageError::Auth(format!(
                        "GSA {stage}: {}",
                        describe_gsa_status(ec, &em)
                    )));
                }
                return Err(IMessageError::Auth(format!(
                    "GSA {stage} HTTP {code} without parseable Status"
                )));
            }
            Err(ureq::Error::Transport(e)) => {
                return Err(IMessageError::Network(format!("GSA {stage} request failed: {e}")));
            }
        };

        let pe_header = resp.header("X-Apple-PE-Token").map(str::to_string);
        let bytes = read_response_bytes(resp)?;
        let value: plist::Value = plist::from_bytes(&bytes)
            .map_err(|e| IMessageError::Plist(format!("parse GSA {stage} response plist: {e}")))?;
        let response = value
            .as_dictionary()
            .and_then(|d| d.get("Response"))
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| IMessageError::Auth(format!("GSA {stage} response missing 'Response' dict")))?;

        if let Some(status) = response.get("Status").and_then(|v| v.as_dictionary()) {
            let ec = status
                .get("ec")
                .and_then(|v| v.as_signed_integer())
                .unwrap_or(0);
            if ec != 0 {
                let em = status
                    .get("em")
                    .and_then(|v| v.as_string())
                    .unwrap_or_default();
                return Err(IMessageError::Auth(format!(
                    "GSA {stage}: {}",
                    describe_gsa_status(ec, em)
                )));
            }
        }

        Ok((response, pe_header))
    }
}

impl Default for GrandSlamClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Decrypt GrandSlam's `spd` blob using AES-256-CBC with keys derived from the
/// SRP shared key `K`:
/// - `aes_key = HMAC-SHA256(K, "extra data key:")` (32 bytes)
/// - `aes_iv  = HMAC-SHA256(K, "extra data iv:")[..16]` (16 bytes)
///
/// Handles both PKCS#7 and trailing-whitespace padding, and accepts binary
/// plists, complete XML plists, or bare XML `<dict>` fragments.
pub fn decrypt_spd(srp_session_key: &[u8], encrypted_spd: &[u8]) -> Result<plist::Dictionary> {
    if encrypted_spd.is_empty() || encrypted_spd.len() % 16 != 0 {
        return Err(IMessageError::Crypto(format!(
            "invalid encrypted spd length: {} (must be non-empty multiple of 16)",
            encrypted_spd.len()
        )));
    }
    let key = Zeroizing::new(hmac_sha256(srp_session_key, b"extra data key:"));
    let iv_full = Zeroizing::new(hmac_sha256(srp_session_key, b"extra data iv:"));

    let mut buf = Zeroizing::new(encrypted_spd.to_vec());
    let decrypted = Aes256CbcDec::new_from_slices(&*key, &iv_full[..16])
        .map_err(|e| IMessageError::Crypto(format!("AES-256-CBC init: {e}")))?
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|e| IMessageError::Crypto(format!("AES-256-CBC decrypt spd: {e}")))?;

    let unpadded = strip_pkcs7_or_whitespace(decrypted);
    parse_plist_dict_flexible(unpadded)
}

/// Decrypt GrandSlam's `apptokens` `et` blob using AES-256-GCM:
/// - `aad = et[0..3]` (3-byte version header, e.g. `"XYZ"`)
/// - `iv  = et[3..19]` (16-byte GCM IV)
/// - `ct || tag = et[19..]` (ciphertext + 16-byte authentication tag)
pub fn decrypt_et(session_key: &[u8], et: &[u8]) -> Result<plist::Dictionary> {
    if session_key.len() != 32 {
        return Err(IMessageError::Crypto(format!(
            "decrypt_et requires 32-byte session key, got {}",
            session_key.len()
        )));
    }
    if et.len() < 3 + 16 + 16 {
        return Err(IMessageError::Crypto(format!(
            "encrypted et blob too short: {} bytes (need >= 35)",
            et.len()
        )));
    }
    let aad = &et[..3];
    let iv = &et[3..19];
    let ct_and_tag = &et[19..];

    let cipher = Aes256Gcm16::new_from_slice(session_key)
        .map_err(|e| IMessageError::Crypto(format!("AES-256-GCM init: {e}")))?;
    let nonce = Nonce::<U16>::from_slice(iv);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct_and_tag,
                    aad,
                },
            )
            .map_err(|_| IMessageError::Crypto("AES-256-GCM decrypt et failed".into()))?,
    );
    parse_plist_dict_flexible(&plaintext)
}

/// Decode Apple's `X-Apple-PE-Token` response header.
///
/// Base64-decoding the header yields `prefix:pet_token:expiry`; returns the
/// extracted `pet_token` when present and non-empty.
pub fn decode_pe_token_header(header_value: &str) -> Option<String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(header_value.trim())
        .ok()?;
    let text = std::str::from_utf8(&raw).ok()?;
    let mut parts = text.splitn(3, ':');
    let _prefix = parts.next()?;
    let token = parts.next()?;
    let _expiry = parts.next()?;
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// Format a GrandSlam `Response.Status.ec` error code into a human-readable
/// diagnostic message.
pub fn describe_gsa_status(ec: i64, em: &str) -> String {
    let hint = match ec {
        -20101 => "incorrect Apple ID password",
        -20209 => "Apple ID account locked (unlock at appleid.apple.com)",
        -21669 => "invalid or expired 2FA security code",
        -22410 => "temporary GrandSlam failure or rate limit",
        -22411 | -29004 => "invalid or stale Anisette data (resync clock or reprovision)",
        -22421 => "account or IP throttled by GrandSlam",
        _ => "",
    };
    match (hint.is_empty(), em.is_empty()) {
        (false, false) => format!("GSA error ec={ec} ({hint}): {em}"),
        (false, true) => format!("GSA error ec={ec} ({hint})"),
        (true, false) => format!("GSA error ec={ec}: {em}"),
        (true, true) => format!("GSA error ec={ec}"),
    }
}

fn build_cpd(ani: &AnisetteData) -> plist::Dictionary {
    let mut cpd = ani.to_plist_dictionary();
    cpd.insert("bootstrap".into(), plist::Value::Boolean(true));
    cpd.insert("icscrec".into(), plist::Value::Boolean(true));
    cpd.insert("pbe".into(), plist::Value::Boolean(false));
    cpd.insert("prkgen".into(), plist::Value::Boolean(true));
    cpd.insert("svct".into(), plist::Value::String("iCloud".into()));
    let loc = if ani.locale.is_empty() {
        "en_US".to_string()
    } else {
        ani.locale.clone()
    };
    cpd.insert("loc".into(), plist::Value::String(loc));
    cpd
}

fn apply_gsa_headers(req: ureq::Request, ani: &AnisetteData) -> ureq::Request {
    let rinfo = ani.routing_info_decimal();
    let client_info = ani.client_info_or_default();
    let mut req = req
        .set("Accept", "*/*")
        .set("Accept-Language", "en-US,en;q=0.9")
        .set("Accept-Encoding", "gzip")
        .set("User-Agent", "akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0")
        .set("X-Apple-AK-Context-Type", "icloud")
        .set("X-Apple-I-Auth-Type", "0")
        .set("X-Apple-Client-App-Name", "AuthKitLoginMac")
        .set("X-Apple-I-Client-Bundle-Id", "com.apple.iCloudHelper")
        .set("X-MMe-Client-Info", &client_info)
        .set("X-Apple-I-MD-M", &ani.machine_id)
        .set("X-Apple-I-MD", &ani.one_time_password)
        .set("X-Apple-I-MD-RINFO", &rinfo)
        .set("X-Apple-I-MD-LU", &ani.local_user_uuid)
        .set("X-Mme-Device-Id", &ani.device_id)
        .set("X-Apple-I-Client-Time", &ani.client_time)
        .set("X-Apple-I-TimeZone", &ani.timezone)
        .set("X-Apple-Locale", &ani.locale);
    if !ani.serial_number.is_empty() {
        req = req.set("X-Apple-I-SRL-NO", &ani.serial_number);
    }
    req
}

fn apply_gsa_2fa_headers(req: ureq::Request, ani: &AnisetteData) -> ureq::Request {
    let rinfo = ani.routing_info_decimal();
    let client_info = ani.client_info_or_default();
    let mut req = req
        .set("Content-Type", "text/x-xml-plist")
        .set("Accept", "text/x-xml-plist")
        .set("Accept-Language", "en-us")
        .set("User-Agent", "akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0")
        .set("X-Mme-Client-Info", &client_info)
        .set("X-Apple-I-MD-M", &ani.machine_id)
        .set("X-Apple-I-MD", &ani.one_time_password)
        .set("X-Apple-I-MD-RINFO", &rinfo)
        .set("X-Apple-I-MD-LU", &ani.local_user_uuid)
        .set("X-Mme-Device-Id", &ani.device_id)
        .set("X-Apple-I-Client-Time", &ani.client_time);
    if !ani.serial_number.is_empty() {
        req = req.set("X-Apple-I-SRL-NO", &ani.serial_number);
    }
    req
}

fn read_response_bytes(resp: ureq::Response) -> Result<Vec<u8>> {
    let is_gzip = resp
        .header("Content-Encoding")
        .map(|h| h.eq_ignore_ascii_case("gzip"))
        .unwrap_or(false);
    let mut raw = Vec::new();
    resp.into_reader()
        .take((MAX_GSA_BODY_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| IMessageError::Network(format!("read GSA response: {e}")))?;
    if raw.len() > MAX_GSA_BODY_BYTES {
        return Err(IMessageError::Network(
            "GSA response exceeded 4 MiB limit".into(),
        ));
    }
    if is_gzip || raw.starts_with(&[0x1f, 0x8b]) {
        let mut decoded = Vec::new();
        GzDecoder::new(raw.as_slice())
            .take((MAX_GSA_BODY_BYTES + 1) as u64)
            .read_to_end(&mut decoded)
            .map_err(|e| IMessageError::Network(format!("decompress GSA gzip body: {e}")))?;
        if decoded.len() > MAX_GSA_BODY_BYTES {
            return Err(IMessageError::Network(
                "decompressed GSA response exceeded 4 MiB limit".into(),
            ));
        }
        Ok(decoded)
    } else {
        Ok(raw)
    }
}

fn strip_pkcs7_or_whitespace(data: &[u8]) -> &[u8] {
    if let Some(&last) = data.last() {
        let pad = last as usize;
        if (1..=16).contains(&pad)
            && data.len() >= pad
            && data[data.len() - pad..].iter().all(|&b| b == last)
        {
            return &data[..data.len() - pad];
        }
    }
    let mut end = data.len();
    while end > 0 && matches!(data[end - 1], 0x00 | b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    &data[..end]
}

fn parse_plist_dict_flexible(raw: &[u8]) -> Result<plist::Dictionary> {
    let trimmed = if raw.starts_with(b"bplist") {
        raw
    } else {
        let mut start = 0;
        while start < raw.len() && raw[start].is_ascii_whitespace() {
            start += 1;
        }
        let mut end = raw.len();
        while end > start && (raw[end - 1].is_ascii_whitespace() || raw[end - 1] == 0) {
            end -= 1;
        }
        &raw[start..end]
    };

    let val: plist::Value = if trimmed.starts_with(b"bplist")
        || trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<plist")
    {
        plist::from_bytes(trimmed)
            .map_err(|e| IMessageError::Plist(format!("parse decrypted plist: {e}")))?
    } else {
        let mut wrapped = Vec::with_capacity(trimmed.len() + 96);
        wrapped.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\">");
        wrapped.extend_from_slice(trimmed);
        wrapped.extend_from_slice(b"</plist>");
        plist::from_bytes(&wrapped)
            .map_err(|e| IMessageError::Plist(format!("parse wrapped XML dict plist: {e}")))?
    };

    val.into_dictionary()
        .ok_or_else(|| IMessageError::Plist("decrypted GSA plist root is not a dictionary".into()))
}

fn extract_token_map(root: &plist::Dictionary) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    let Some(t_dict) = root.get("t").and_then(|v| v.as_dictionary()) else {
        return out;
    };
    for (service, val) in t_dict {
        if let Some(sub) = val.as_dictionary() {
            if let Some(tok_str) = sub.get("token").and_then(|v| v.as_string()) {
                out.insert(service.clone(), tok_str.as_bytes().to_vec());
            } else if let Some(tok_data) = sub.get("token").and_then(|v| v.as_data()) {
                out.insert(service.clone(), tok_data.to_vec());
            }
        } else if let Some(tok_str) = val.as_string() {
            out.insert(service.clone(), tok_str.as_bytes().to_vec());
        } else if let Some(tok_data) = val.as_data() {
            out.insert(service.clone(), tok_data.to_vec());
        }
    }
    out
}

fn extract_status_from_plist_bytes(bytes: &[u8]) -> Option<(i64, String)> {
    let val: plist::Value = plist::from_bytes(bytes).ok()?;
    let root = val.as_dictionary()?;
    let status = root
        .get("Response")
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("Status"))
        .and_then(|v| v.as_dictionary())
        .or_else(|| root.get("Status").and_then(|v| v.as_dictionary()))
        .unwrap_or(root);
    let ec = status.get("ec")?.as_signed_integer()?;
    let em = status
        .get("em")
        .and_then(|v| v.as_string())
        .unwrap_or_default()
        .to_string();
    Some((ec, em))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncryptMut;

    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

    #[test]
    fn decrypt_spd_handles_bare_xml_dict_and_pkcs7_and_bplist() {
        let k = [0x5Au8; 32];
        let key = hmac_sha256(&k, b"extra data key:");
        let iv = hmac_sha256(&k, b"extra data iv:");

        // 1. Bare XML <dict> fragment with PKCS#7 padding
        let bare = b"<dict><key>adsid</key><string>000123-alt</string><key>DsPrsId</key><string>123456</string></dict>";
        let pad_len = 16 - (bare.len() % 16);
        let mut pt = bare.to_vec();
        pt.extend(std::iter::repeat(pad_len as u8).take(pad_len));
        let mut ct = pt.clone();
        Aes256CbcEnc::new_from_slices(&key, &iv[..16])
            .unwrap()
            .encrypt_padded_mut::<NoPadding>(&mut ct, pt.len())
            .unwrap();
        let dict = decrypt_spd(&k, &ct).unwrap();
        assert_eq!(dict.get("adsid").and_then(|v| v.as_string()), Some("000123-alt"));
        assert_eq!(dict.get("DsPrsId").and_then(|v| v.as_string()), Some("123456"));

        // 2. Binary plist with trailing space padding (no PKCS#7)
        let mut d = plist::Dictionary::new();
        d.insert("GsIdmsToken".into(), plist::Value::String("tok-abc".into()));
        let mut bplist = Vec::new();
        plist::to_writer_binary(&mut bplist, &plist::Value::Dictionary(d)).unwrap();
        let pad = 16 - (bplist.len() % 16);
        let mut pt2 = bplist.clone();
        pt2.extend(std::iter::repeat(pad as u8).take(pad));
        let mut ct2 = pt2.clone();
        Aes256CbcEnc::new_from_slices(&key, &iv[..16])
            .unwrap()
            .encrypt_padded_mut::<NoPadding>(&mut ct2, pt2.len())
            .unwrap();
        let dict2 = decrypt_spd(&k, &ct2).unwrap();
        assert_eq!(
            dict2.get("GsIdmsToken").and_then(|v| v.as_string()),
            Some("tok-abc")
        );
    }

    #[test]
    fn decrypt_et_roundtrips_aes256_gcm_16byte_iv() {
        let sk = [0x33u8; 32];
        let header = *b"XYZ";
        let iv = [0x77u8; 16];

        let mut tok = plist::Dictionary::new();
        tok.insert("token".into(), plist::Value::String("gs-icloud-token".into()));
        let mut t = plist::Dictionary::new();
        t.insert("com.apple.gs.icloud.auth".into(), plist::Value::Dictionary(tok));
        let mut root = plist::Dictionary::new();
        root.insert("t".into(), plist::Value::Dictionary(t));

        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(root)).unwrap();

        let cipher = Aes256Gcm16::new_from_slice(&sk).unwrap();
        let nonce = Nonce::<U16>::from_slice(&iv);
        let ct_and_tag = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &xml,
                    aad: &header,
                },
            )
            .unwrap();

        let mut et = Vec::new();
        et.extend_from_slice(&header);
        et.extend_from_slice(&iv);
        et.extend_from_slice(&ct_and_tag);

        let decrypted = decrypt_et(&sk, &et).unwrap();
        let map = extract_token_map(&decrypted);
        assert_eq!(
            map.get("com.apple.gs.icloud.auth").map(Vec::as_slice),
            Some(&b"gs-icloud-token"[..])
        );

        // Tampering with the 3-byte AAD header must fail GCM authentication.
        let mut bad_et = et.clone();
        bad_et[0] ^= 0x01;
        assert!(decrypt_et(&sk, &bad_et).is_err());
    }

    #[test]
    fn pe_token_header_decodes_middle_segment() {
        let hdr = base64::engine::general_purpose::STANDARD
            .encode("PET-PREFIX:AQAAAABxyzPETtoken:1800000000");
        assert_eq!(
            decode_pe_token_header(&hdr).as_deref(),
            Some("AQAAAABxyzPETtoken")
        );
        assert_eq!(decode_pe_token_header("not-base64!!!"), None);
    }

    #[test]
    fn gsa_status_error_descriptions() {
        assert!(describe_gsa_status(-20101, "bad pass").contains("incorrect Apple ID password"));
        assert!(describe_gsa_status(-22411, "").contains("Anisette"));
        assert!(describe_gsa_status(-20209, "").contains("locked"));
    }
}
