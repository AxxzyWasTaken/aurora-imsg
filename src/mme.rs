//! Apple MobileMe / iCloud Setup (`AppleAccount.framework`) client.
//!
//! Converts a GrandSlam [`LoginSession`] into MobileMe (`mmeAuthToken`),
//! CloudKit (`cloudKitToken`), and IDS (`auth-token`, `profile-id`,
//! `realm-user-id`) credentials via:
//! - v1 `POST https://setup.icloud.com/setup/iosbuddy/loginDelegates`
//! - v2 `POST https://setup.icloud.com/setup/signin/v2/login` (selected when
//!   `MME_V2=1`, attaching a version-7 NAC stamp in `X-Mme-Nas-Qualify`)
//! - `POST https://setup.icloud.com/setup/get_account_settings`

use crate::anisette::{AnisetteData, AnisetteProvider};
use crate::error::{IMessageError, Result};
use crate::grandslam::LoginSession;
use crate::nac::{NacProvider, PureRustNacProvider};
use base64::Engine as _;
use flate2::read::GzDecoder;
use std::collections::HashMap;
use std::io::Read;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default MME v1 delegate login endpoint (`AALoginDelegatesRequest`).
pub const MME_LOGIN_DELEGATES_URL: &str =
    "https://setup.icloud.com/setup/iosbuddy/loginDelegates";

/// MME v2 sign-in endpoint requiring a v7 `X-Mme-Nas-Qualify` NAC stamp.
pub const MME_SIGNIN_V2_URL: &str = "https://setup.icloud.com/setup/signin/v2/login";

/// Account settings endpoint returning dataclass URLs and iCDP/ADP policy.
pub const MME_GET_ACCOUNT_SETTINGS_URL: &str =
    "https://setup.icloud.com/setup/get_account_settings";

/// Default CloudKit database gateway URL when omitted by delegate response.
pub const DEFAULT_CLOUDKIT_GATEWAY_URL: &str =
    "https://gateway.icloud.com/ckdatabase/api/client";

/// Maximum HTTP response size accepted from `setup.icloud.com` (4 MiB).
const MAX_MME_BODY_BYTES: usize = 4 * 1024 * 1024;

/// MobileMe, CloudKit, and IDS credentials obtained from MME delegate login.
///
/// All token fields are zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CloudKitSession {
    pub cloud_kit_token: String,
    pub mme_auth_token: String,
    pub dsid: String,
    pub gateway_url: String,
    pub ids_auth_token: Option<String>,
    pub ids_profile_id: Option<String>,
    pub ids_realm_user_id: Option<String>,
    pub escrow_proxy_url: Option<String>,
    pub contacts_url: Option<String>,
}

impl std::fmt::Debug for CloudKitSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudKitSession")
            .field("dsid", &self.dsid)
            .field("gateway_url", &self.gateway_url)
            .field("ids_profile_id", &self.ids_profile_id)
            .field("ids_realm_user_id", &self.ids_realm_user_id)
            .field("escrow_proxy_url", &self.escrow_proxy_url)
            .field("contacts_url", &self.contacts_url)
            .field("cloud_kit_token", &"<redacted>")
            .field("mme_auth_token", &"<redacted>")
            .field(
                "ids_auth_token",
                &self.ids_auth_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Account-level iCloud Data Protection (iCDP / PCS) policy flags returned by
/// `get_account_settings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountPolicy {
    pub i_cdp_enabled: Option<bool>,
    pub pcs_deleted: Option<bool>,
}

/// Parsed response from `POST /setup/get_account_settings`.
#[derive(Debug, Clone, Default)]
pub struct AccountSettingsBundle {
    pub escrow_proxy_url: Option<String>,
    pub policy: AccountPolicy,
    pub dataclasses: HashMap<String, plist::Value>,
    pub raw: plist::Dictionary,
}

impl AccountSettingsBundle {
    /// Extract the iCloud CardDAV Contacts base URL from
    /// `dataclasses["com.apple.Dataclass.Contacts"]["url"]`.
    pub fn contacts_url(&self) -> Option<String> {
        self.dataclasses
            .get("com.apple.Dataclass.Contacts")
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("url"))
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

/// Blocking MobileMe (`setup.icloud.com`) HTTP client.
pub struct MmeClient {
    agent: ureq::Agent,
}

impl MmeClient {
    /// Create an MME client using Apple + WebPKI roots with redirects disabled.
    pub fn new() -> Self {
        Self {
            agent: crate::tls::apple_no_redirect_agent(),
        }
    }

    /// Perform MME delegate login (`iosbuddy/loginDelegates` by default, or
    /// `signin/v2/login` with a v7 NAC stamp when `MME_V2=1`).
    pub fn delegate_login(
        &self,
        email: &str,
        login: &LoginSession,
        client_id: &str,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<CloudKitSession> {
        let use_v2 = std::env::var("MME_V2")
            .ok()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if use_v2 {
            let mut nac = PureRustNacProvider::new();
            self.delegate_login_v2(email, login, client_id, anisette, &mut nac)
        } else {
            self.delegate_login_v1(email, login, client_id, anisette)
        }
    }

    /// Perform MME v1 delegate login (`POST /setup/iosbuddy/loginDelegates`).
    pub fn delegate_login_v1(
        &self,
        email: &str,
        login: &LoginSession,
        client_id: &str,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<CloudKitSession> {
        let pet = resolve_pet_token(login)?;
        let ani = anisette.get_data()?;
        let effective_client_id = if client_id.is_empty() {
            ani.device_id.as_str()
        } else {
            client_id
        };
        let client_info = mme_client_info(&ani);

        let body = build_login_delegates_v1_plist(email, &pet, effective_client_id)?;
        let auth_header = basic_auth_header(email, &pet);

        let req = apply_mme_headers(
            self.agent.post(MME_LOGIN_DELEGATES_URL),
            &ani,
            &client_info,
            effective_client_id,
        )
        .set("Authorization", &auth_header)
        .set("X-Apple-ADSID", &login.adsid)
        .set("Content-Type", "application/x-plist");

        let resp_dict = send_plist_request(req, &body, "MME loginDelegates")?;
        parse_delegate_login_response(&resp_dict, &login.dsid)
    }

    /// Perform MME v2 sign-in (`POST /setup/signin/v2/login`), binding a
    /// version-7 NAC stamp (`X-Mme-Nas-Qualify`) to the exact
    /// `X-Mme-Client-Info` header.
    pub fn delegate_login_v2(
        &self,
        email: &str,
        login: &LoginSession,
        client_id: &str,
        anisette: &mut dyn AnisetteProvider,
        nac: &mut dyn NacProvider,
    ) -> Result<CloudKitSession> {
        let pet = resolve_pet_token(login)?;
        let ani = anisette.get_data()?;
        let effective_client_id = if client_id.is_empty() {
            ani.device_id.as_str()
        } else {
            client_id
        };
        let client_info = mme_client_info(&ani);
        let vd_v7_b64 = nac.generate_validation_data_v7(&client_info)?;

        let body = build_signin_v2_plist(effective_client_id, &ani)?;
        let auth_header = basic_auth_header(email, &pet);

        let req = apply_mme_headers(
            self.agent.post(MME_SIGNIN_V2_URL),
            &ani,
            &client_info,
            effective_client_id,
        )
        .set("Authorization", &auth_header)
        .set("X-Apple-ADSID", &login.adsid)
        .set("X-Mme-Nas-Qualify", &vd_v7_b64)
        .set("Content-Type", "application/x-plist");

        let resp_dict = send_plist_request(req, &body, "MME signin/v2/login")?;
        parse_delegate_login_response(&resp_dict, &login.dsid)
    }

    /// Fetch account settings (`POST /setup/get_account_settings`), returning
    /// `escrowProxyUrl`, iCDP/PCS policy flags, and the full dataclass map.
    pub fn get_account_settings(
        &self,
        dsid: &str,
        mme_auth_token: &str,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<AccountSettingsBundle> {
        let ani = anisette.get_data()?;
        let client_info = mme_client_info(&ani);
        let auth_header = basic_auth_header(dsid, mme_auth_token);

        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &plist::Value::Dictionary(plist::Dictionary::new()))
            .map_err(|e| IMessageError::Plist(format!("encode get_account_settings plist: {e}")))?;

        let req = apply_mme_headers(
            self.agent.post(MME_GET_ACCOUNT_SETTINGS_URL),
            &ani,
            &client_info,
            &ani.device_id,
        )
        .set("Authorization", &auth_header)
        .set("Content-Type", "application/x-plist");

        let resp_dict = send_plist_request(req, &body, "MME get_account_settings")?;
        Ok(parse_account_settings_bundle(resp_dict))
    }

    /// Alias for [`Self::get_account_settings`] matching [`crate::client::Client`].
    pub fn fetch_settings_bundle(
        &self,
        dsid: &str,
        mme_auth_token: &str,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<AccountSettingsBundle> {
        self.get_account_settings(dsid, mme_auth_token, anisette)
    }
}

impl Default for MmeClient {
    fn default() -> Self {
        Self::new()
    }
}

fn resolve_pet_token(login: &LoginSession) -> Result<String> {
    if !login.pet_token.is_empty() {
        return Ok(login.pet_token.clone());
    }
    if let Some(bytes) = login.service_tokens.get("com.apple.gs.idms.pet") {
        if let Ok(s) = std::str::from_utf8(bytes) {
            if !s.is_empty() {
                return Ok(s.to_string());
            }
        }
    }
    if let Some(bytes) = login.service_tokens.get("com.apple.gs.icloud.auth") {
        if let Ok(s) = std::str::from_utf8(bytes) {
            if !s.is_empty() {
                return Ok(s.to_string());
            }
        }
    }
    Err(IMessageError::Auth(
        "GrandSlam session has no PET or iCloud auth token for MME login".into(),
    ))
}

fn mme_client_info(ani: &AnisetteData) -> String {
    if !ani.client_info.trim().is_empty() {
        return ani.client_info.clone();
    }
    let (hw, ver, build) = crate::ids::device_hw_ver_build();
    format!("<{hw}> <macOS;{ver};{build}> <com.apple.AOSKit/282 (com.apple.accountsd/113)>")
}

fn basic_auth_header(user: &str, pass: &str) -> String {
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
    format!("Basic {encoded}")
}

fn apply_mme_headers(
    req: ureq::Request,
    ani: &AnisetteData,
    client_info: &str,
    device_id: &str,
) -> ureq::Request {
    let rinfo = ani.routing_info_decimal();
    let mut req = req
        .set("Accept", "*/*")
        .set("Accept-Encoding", "gzip")
        .set(
            "User-Agent",
            "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0",
        )
        .set("X-Mme-Client-Info", client_info)
        .set("X-Mme-Device-Id", device_id)
        .set("X-Apple-I-MD", &ani.one_time_password)
        .set("X-Apple-I-MD-M", &ani.machine_id)
        .set("X-Apple-I-MD-RINFO", &rinfo)
        .set("X-Apple-I-MD-LU", &ani.local_user_uuid)
        .set("X-Apple-I-Client-Time", &ani.client_time)
        .set("X-Apple-I-TimeZone", &ani.timezone)
        .set("X-Apple-Locale", &ani.locale);
    if !ani.serial_number.is_empty() {
        req = req.set("X-Apple-I-SRL-NO", &ani.serial_number);
    }
    req
}

fn build_delegates_dict() -> plist::Dictionary {
    let mut ids = plist::Dictionary::new();
    ids.insert("protocol-version".into(), plist::Value::String("4".into()));

    let mut delegates = plist::Dictionary::new();
    delegates.insert(
        "com.apple.mobileme".into(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    );
    delegates.insert(
        "com.apple.private.ids".into(),
        plist::Value::Dictionary(ids),
    );
    delegates
}

fn build_login_delegates_v1_plist(
    email: &str,
    pet_token: &str,
    client_id: &str,
) -> Result<Vec<u8>> {
    let mut root = plist::Dictionary::new();
    root.insert("apple-id".into(), plist::Value::String(email.to_string()));
    root.insert(
        "client-id".into(),
        plist::Value::String(client_id.to_string()),
    );
    root.insert(
        "delegates".into(),
        plist::Value::Dictionary(build_delegates_dict()),
    );
    root.insert(
        "password".into(),
        plist::Value::String(pet_token.to_string()),
    );

    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &plist::Value::Dictionary(root))
        .map_err(|e| IMessageError::Plist(format!("encode MME v1 plist: {e}")))?;
    Ok(out)
}

fn build_signin_v2_plist(client_id: &str, ani: &AnisetteData) -> Result<Vec<u8>> {
    let mut user_info = plist::Dictionary::new();
    user_info.insert(
        "client-id".into(),
        plist::Value::String(client_id.to_string()),
    );
    let lang = if ani.locale.is_empty() {
        "en-US".to_string()
    } else {
        ani.locale.replace('_', "-")
    };
    user_info.insert("language".into(), plist::Value::String(lang));
    let tz = if ani.timezone.is_empty() {
        "UTC".to_string()
    } else {
        ani.timezone.clone()
    };
    user_info.insert("timezone".into(), plist::Value::String(tz));

    let mut root = plist::Dictionary::new();
    root.insert("protocolVersion".into(), plist::Value::String("1.0".into()));
    root.insert("userInfo".into(), plist::Value::Dictionary(user_info));
    root.insert(
        "delegates".into(),
        plist::Value::Dictionary(build_delegates_dict()),
    );

    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &plist::Value::Dictionary(root))
        .map_err(|e| IMessageError::Plist(format!("encode MME v2 plist: {e}")))?;
    Ok(out)
}

fn send_plist_request(
    req: ureq::Request,
    body: &[u8],
    label: &str,
) -> Result<plist::Dictionary> {
    let resp = match req.send_bytes(body) {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            let err_bytes = read_mme_response(r).unwrap_or_default();
            let detail = String::from_utf8_lossy(&err_bytes);
            return Err(IMessageError::Auth(format!(
                "{label} failed with HTTP {code}: {}",
                detail.trim()
            )));
        }
        Err(ureq::Error::Transport(e)) => {
            return Err(IMessageError::Network(format!("{label} transport: {e}")));
        }
    };
    let bytes = read_mme_response(resp)?;
    let val: plist::Value = plist::from_bytes(&bytes)
        .map_err(|e| IMessageError::Plist(format!("parse {label} plist: {e}")))?;
    val.into_dictionary()
        .ok_or_else(|| IMessageError::Plist(format!("{label} response is not a plist dict")))
}

fn read_mme_response(resp: ureq::Response) -> Result<Vec<u8>> {
    let is_gzip = resp
        .header("Content-Encoding")
        .map(|h| h.eq_ignore_ascii_case("gzip"))
        .unwrap_or(false);
    let mut raw = Vec::new();
    resp.into_reader()
        .take((MAX_MME_BODY_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| IMessageError::Network(format!("read MME response: {e}")))?;
    if raw.len() > MAX_MME_BODY_BYTES {
        return Err(IMessageError::Network(
            "MME response exceeded 4 MiB limit".into(),
        ));
    }
    if is_gzip || raw.starts_with(&[0x1f, 0x8b]) {
        let mut decoded = Vec::new();
        GzDecoder::new(raw.as_slice())
            .take((MAX_MME_BODY_BYTES + 1) as u64)
            .read_to_end(&mut decoded)
            .map_err(|e| IMessageError::Network(format!("decompress MME gzip body: {e}")))?;
        if decoded.len() > MAX_MME_BODY_BYTES {
            return Err(IMessageError::Network(
                "decompressed MME response exceeded 4 MiB limit".into(),
            ));
        }
        Ok(decoded)
    } else {
        Ok(raw)
    }
}

/// Parse an MME v1 or v2 delegate login response plist into a [`CloudKitSession`].
pub fn parse_delegate_login_response(
    root: &plist::Dictionary,
    fallback_dsid: &str,
) -> Result<CloudKitSession> {
    let delegates = root
        .get("delegates")
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| {
            let msg = root
                .get("message")
                .or_else(|| root.get("title"))
                .and_then(|v| v.as_string())
                .unwrap_or("missing 'delegates' dict");
            IMessageError::Auth(format!("MME delegate login failed: {msg}"))
        })?;

    // 1. MobileMe / CloudKit delegate
    let mobileme = delegates
        .get("com.apple.mobileme")
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| {
            IMessageError::Auth("MME response missing com.apple.mobileme delegate".into())
        })?;
    let mm_status = mobileme
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if mm_status != 0 {
        let detail = mobileme
            .get("status-message")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        return Err(IMessageError::Auth(format!(
            "MME com.apple.mobileme delegate failed: status={mm_status} {detail}"
        )));
    }
    let mm_data = mobileme
        .get("service-data")
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| {
            IMessageError::Auth("MME com.apple.mobileme missing service-data".into())
        })?;

    let tokens = mm_data.get("tokens").and_then(|v| v.as_dictionary());
    let mme_auth_token = tokens
        .and_then(|t| t.get("mmeAuthToken"))
        .and_then(|v| v.as_string())
        .or_else(|| mm_data.get("mmeAuthToken").and_then(|v| v.as_string()))
        .ok_or_else(|| IMessageError::Auth("MME response missing mmeAuthToken".into()))?
        .to_string();
    let cloud_kit_token = tokens
        .and_then(|t| t.get("cloudKitToken"))
        .and_then(|v| v.as_string())
        .or_else(|| mm_data.get("cloudKitToken").and_then(|v| v.as_string()))
        .unwrap_or_default()
        .to_string();

    let dsid = mm_data
        .get("appleAccountInfo")
        .and_then(|v| v.as_dictionary())
        .and_then(|a| a.get("dsPrsID"))
        .or_else(|| mm_data.get("dsPrsID"))
        .or_else(|| root.get("dsid"))
        .and_then(|v| {
            v.as_string()
                .map(str::to_string)
                .or_else(|| v.as_signed_integer().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| fallback_dsid.to_string());

    let gateway_url = mm_data
        .get("com.apple.Dataclass.CKDatabaseService")
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("url"))
        .and_then(|v| v.as_string())
        .map(str::to_string)
        .unwrap_or_else(|| DEFAULT_CLOUDKIT_GATEWAY_URL.to_string());

    let escrow_proxy_url = extract_escrow_proxy_url(mm_data)
        .or_else(|| extract_escrow_proxy_url(root));
    let contacts_url = extract_contacts_url(mm_data)
        .or_else(|| extract_contacts_url(root));

    // 2. Private IDS delegate (optional if account is CloudKit-only, parsed when status == 0)
    let (ids_auth_token, ids_profile_id, ids_realm_user_id) = delegates
        .get("com.apple.private.ids")
        .and_then(|v| v.as_dictionary())
        .and_then(|ids| {
            let status = ids
                .get("status")
                .and_then(|v| v.as_signed_integer())
                .unwrap_or(-1);
            if status != 0 {
                return None;
            }
            let sd = ids.get("service-data").and_then(|v| v.as_dictionary())?;
            Some((
                sd.get("auth-token")
                    .and_then(|v| v.as_string())
                    .map(str::to_string),
                sd.get("profile-id")
                    .and_then(|v| v.as_string())
                    .map(str::to_string),
                sd.get("realm-user-id")
                    .and_then(|v| v.as_string())
                    .map(str::to_string),
            ))
        })
        .unwrap_or((None, None, None));

    Ok(CloudKitSession {
        cloud_kit_token,
        mme_auth_token,
        dsid,
        gateway_url,
        ids_auth_token,
        ids_profile_id,
        ids_realm_user_id,
        escrow_proxy_url,
        contacts_url,
    })
}

/// Parse a `get_account_settings` plist dictionary into an
/// [`AccountSettingsBundle`].
pub fn parse_account_settings_bundle(root: plist::Dictionary) -> AccountSettingsBundle {
    let mobileme = root.get("com.apple.mobileme").and_then(|v| v.as_dictionary());
    let account_info = root
        .get("appleAccountInfo")
        .and_then(|v| v.as_dictionary())
        .or_else(|| {
            mobileme
                .and_then(|m| m.get("appleAccountInfo"))
                .and_then(|v| v.as_dictionary())
        });

    let escrow_proxy_url = extract_escrow_proxy_url(&root)
        .or_else(|| mobileme.and_then(extract_escrow_proxy_url));

    let i_cdp_enabled = find_bool_key(account_info, "iCDPEnabled")
        .or_else(|| find_bool_key(Some(&root), "iCDPEnabled"))
        .or_else(|| find_bool_key(mobileme, "iCDPEnabled"));

    let pcs_deleted = find_bool_key(account_info, "pcsDeleted")
        .or_else(|| find_bool_key(Some(&root), "pcsDeleted"))
        .or_else(|| find_bool_key(mobileme, "pcsDeleted"));

    let dataclasses = mobileme
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();

    AccountSettingsBundle {
        escrow_proxy_url,
        policy: AccountPolicy {
            i_cdp_enabled,
            pcs_deleted,
        },
        dataclasses,
        raw: root,
    }
}

fn extract_contacts_url(dict: &plist::Dictionary) -> Option<String> {
    if let Some(sub) = dict
        .get("com.apple.Dataclass.Contacts")
        .and_then(|v| v.as_dictionary())
    {
        if let Some(url) = sub
            .get("url")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(url.to_string());
        }
    }
    if let Some(mm) = dict.get("com.apple.mobileme").and_then(|v| v.as_dictionary()) {
        return extract_contacts_url(mm);
    }
    None
}

fn extract_escrow_proxy_url(dict: &plist::Dictionary) -> Option<String> {
    if let Some(s) = dict.get("escrowProxyUrl").and_then(|v| v.as_string()) {
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    for key in [
        "com.apple.Dataclass.KeychainSync",
        "com.apple.Dataclass.Account",
        "com.apple.mobileme",
    ] {
        if let Some(sub) = dict.get(key).and_then(|v| v.as_dictionary()) {
            if let Some(url) = extract_escrow_proxy_url(sub) {
                return Some(url);
            }
        }
    }
    None
}

fn find_bool_key(dict: Option<&plist::Dictionary>, key: &str) -> Option<bool> {
    let val = dict?.get(key)?;
    val.as_boolean()
        .or_else(|| val.as_signed_integer().map(|n| n != 0))
        .or_else(|| val.as_string().map(|s| s.eq_ignore_ascii_case("true") || s == "1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_v1_and_v2_request_plists() {
        let v1_bytes = build_login_delegates_v1_plist(
            "alice@icloud.com",
            "PET-SECRET",
            "11111111-2222-4333-8444-555555555555",
        )
        .unwrap();
        let v1: plist::Value = plist::from_bytes(&v1_bytes).unwrap();
        let d1 = v1.as_dictionary().unwrap();
        assert_eq!(d1["apple-id"].as_string(), Some("alice@icloud.com"));
        assert_eq!(d1["password"].as_string(), Some("PET-SECRET"));
        assert_eq!(
            d1["delegates"].as_dictionary().unwrap()["com.apple.private.ids"]
                .as_dictionary()
                .unwrap()["protocol-version"]
                .as_string(),
            Some("4")
        );

        let ani = AnisetteData {
            one_time_password: "otp".into(),
            machine_id: "mid".into(),
            routing_info: "17106176".into(),
            local_user_uuid: "LU".into(),
            device_id: "DEV".into(),
            serial_number: String::new(),
            client_time: "2026-12-20T12:00:00Z".into(),
            timezone: "America/Los_Angeles".into(),
            locale: "en_US".into(),
            client_info: String::new(),
        };
        let v2_bytes = build_signin_v2_plist("DEV", &ani).unwrap();
        let v2: plist::Value = plist::from_bytes(&v2_bytes).unwrap();
        let d2 = v2.as_dictionary().unwrap();
        assert_eq!(d2["protocolVersion"].as_string(), Some("1.0"));
        assert!(d2.get("password").is_none());
        let ui = d2["userInfo"].as_dictionary().unwrap();
        assert_eq!(ui["language"].as_string(), Some("en-US"));
        assert_eq!(ui["timezone"].as_string(), Some("America/Los_Angeles"));
    }

    #[test]
    fn parses_delegate_login_response_and_account_settings() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>delegates</key><dict>
            <key>com.apple.mobileme</key><dict>
              <key>status</key><integer>0</integer>
              <key>service-data</key><dict>
                <key>appleAccountInfo</key><dict>
                  <key>dsPrsID</key><string>987654321</string>
                </dict>
                <key>tokens</key><dict>
                  <key>mmeAuthToken</key><string>mme-tok</string>
                  <key>cloudKitToken</key><string>ck-tok</string>
                </dict>
                <key>com.apple.Dataclass.CKDatabaseService</key><dict>
                  <key>url</key><string>https://p12-ckdatabasews.icloud.com</string>
                </dict>
                <key>com.apple.Dataclass.KeychainSync</key><dict>
                  <key>escrowProxyUrl</key><string>https://p12-escrowproxy.icloud.com</string>
                </dict>
                <key>com.apple.Dataclass.Contacts</key><dict>
                  <key>url</key><string>https://p172-contacts.icloud.com:443</string>
                </dict>
              </dict>
            </dict>
            <key>com.apple.private.ids</key><dict>
              <key>status</key><integer>0</integer>
              <key>service-data</key><dict>
                <key>auth-token</key><string>ids-tok</string>
                <key>profile-id</key><string>D:987654321</string>
                <key>realm-user-id</key><string>D:987654321</string>
              </dict>
            </dict>
          </dict>
        </dict></plist>"#;

        let root = plist::from_bytes::<plist::Value>(xml.as_bytes())
            .unwrap()
            .into_dictionary()
            .unwrap();
        let sess = parse_delegate_login_response(&root, "0").unwrap();
        assert_eq!(sess.dsid, "987654321");
        assert_eq!(sess.mme_auth_token, "mme-tok");
        assert_eq!(sess.cloud_kit_token, "ck-tok");
        assert_eq!(sess.gateway_url, "https://p12-ckdatabasews.icloud.com");
        assert_eq!(
            sess.escrow_proxy_url.as_deref(),
            Some("https://p12-escrowproxy.icloud.com")
        );
        assert_eq!(
            sess.contacts_url.as_deref(),
            Some("https://p172-contacts.icloud.com:443")
        );
        assert_eq!(sess.ids_auth_token.as_deref(), Some("ids-tok"));
        assert_eq!(sess.ids_realm_user_id.as_deref(), Some("D:987654321"));

        let settings_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>appleAccountInfo</key><dict>
            <key>iCDPEnabled</key><true/>
            <key>pcsDeleted</key><false/>
          </dict>
          <key>com.apple.mobileme</key><dict>
            <key>com.apple.Dataclass.KeychainSync</key><dict>
              <key>escrowProxyUrl</key><string>https://p44-escrowproxy.icloud.com</string>
            </dict>
            <key>com.apple.Dataclass.Contacts</key><dict>
              <key>url</key><string>https://p172-contacts.icloud.com:443</string>
            </dict>
          </dict>
        </dict></plist>"#;
        let sroot = plist::from_bytes::<plist::Value>(settings_xml.as_bytes())
            .unwrap()
            .into_dictionary()
            .unwrap();
        let bundle = parse_account_settings_bundle(sroot);
        assert_eq!(
            bundle.escrow_proxy_url.as_deref(),
            Some("https://p44-escrowproxy.icloud.com")
        );
        assert_eq!(
            bundle.contacts_url().as_deref(),
            Some("https://p172-contacts.icloud.com:443")
        );
        assert_eq!(bundle.policy.i_cdp_enabled, Some(true));
        assert_eq!(bundle.policy.pcs_deleted, Some(false));
        assert!(bundle
            .dataclasses
            .contains_key("com.apple.Dataclass.KeychainSync"));
    }
}
