//! High-level blocking client facade: one object owns the GrandSlam
//! login, the MME CloudKit session, and atomic state persistence through
//! the existing dump/load APIs.
//!
//! This is a facade, not a new protocol layer: courier connect and
//! `Messenger` construction stay caller-driven (they need the push
//! identity and registration material, which have their own lifecycles).

use crate::anisette::AnisetteProvider;
use crate::error::{IMessageError, Result};
use crate::grandslam::{GrandSlamClient, LoginSession};
use crate::mme::{CloudKitSession, MmeClient};
use base64::Engine as _;

/// Result of [`Client::login`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Full session; proceed to MME delegate login.
    LoggedIn,
    /// Apple requires trusted-device 2FA; call [`Client::submit_2fa`],
    /// then [`Client::login`] again inside the trust window.
    NeedsTwoFactor,
}

/// One client: GSA + MME + IDS + CloudKit orchestration plus the sessions they
/// produce and optional cached IDS server bag.
pub struct Client {
    gs: GrandSlamClient,
    mme: MmeClient,
    login: Option<LoginSession>,
    ck: Option<CloudKitSession>,
    ids_bag: Option<crate::ids::IdsServerBag>,
}

impl Client {
    pub fn new() -> Self {
        Self {
            gs: GrandSlamClient::new(),
            mme: MmeClient::new(),
            login: None,
            ck: None,
            ids_bag: None,
        }
    }

    /// Attach a previously cached or fetched [`crate::ids::IdsServerBag`].
    pub fn set_ids_bag(&mut self, bag: crate::ids::IdsServerBag) {
        self.ids_bag = Some(bag);
    }

    /// Return the currently attached [`crate::ids::IdsServerBag`], if any.
    pub fn ids_bag(&self) -> Option<&crate::ids::IdsServerBag> {
        self.ids_bag.as_ref()
    }

    /// Fetch, signature-verify against Apple Root CA, and cache the live IDS
    /// server bag (reusing the cached bag if still fresh).
    pub fn ensure_ids_bag(&mut self) -> Result<&crate::ids::IdsServerBag> {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if self.ids_bag.as_ref().is_some_and(|b| b.is_fresh(now_s)) {
            return Ok(self.ids_bag.as_ref().unwrap());
        }
        let agent = crate::tls::apple_root_only_agent();
        let bag = crate::ids::IdsServerBag::fetch(&agent)?;
        bag.verify_signature(Some(now_s))?;
        self.ids_bag = Some(bag);
        Ok(self.ids_bag.as_ref().unwrap())
    }

    /// Mint an Apple IDS auth certificate via `authenticateDS` using the MME
    /// session's `ids_realm_user_id` and `ids_auth_token`.
    pub fn authenticate_ds(
        &self,
        reg_key: &crate::csr::IdsRegistrationRsaKeyPair,
    ) -> Result<Vec<u8>> {
        let ck = self
            .ck
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("authenticate_ds requires mme_login first".into()))?;
        let user_id = ck
            .ids_realm_user_id
            .as_deref()
            .or(ck.ids_profile_id.as_deref())
            .ok_or_else(|| IMessageError::Auth("MME session missing IDS user id".into()))?;
        let auth_token = ck
            .ids_auth_token
            .as_deref()
            .ok_or_else(|| IMessageError::Auth("MME session missing IDS auth token".into()))?;
        let csr = reg_key.csr_der(user_id)?;
        self.ids_client().authenticate_ds(user_id, auth_token, &csr)
    }

    /// Query the logged-in account's confirmed & candidate handles via signed
    /// `id-get-handles` (the live Apple `idsGetHandles` wire format).
    pub fn get_handles_signed(
        &self,
        auth: &crate::ids::IdsAuthMaterial,
        push: &crate::apns::PushIdentity,
    ) -> Result<crate::ids::AccountHandles> {
        let ck = self
            .ck
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("get_handles_signed requires mme_login first".into()))?;
        let user_id = ck
            .ids_realm_user_id
            .as_deref()
            .or(ck.ids_profile_id.as_deref())
            .ok_or_else(|| IMessageError::Auth("MME session missing IDS user id".into()))?;
        let auth_sig = crate::ids::AuthSignatureMaterial::from_rsa_key_for(
            crate::ids::BAG_KEY_GET_HANDLES,
            "",
            auth.reg_key.key(),
            &auth.auth_cert_der,
            &[],
            &push.token,
        );
        let push_sig =
            push.try_push_signature_material_for(crate::ids::BAG_KEY_GET_HANDLES, "", &[])?;
        self.ids_client()
            .get_handles_signed(user_id, &auth_sig, &push_sig)
    }

    /// Query sibling/dependent registrations via signed `id-get-dependent-registrations`.
    pub fn get_dependent_registrations_signed(
        &self,
        self_uri: &str,
        id_key: &crate::apns::RsaPrivateKey,
        id_cert_der: &[u8],
        push_token: &[u8],
    ) -> Result<Vec<crate::ids::DependentDevice>> {
        let id_sig = crate::ids::AuthSignatureMaterial::from_rsa_key_for(
            crate::ids::BAG_KEY_GET_DEPENDENT_REGISTRATIONS,
            "",
            id_key,
            id_cert_der,
            &[],
            push_token,
        );
        self.ids_client()
            .get_dependent_registrations_signed(self_uri, &id_sig, push_token)
    }

    /// Fetch the account's MME settings bundle (escrow proxy URL + iCDP/ADP policy).
    pub fn fetch_account_settings(
        &self,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<crate::mme::AccountSettingsBundle> {
        let ck = self.ck.as_ref().ok_or_else(|| {
            IMessageError::Auth("fetch_account_settings requires mme_login first".into())
        })?;
        self.mme
            .fetch_settings_bundle(&ck.dsid, &ck.mme_auth_token, anisette)
    }

    /// Fetch the account's MME settings bundle and cache discovered dataclass URLs
    /// (`contacts_url`, `escrow_proxy_url`) onto the in-memory [`CloudKitSession`].
    pub fn fetch_and_cache_account_settings(
        &mut self,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<crate::mme::AccountSettingsBundle> {
        let bundle = self.fetch_account_settings(anisette)?;
        if let Some(ck) = self.ck.as_mut() {
            if let Some(url) = bundle.contacts_url() {
                ck.contacts_url = Some(url);
            }
            if let Some(url) = bundle.escrow_proxy_url.clone() {
                ck.escrow_proxy_url = Some(url);
            }
        }
        Ok(bundle)
    }

    /// Update the cached iCloud Contacts CardDAV base URL on the active session.
    pub fn set_contacts_url(&mut self, url: Option<String>) {
        if let Some(ck) = self.ck.as_mut() {
            ck.contacts_url = url;
        }
    }

    /// Build an [`crate::ids::IdsClient`] wired with the cached server bag
    /// when available.
    pub fn ids_client(&self) -> crate::ids::IdsClient {
        match &self.ids_bag {
            Some(bag) => crate::ids::IdsClient::with_bag(bag.clone()),
            None => crate::ids::IdsClient::new(),
        }
    }

    /// Query the logged-in account's confirmed & candidate iMessage handles
    /// via `id-get-handles` using the MME IDS delegate token.
    pub fn get_handles(&self) -> Result<crate::ids::AccountHandles> {
        let ck = self
            .ck
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("get_handles requires mme_login first".into()))?;
        let user_id = ck
            .ids_realm_user_id
            .as_deref()
            .or(ck.ids_profile_id.as_deref())
            .ok_or_else(|| IMessageError::Auth("MME session missing IDS user id".into()))?;
        let auth_token = ck
            .ids_auth_token
            .as_deref()
            .ok_or_else(|| IMessageError::Auth("MME session missing IDS auth token".into()))?;
        self.ids_client().get_handles(user_id, auth_token)
    }

    /// Validate IDS credentials via `id-validate-credentials`.
    pub fn validate_ids_credentials(
        &self,
        push_cert_der: Option<&[u8]>,
    ) -> Result<crate::ids::CredentialValidation> {
        let ck = self.ck.as_ref().ok_or_else(|| {
            IMessageError::Auth("validate_ids_credentials requires mme_login first".into())
        })?;
        let user_id = ck
            .ids_realm_user_id
            .as_deref()
            .or(ck.ids_profile_id.as_deref())
            .ok_or_else(|| IMessageError::Auth("MME session missing IDS user id".into()))?;
        let auth_token = ck
            .ids_auth_token
            .as_deref()
            .ok_or_else(|| IMessageError::Auth("MME session missing IDS auth token".into()))?;
        self.ids_client()
            .validate_credentials(user_id, auth_token, push_cert_der, None)
    }

    /// Build a [`crate::cloudkit::CloudKitClient`] for Messages-in-iCloud
    /// (`com.apple.messages.cloud` / `com.apple.imagent`).
    pub fn cloudkit_messages_client(&self) -> Result<crate::cloudkit::CloudKitClient> {
        let ck = self
            .ck
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("CloudKit requires mme_login first".into()))?;
        Ok(crate::cloudkit::CloudKitClient::new(ck))
    }

    /// Build a [`crate::cloudkit::CloudKitClient`] for iCloud Photos.
    pub fn cloudkit_photos_client(&self) -> Result<crate::cloudkit::CloudKitClient> {
        let ck = self
            .ck
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("CloudKit requires mme_login first".into()))?;
        Ok(crate::cloudkit::CloudKitClient::for_photos(ck))
    }

    /// Build a [`crate::cloudkit::CloudKitClient`] for iCloud Keychain / Cuttlefish.
    pub fn cloudkit_keychain_client(&self) -> Result<crate::cloudkit::CloudKitClient> {
        let ck = self
            .ck
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("CloudKit requires mme_login first".into()))?;
        Ok(crate::cloudkit::CloudKitClient::with_container(
            ck,
            "com.apple.security.keychain",
            "com.apple.security.cuttlefish",
        ))
    }

    /// Build a [`crate::cloudkit::CloudKitClient`] for iMessage Name & Photo Sharing
    /// (`com.apple.messages.nicknames`, Public database).
    pub fn cloudkit_nicknames_client(&self) -> Result<crate::cloudkit::CloudKitClient> {
        let ck = self
            .ck
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("CloudKit requires mme_login first".into()))?;
        Ok(crate::cloudkit::CloudKitClient::for_nicknames(ck))
    }

    /// Open a persistent [`crate::store::LocalStore`] in `dir`, loading any
    /// cached `IdsServerBag` into this `Client`.
    pub fn open_store(&mut self, dir: &std::path::Path) -> Result<crate::store::LocalStore> {
        let store = crate::store::LocalStore::open(dir)?;
        if self.ids_bag.is_none() {
            if let Some(bag) = store.ids_bag() {
                self.ids_bag = Some(bag.clone());
            }
        }
        Ok(store)
    }

    /// The GrandSlam login session, when logged in.
    pub fn login_session(&self) -> Option<&LoginSession> {
        self.login.as_ref()
    }

    /// The CloudKit session, after [`Client::mme_login`].
    pub fn cloudkit_session(&self) -> Option<&CloudKitSession> {
        self.ck.as_ref()
    }

    /// GrandSlam SRP login. On `NeedsTwoFactor` the partial session is
    /// retained; call [`Client::trigger_2fa`], [`Client::submit_2fa`], and
    /// then this again.
    pub fn login(
        &mut self,
        email: &str,
        password: &str,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<AuthOutcome> {
        let session = self.gs.login(email, password, anisette)?;
        let outcome = if session.needs_2fa {
            AuthOutcome::NeedsTwoFactor
        } else {
            AuthOutcome::LoggedIn
        };
        self.login = Some(session);
        // A fresh GSA login invalidates the delegate tokens derived from
        // the old one; a stale CloudKit session must not survive.
        self.ck = None;
        Ok(outcome)
    }

    /// Trigger the trusted-device 2FA push for the retained session.
    pub fn trigger_2fa(&mut self, anisette: &mut dyn AnisetteProvider) -> Result<()> {
        let session = self
            .login
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("2FA without a login session".into()))?;
        self.gs.trigger_2fa(session, anisette)
    }

    /// Submit the 6-digit code from the trusted device.
    pub fn submit_2fa(&mut self, code: &str, anisette: &mut dyn AnisetteProvider) -> Result<()> {
        let session = self
            .login
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("2FA without a login session".into()))?;
        self.gs.submit_2fa(code, session, anisette)
    }

    /// MME delegate login: converts the GrandSlam service tokens into a
    /// cloudKitToken + mmeAuthToken. `client_id` is the device UUID the
    /// anisette headers and register body share (see
    /// `ids::DeviceIdentity`).
    pub fn mme_login(
        &mut self,
        email: &str,
        client_id: &str,
        anisette: &mut dyn AnisetteProvider,
    ) -> Result<&CloudKitSession> {
        let login = self
            .login
            .as_ref()
            .ok_or_else(|| IMessageError::Auth("MME login before GSA login".into()))?;
        if login.needs_2fa {
            return Err(IMessageError::Auth(
                "MME login before 2FA completes".into(),
            ));
        }
        let session = self
            .mme
            .delegate_login(email, login, client_id, anisette)?;
        Ok(self.ck.insert(session))
    }

    /// Persist the login + CloudKit sessions atomically (0600, temp file +
    /// rename on unix). Messenger state has its own dumps
    /// (`Messenger::dump_tetra_sessions`, `dump_ec_counters`,
    /// `dump_ec_recv_windows`) persisted by the caller.
    pub fn save_state(&self, path: &std::path::Path) -> Result<()> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let value = serde_json::json!({
            "login": self.login.as_ref().map(|l| serde_json::json!({
                "dsid": l.dsid,
                "adsid": l.adsid,
                "idms_token": l.idms_token,
                "pet_token": l.pet_token,
                "session_key": b64.encode(&l.session_key),
                "cookie": l.cookie,
                "service_tokens": l.service_tokens.iter()
                    .map(|(k, v)| (k.clone(), b64.encode(v)))
                    .collect::<std::collections::HashMap<_, _>>(),
                "needs_2fa": l.needs_2fa,
                "identity_token": l.identity_token,
            })),
            "cloudkit": self.ck.as_ref().map(|c| serde_json::json!({
                "cloud_kit_token": c.cloud_kit_token,
                "mme_auth_token": c.mme_auth_token,
                "dsid": c.dsid,
                "gateway_url": c.gateway_url,
                "ids_auth_token": c.ids_auth_token,
                "ids_profile_id": c.ids_profile_id,
                "ids_realm_user_id": c.ids_realm_user_id,
                "escrow_proxy_url": c.escrow_proxy_url,
                "contacts_url": c.contacts_url,
            })),
        });
        let mut text = serde_json::to_string(&value)
            .map_err(|e| IMessageError::Auth(format!("client state encode: {e}")))?;
        let res = write_atomic_0600(path, text.as_bytes());
        zeroize::Zeroize::zeroize(&mut text);
        res
    }

    /// Restore sessions written by [`Client::save_state`]. Returns false
    /// when no state file exists.
    pub fn load_state(&mut self, path: &std::path::Path) -> Result<bool> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(IMessageError::Auth(format!("client state read: {e}"))),
        };
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| IMessageError::Auth(format!("client state decode: {e}")))?;
        zeroize::Zeroize::zeroize(&mut text);
        // Build both sessions fully before assigning either: a malformed
        // file must not leave a half-loaded client behind.
        let mut new_login = None;
        let mut new_ck = None;
        if let Some(l) = value.get("login").filter(|v| !v.is_null()) {
            let strf = |k: &str| {
                l[k].as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| IMessageError::Auth(format!("login.{k} missing")))
            };
            let session_key = b64
                .decode(strf("session_key")?)
                .map_err(|e| IMessageError::Auth(format!("session_key b64: {e}")))?;
            let service_tokens = l["service_tokens"]
                .as_object()
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| {
                            v.as_str()
                                .and_then(|s| b64.decode(s).ok())
                                .map(|b| (k.clone(), b))
                        })
                        .collect()
                })
                .unwrap_or_default();
            new_login = Some(LoginSession {
                dsid: strf("dsid")?,
                adsid: strf("adsid")?,
                idms_token: strf("idms_token")?,
                pet_token: strf("pet_token")?,
                session_key,
                cookie: strf("cookie")?,
                service_tokens,
                needs_2fa: l["needs_2fa"].as_bool().unwrap_or(false),
                identity_token: strf("identity_token")?,
            });
        }
        if let Some(c) = value.get("cloudkit").filter(|v| !v.is_null()) {
            let strf = |k: &str| {
                c[k].as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| IMessageError::Auth(format!("cloudkit.{k} missing")))
            };
            new_ck = Some(CloudKitSession {
                cloud_kit_token: strf("cloud_kit_token")?,
                mme_auth_token: strf("mme_auth_token")?,
                dsid: strf("dsid")?,
                gateway_url: strf("gateway_url")?,
                ids_auth_token: c["ids_auth_token"]
                    .as_str()
                    .map(str::to_owned),
                ids_profile_id: c["ids_profile_id"]
                    .as_str()
                    .map(str::to_owned),
                ids_realm_user_id: c["ids_realm_user_id"]
                    .as_str()
                    .map(str::to_owned),
                escrow_proxy_url: c["escrow_proxy_url"]
                    .as_str()
                    .map(str::to_owned),
                contacts_url: c["contacts_url"]
                    .as_str()
                    .map(str::to_owned),
            });
        }
        self.login = new_login;
        self.ck = new_ck;
        Ok(true)
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// Create the parent directory of `path` when it names one. A bare
/// filename has parent `""`, which create_dir_all rejects with ENOENT.
fn ensure_parent_dir(path: &std::path::Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| IMessageError::Auth(format!("client state dir: {e}")))?;
        }
    }
    Ok(())
}

/// Write bytes to `path` with mode 0600 from the start via temp + rename
/// (unix), plain write elsewhere.
fn write_atomic_0600(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        ensure_parent_dir(path)?;
        // Unique temp name + O_EXCL: a pre-created or concurrent temp file
        // must not be truncated into the state path.
        let tmp = path.with_extension(format!("clientstate-{}-tmp", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Auth(format!("client state open: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| IMessageError::Auth(format!("client state write: {e}")))?;
        file.sync_all()
            .map_err(|e| IMessageError::Auth(format!("client state sync: {e}")))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| IMessageError::Auth(format!("client state rename: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
            .map_err(|e| IMessageError::Auth(format!("client state write: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip_preserves_sessions() {
        let dir = std::env::temp_dir().join(format!(
            "imsg-client-state-test-{}",
            std::process::id()
        ));
        let path = dir.join("state.json");
        let mut client = Client::new();
        client.login = Some(LoginSession {
            dsid: "12345678".into(),
            adsid: "adsid-value".into(),
            idms_token: "idms".into(),
            pet_token: "pet".into(),
            session_key: vec![7u8; 32],
            cookie: "cookie".into(),
            service_tokens: std::collections::HashMap::from([
                ("com.apple.madrid".to_string(), vec![1u8; 8]),
            ]),
            needs_2fa: false,
            identity_token: "identity".into(),
        });
        client.ck = Some(CloudKitSession {
            cloud_kit_token: "cktoken".into(),
            mme_auth_token: "mmetoken".into(),
            dsid: "12345678".into(),
            gateway_url: "https://gateway.icloud.com/ckdatabase/api/client".into(),
            ids_auth_token: Some("ids".into()),
            ids_profile_id: None,
            ids_realm_user_id: Some("realm".into()),
            escrow_proxy_url: None,
            contacts_url: Some("https://p172-contacts.icloud.com:443".into()),
        });
        client.save_state(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "state file must be 0600");
        }
        let mut restored = Client::new();
        assert!(restored.load_state(&path).unwrap());
        let login = restored.login_session().unwrap();
        assert_eq!(login.dsid, "12345678");
        assert_eq!(login.session_key, vec![7u8; 32]);
        assert_eq!(
            login.service_tokens["com.apple.madrid"],
            vec![1u8; 8]
        );
        let ck = restored.cloudkit_session().unwrap();
        assert_eq!(ck.cloud_kit_token, "cktoken");
        assert_eq!(ck.ids_auth_token.as_deref(), Some("ids"));
        assert!(ck.ids_profile_id.is_none());
        assert_eq!(
            ck.contacts_url.as_deref(),
            Some("https://p172-contacts.icloud.com:443")
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn ensure_parent_accepts_bare_filenames() {
        // Regression: parent() of "state.json" is "" and create_dir_all("")
        // fails with ENOENT. Tested without chdir: changing the process
        // working directory races parallel tests using relative fixtures.
        super::ensure_parent_dir(std::path::Path::new("state.json")).unwrap();
        super::ensure_parent_dir(std::path::Path::new("a/b/state.json")).ok();
    }

    #[test]
    fn client_cloudkit_and_store_helpers_enforce_session_and_load_bag() {
        let mut c = Client::new();
        assert!(c.cloudkit_messages_client().is_err());
        assert!(c.cloudkit_photos_client().is_err());
        assert!(c.cloudkit_keychain_client().is_err());
        assert!(c.get_handles().is_err());

        let dir = std::env::temp_dir().join(format!("imsg-client-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = c.open_store(&dir).unwrap();
        store.set_sync_token("z", b"tok");
        store.save().unwrap();
        let reopened = c.open_store(&dir).unwrap();
        assert_eq!(reopened.sync_token("z").as_deref(), Some(&b"tok"[..]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
