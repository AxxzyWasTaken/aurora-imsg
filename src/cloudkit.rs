//! Apple CloudKit (`CloudKit.framework` / `cloudd`) protobuf RPC client.
//!
//! Speaks Apple's length-delimited `CKDP` protobuf protocol (`proto/apple_cloudkit.proto`)
//! over `gateway.icloud.com` (`ckdatabasews` / `ckcodews`) with fresh per-request
//! Anisette headers, strict Apple URL validation, `redirects(0)`, and bounded reads.

use crate::anisette::{AnisetteData, AnisetteProvider};
use crate::cloudkit_proto as ckdp;
use crate::error::{IMessageError, Result};
use crate::mme::CloudKitSession;
use base64::Engine as _;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use prost::Message;
use rand::RngCore;
use std::io::{Read as _, Write as _};
use zeroize::Zeroizing;

/// Default CloudKit database gateway base URL.
pub const DEFAULT_DATABASE_URL: &str = "https://gateway.icloud.com/ckdatabase/api/client";

/// Default CloudKit Code (DirectPCS / Cuttlefish `code/invoke`) gateway URL.
pub const DEFAULT_CODE_URL: &str = "https://gateway.icloud.com/ckcoderouter/api/client";

/// CloudKit container initialization URL on `setup.icloud.com`.
pub const CK_APP_INIT_URL: &str = "https://setup.icloud.com/setup/ck/v1/ckAppInit";

/// Container and bundle identifiers for Messages in iCloud.
pub const CONTAINER_MESSAGES: &str = "com.apple.messages.cloud";
pub const BUNDLE_MESSAGES: &str = "com.apple.imagent";

/// Container identifier for iMessage Name & Photo Sharing (Public database).
pub const CONTAINER_NICKNAMES: &str = "com.apple.messages.nicknames";

/// Container and bundle identifiers for iCloud Photos.
pub const CONTAINER_PHOTOS: &str = "com.apple.photos.cloud";
pub const BUNDLE_PHOTOS: &str = "com.apple.cloudphotod";

/// Container and bundle identifiers for iCloud Keychain / Cuttlefish.
pub const CONTAINER_KEYCHAIN: &str = "com.apple.security.keychain";
pub const BUNDLE_KEYCHAIN: &str = "com.apple.security.cuttlefish";
/// Bundle identifier used for CKKS record/zone sync inside `com.apple.security.keychain`.
pub const BUNDLE_SECURITYD: &str = "com.apple.securityd";

/// CloudKit protobuf Content-Type header matching Apple's `CloudKitDaemon`.
const CK_PROTO_CONTENT_TYPE: &str =
    "application/x-protobuf; desc=\"https://gateway.icloud.com:443/static/protobuf/CloudDB/CloudDBClient.desc\"; messageType=RequestOperation; delimited=true";

/// Maximum CloudKit HTTP response size (32 MiB).
pub const MAX_CLOUDKIT_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of length-delimited `ResponseOperation` frames decoded per response.
const MAX_RESPONSE_FRAMES: usize = 4096;

/// One record change returned by [`CloudKitClient::retrieve_changes`].
#[derive(Clone, Debug)]
pub struct RecordChangeEntry {
    pub record_id: String,
    pub record_type: String,
    pub etag: String,
    pub change_type: i32,
    pub record: Option<ckdp::Record>,
}

/// One page of zone record changes returned by [`CloudKitClient::retrieve_changes`].
#[derive(Clone, Debug)]
pub struct RetrieveChangesPage {
    pub changes: Vec<RecordChangeEntry>,
    pub continuation_token: Option<Vec<u8>>,
    pub status: i32,
}

/// One changed zone entry returned by [`CloudKitClient::retrieve_zone_changes`].
#[derive(Clone, Debug)]
pub struct ChangedZoneInfo {
    pub zone_name: String,
    pub owner_id: String,
    pub change_type: i32,
    pub delete_type: i32,
}

/// One page of zone changes returned by [`CloudKitClient::retrieve_zone_changes`].
#[derive(Clone, Debug)]
pub struct ZoneChangesPage {
    pub changed_zones: Vec<ChangedZoneInfo>,
    pub continuation_token: Option<Vec<u8>>,
    pub status: i32,
}

/// One viable or partially-viable Cuttlefish escrow bottle returned by
/// `Cuttlefish/fetchViableBottles`.
#[derive(Clone, Debug)]
pub struct ViableBottle {
    /// Cuttlefish `EscrowPair.escrowRecordID` (typically matches `GETRECORDS` `label` or `bottleID`).
    pub escrow_record_id: String,
    /// Bottle UUID from `Bottle.bottleID` or decoded inner `OTBottle.bottleID`.
    pub bottle_id: String,
    /// Peer ID (`SHA256:...`) from `Bottle.peerID` or decoded inner `OTBottle.peerID`.
    pub peer_id: String,
    /// Raw serialized `OTBottle` protobuf bytes (`Bottle.bottle`, field 2).
    pub ot_bottle_bytes: Vec<u8>,
    /// Escrowed signing SPKI public key from outer `Bottle.escrowedSigningKey` (field 3).
    pub escrowed_signing_spki: Option<Vec<u8>>,
    /// Escrowed key signature from outer `Bottle.escrowedKeySignature` (field 4).
    pub escrowed_key_signature: Option<Vec<u8>>,
    /// Peer key signature from outer `Bottle.peerKeySignature` (field 5).
    pub peer_key_signature: Option<Vec<u8>>,
    /// Full outer `Bottle` protobuf envelope when present.
    pub bottle: Option<ckdp::Bottle>,
    /// `true` when returned in `partiallyViableBottles` rather than `viableBottles`.
    pub partially_viable: bool,
}

/// Encode a `Cuttlefish/fetchViableBottles` request payload (`source = 1` / iCloud,
/// with optional `Metrics` carrying `flowID` and `deviceSessionID`).
///
/// When both `flow_id` and `device_session_id` are empty, encodes `source = 1`
/// and empty `metrics` (`08 01 12 00`), matching Apple's live Cuttlefish wire format.
pub fn encode_fetch_viable_bottles_request(flow_id: &str, device_session_id: &str) -> Vec<u8> {
    let req = ckdp::CuttlefishFetchViableBottleRequest {
        source: Some(1),
        metrics: Some(ckdp::Metrics {
            device_session_id: (!device_session_id.is_empty())
                .then(|| device_session_id.to_string()),
            flow_id: (!flow_id.is_empty()).then(|| flow_id.to_string()),
        }),
    };
    req.encode_to_vec()
}

/// Parse a `Cuttlefish/fetchViableBottles` response payload into [`ViableBottle`]
/// entries covering both `viableBottles` (field 1) and `partiallyViableBottles` (field 2).
pub fn parse_viable_bottles_response(raw: &[u8]) -> Result<Vec<ViableBottle>> {
    let resp = ckdp::CuttlefishFetchViableBottleResponse::decode(raw).map_err(|e| {
        IMessageError::CloudKit(format!("Cuttlefish fetchViableBottles decode: {e}"))
    })?;
    let mut out = Vec::with_capacity(
        resp.viable_bottles.len() + resp.partially_viable_bottles.len(),
    );
    let mut push_pair = |pair: ckdp::CuttlefishEscrowPair, partially_viable: bool| {
        let escrow_record_id = pair.escrow_record_id.unwrap_or_default();
        let bottle_opt = pair.bottle;
        let ot_bottle_bytes = bottle_opt
            .as_ref()
            .and_then(|b| b.bottle.clone())
            .unwrap_or_default();
        let inner_ot = (!ot_bottle_bytes.is_empty())
            .then(|| ckdp::OtBottle::decode(ot_bottle_bytes.as_slice()).ok())
            .flatten();
        let bottle_id = bottle_opt
            .as_ref()
            .and_then(|b| b.bottle_id.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| inner_ot.as_ref().and_then(|o| o.bottle_id.clone()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| escrow_record_id.clone());
        let peer_id = bottle_opt
            .as_ref()
            .and_then(|b| b.peer_id.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| inner_ot.as_ref().and_then(|o| o.peer_id.clone()))
            .unwrap_or_default();
        let escrowed_signing_spki = bottle_opt
            .as_ref()
            .and_then(|b| b.escrowed_signing_key.clone())
            .filter(|b| !b.is_empty())
            .or_else(|| {
                inner_ot
                    .as_ref()
                    .and_then(|o| o.escrowed_signing_key.clone())
                    .filter(|b| !b.is_empty())
            });
        let escrowed_key_signature = bottle_opt
            .as_ref()
            .and_then(|b| b.escrowed_key_signature.clone())
            .filter(|b| !b.is_empty());
        let peer_key_signature = bottle_opt
            .as_ref()
            .and_then(|b| b.peer_key_signature.clone())
            .filter(|b| !b.is_empty());
        out.push(ViableBottle {
            escrow_record_id,
            bottle_id,
            peer_id,
            ot_bottle_bytes,
            escrowed_signing_spki,
            escrowed_key_signature,
            peer_key_signature,
            bottle: bottle_opt,
            partially_viable,
        });
    };
    for pair in resp.viable_bottles {
        push_pair(pair, false);
    }
    for pair in resp.partially_viable_bottles {
        push_pair(pair, true);
    }
    Ok(out)
}

/// Encode a `Cuttlefish/fetchRecoverableTLKShares` request for `peer_id`.
pub fn encode_fetch_recoverable_tlk_shares_request(peer_id: &str) -> Vec<u8> {
    ckdp::CuttlefishFetchRecoverableTlkSharesRequest {
        for_peer: Some(peer_id.to_string()),
    }
    .encode_to_vec()
}

/// Parse a `Cuttlefish/fetchRecoverableTLKShares` response into
/// `(tlk_share_records, synckey_records)` tagged with their view/service name.
pub fn parse_recoverable_tlk_shares_response(
    raw: &[u8],
) -> Result<(Vec<(String, ckdp::Record)>, Vec<(String, ckdp::Record)>)> {
    let resp = ckdp::CuttlefishFetchRecoverableTlkSharesResponse::decode(raw).map_err(|e| {
        IMessageError::CloudKit(format!("Cuttlefish fetchRecoverableTLKShares decode: {e}"))
    })?;
    let mut shares = Vec::new();
    let mut synckeys = Vec::new();
    for entry in resp.shares {
        let service = entry.service.unwrap_or_default();
        if let Some(rec) = entry.share.and_then(|r| r.inner) {
            shares.push((service.clone(), rec));
        }
        if let Some(vk) = entry.viewkeys {
            for rec in [vk.tlk, vk.class_a, vk.class_c]
                .into_iter()
                .flatten()
                .filter_map(|r| r.inner)
            {
                synckeys.push((service.clone(), rec));
            }
        }
    }
    Ok((shares, synckeys))
}

fn maybe_gunzip(raw: Vec<u8>) -> Result<Vec<u8>> {
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let mut decoder = GzDecoder::new(raw.as_slice());
        let mut out = Vec::new();
        decoder
            .by_ref()
            .take((MAX_CLOUDKIT_RESPONSE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| IMessageError::CloudKit(format!("CloudKit gzip decompress: {e}")))?;
        if out.len() > MAX_CLOUDKIT_RESPONSE_BYTES {
            return Err(IMessageError::CloudKit(
                "CloudKit decompressed response exceeded size limit".into(),
            ));
        }
        return Ok(out);
    }
    Ok(raw)
}

fn gzip_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(raw)
        .map_err(|e| IMessageError::CloudKit(format!("CloudKit gzip compress: {e}")))?;
    encoder
        .finish()
        .map_err(|e| IMessageError::CloudKit(format!("CloudKit gzip finish: {e}")))
}

fn random_operation_id() -> String {
    let mut buf = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode_upper(buf)
}

/// Encode a single CloudKit `RequestOperation` with a protobuf varint length prefix.
pub fn encode_delimited_request(op: &ckdp::RequestOperation) -> Vec<u8> {
    op.encode_length_delimited_to_vec()
}

/// Decode one or more length-delimited `ResponseOperation` messages from a CloudKit
/// binary protobuf HTTP response body.
pub fn decode_delimited_responses(bytes: &[u8]) -> Result<Vec<ckdp::ResponseOperation>> {
    let mut cursor = bytes;
    let mut out = Vec::new();
    while !cursor.is_empty() {
        if out.len() >= MAX_RESPONSE_FRAMES {
            return Err(IMessageError::CloudKit(
                "CloudKit response exceeded maximum frame count".into(),
            ));
        }
        let len = read_varint_usize(&mut cursor)?;
        if len > cursor.len() {
            return Err(IMessageError::CloudKit(format!(
                "CloudKit delimited frame length {len} exceeds remaining {} bytes",
                cursor.len()
            )));
        }
        let frame = &cursor[..len];
        cursor = &cursor[len..];
        let msg = ckdp::ResponseOperation::decode(frame).map_err(|e| {
            IMessageError::CloudKit(format!("CloudKit ResponseOperation decode: {e}"))
        })?;
        out.push(msg);
    }
    Ok(out)
}

fn read_varint_usize(input: &mut &[u8]) -> Result<usize> {
    let mut acc: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let Some((&b, rest)) = input.split_first() else {
            return Err(IMessageError::CloudKit(
                "truncated varint length prefix in CloudKit response".into(),
            ));
        };
        *input = rest;
        if shift >= 64 {
            return Err(IMessageError::CloudKit("CloudKit varint overflow".into()));
        }
        acc |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return usize::try_from(acc)
                .map_err(|_| IMessageError::CloudKit("CloudKit frame length overflow".into()));
        }
        shift += 7;
    }
    Err(IMessageError::CloudKit(
        "unterminated varint length prefix in CloudKit response".into(),
    ))
}

fn check_response_result(resp: &ckdp::ResponseOperation) -> Result<()> {
    let Some(res) = &resp.result else {
        return Ok(());
    };
    if res.code != Some(ckdp::response_operation::result::Code::Success as i32) {
        let err = res.error.as_ref();
        let code = err
            .and_then(|e| e.client_error.as_ref())
            .and_then(|c| c.r#type)
            .unwrap_or(res.code.unwrap_or(0));
        let key = err
            .and_then(|e| e.error_key.as_deref())
            .unwrap_or("");
        let desc = err
            .and_then(|e| e.error_description.as_deref())
            .unwrap_or("unknown CloudKit error");
        return Err(IMessageError::CloudKit(format!(
            "CloudKit RPC error (code={code}, key={key}): {desc}"
        )));
    }
    Ok(())
}

fn build_zone_identifier(zone_name: &str, owner_id: &str) -> ckdp::RecordZoneIdentifier {
    ckdp::RecordZoneIdentifier {
        value: Some(ckdp::Identifier {
            name: Some(zone_name.to_string()),
            r#type: Some(ckdp::identifier::Type::RecordZone as i32),
        }),
        owner_identifier: if owner_id.is_empty() {
            None
        } else {
            Some(ckdp::Identifier {
                name: Some(owner_id.to_string()),
                r#type: Some(ckdp::identifier::Type::User as i32),
            })
        },
        environment: Some(ckdp::request_operation::header::ContainerEnvironment::Production as i32),
    }
}

/// CloudKit database scope (`Private` by default; `Public` for shared public
/// containers such as `com.apple.messages.nicknames`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DatabaseScope {
    #[default]
    Private,
    Public,
}

/// Blocking CloudKit protobuf RPC client (`CloudKit.framework`).
pub struct CloudKitClient {
    agent: ureq::Agent,
    session: CloudKitSession,
    container: String,
    bundle: String,
    scope: DatabaseScope,
    database_url: String,
    code_url: String,
    user_token: Zeroizing<String>,
    owner_id: String,
    device_id: String,
    app_config_version: u64,
    global_config_version: u64,
}

impl std::fmt::Debug for CloudKitClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudKitClient")
            .field("container", &self.container)
            .field("bundle", &self.bundle)
            .field("database_url", &self.database_url)
            .field("owner_id", &self.owner_id)
            .field("dsid", &self.session.dsid)
            .finish()
    }
}

fn normalize_cloudkit_base_url(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.ends_with("/api/client") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/api/client")
    }
}

impl CloudKitClient {
    /// Create a CloudKit client for Messages in iCloud (`com.apple.messages.cloud`).
    pub fn new(session: &CloudKitSession) -> Self {
        Self::with_container(session, CONTAINER_MESSAGES, BUNDLE_MESSAGES)
    }

    /// Create a CloudKit client for iCloud Photos (`com.apple.photos.cloud`).
    pub fn for_photos(session: &CloudKitSession) -> Self {
        Self::with_container(session, CONTAINER_PHOTOS, BUNDLE_PHOTOS)
    }

    /// Create a CloudKit client for iCloud Keychain / Cuttlefish (`com.apple.security.keychain`).
    pub fn for_keychain(session: &CloudKitSession) -> Self {
        Self::with_container(session, CONTAINER_KEYCHAIN, BUNDLE_KEYCHAIN)
    }

    /// Create a CloudKit client for CKKS record sync on `com.apple.security.keychain`
    /// using Apple's `com.apple.securityd` bundle identifier.
    pub fn for_keychain_ckks(session: &CloudKitSession) -> Self {
        Self::with_container(session, CONTAINER_KEYCHAIN, BUNDLE_SECURITYD)
    }

    /// Create a CloudKit client for iMessage Name & Photo Sharing
    /// (`com.apple.messages.nicknames`, `DatabaseScope::Public`).
    pub fn for_nicknames(session: &CloudKitSession) -> Self {
        Self::with_container(session, CONTAINER_NICKNAMES, BUNDLE_MESSAGES)
            .with_scope(DatabaseScope::Public)
    }

    /// Override the CloudKit database scope (`Private` or `Public`).
    pub fn with_scope(mut self, scope: DatabaseScope) -> Self {
        self.scope = scope;
        self
    }

    /// Active CloudKit database scope.
    pub fn database_scope(&self) -> DatabaseScope {
        self.scope
    }

    /// Clone this initialized CloudKit client (preserving `owner_id`, `user_token`,
    /// discovered endpoints, and `device_id`) with a different application bundle ID.
    pub fn with_bundle(&self, bundle: &str) -> Self {
        Self {
            agent: crate::tls::apple_no_redirect_agent(),
            session: self.session.clone(),
            container: self.container.clone(),
            bundle: bundle.to_string(),
            scope: self.scope,
            database_url: self.database_url.clone(),
            code_url: self.code_url.clone(),
            user_token: self.user_token.clone(),
            owner_id: self.owner_id.clone(),
            device_id: self.device_id.clone(),
            app_config_version: self.app_config_version,
            global_config_version: self.global_config_version,
        }
    }

    /// Create a CloudKit client targeting an arbitrary container and bundle ID.
    pub fn with_container(session: &CloudKitSession, container: &str, bundle: &str) -> Self {
        let database_url = if !session.gateway_url.trim().is_empty()
            && crate::mmcs::validate_apple_mmcs_url(&session.gateway_url, false).is_ok()
        {
            normalize_cloudkit_base_url(&session.gateway_url)
        } else {
            DEFAULT_DATABASE_URL.to_string()
        };
        Self {
            agent: crate::tls::apple_no_redirect_agent(),
            session: session.clone(),
            container: container.to_string(),
            bundle: bundle.to_string(),
            scope: DatabaseScope::Private,
            database_url,
            code_url: DEFAULT_CODE_URL.to_string(),
            user_token: Zeroizing::new(session.cloud_kit_token.clone()),
            owner_id: String::new(),
            device_id: String::new(),
            app_config_version: 1,
            global_config_version: 1,
        }
    }

    /// Alias for [`Self::with_container`].
    pub fn for_container(session: &CloudKitSession, container: &str, bundle: &str) -> Self {
        Self::with_container(session, container, bundle)
    }

    /// CloudKit private-database owner identifier (`_...`), populated by [`Self::ck_app_init`].
    pub fn owner_id(&self) -> String {
        if !self.owner_id.is_empty() {
            self.owner_id.clone()
        } else {
            format!("_{}", self.session.dsid)
        }
    }

    /// Active CloudKit container identifier.
    pub fn container(&self) -> &str {
        &self.container
    }

    /// Active application bundle identifier.
    pub fn bundle(&self) -> &str {
        &self.bundle
    }

    /// Active CloudKit database gateway base URL.
    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    /// Active CloudKit Code gateway base URL.
    pub fn code_url(&self) -> &str {
        &self.code_url
    }

    /// Account DSID associated with this session.
    pub fn dsid(&self) -> &str {
        &self.session.dsid
    }

    fn apply_anisette_headers(mut req: ureq::Request, ani: &AnisetteData) -> ureq::Request {
        req = req
            .set("X-Apple-I-MD", &ani.one_time_password)
            .set("X-Apple-I-MD-M", &ani.machine_id)
            .set("X-Apple-I-MD-RINFO", &ani.routing_info_decimal())
            .set("X-Apple-I-MD-LU", &ani.local_user_uuid)
            .set("X-Mme-Device-Id", &ani.device_id)
            .set("X-Apple-I-Client-Time", &ani.client_time)
            .set("X-MMe-Client-Info", &ani.client_info_or_default());
        if !ani.timezone.is_empty() {
            req = req.set("X-Apple-I-TimeZone", &ani.timezone);
        }
        if !ani.locale.is_empty() {
            req = req.set("X-Apple-Locale", &ani.locale);
        }
        if !ani.serial_number.is_empty() {
            req = req.set("X-Apple-I-SRL-NO", &ani.serial_number);
        }
        req
    }

    fn read_bounded_body(resp: ureq::Response) -> Result<Vec<u8>> {
        if let Some(cl) = resp
            .header("Content-Length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            if cl > MAX_CLOUDKIT_RESPONSE_BYTES {
                return Err(IMessageError::CloudKit(format!(
                    "CloudKit response Content-Length {cl} exceeds limit"
                )));
            }
        }
        let mut buf = Vec::new();
        resp.into_reader()
            .take((MAX_CLOUDKIT_RESPONSE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| IMessageError::Network(format!("CloudKit read body: {e}")))?;
        if buf.len() > MAX_CLOUDKIT_RESPONSE_BYTES {
            return Err(IMessageError::CloudKit(
                "CloudKit response exceeded size limit".into(),
            ));
        }
        Ok(buf)
    }

    /// Initialize this CloudKit container session via `ckAppInit` using the account's
    /// `mmeAuthToken` and fresh [`AnisetteData`], discovering `ckdatabasews`, `ckcodews`,
    /// `owner_id`, and container-scoped `user_token`.
    pub fn ck_app_init(&mut self, mme_auth_token: &str, anisette: &AnisetteData) -> Result<()> {
        self.device_id = anisette.device_id.clone();
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{mme_auth_token}", self.session.dsid));
        let url = format!(
            "{CK_APP_INIT_URL}?container={}&environment=production",
            self.container
        );
        crate::mmcs::validate_apple_mmcs_url(&url, false)?;

        let req = Self::apply_anisette_headers(self.agent.get(&url), anisette)
            .set("Authorization", &format!("Basic {basic}"))
            .set("Accept", "application/json")
            .set("X-Apple-CloudKit-Bundle-Id", &self.bundle)
            .set("X-Apple-CloudKit-Container-Id", &self.container)
            .set("X-Apple-Request-UUID", &crate::mmcs::random_uuid_v4())
            .set(
                "User-Agent",
                "CloudKitDaemon/2100 CFNetwork/1408.0.4 Darwin/22.5.0",
            );

        let resp = req
            .call()
            .map_err(|e| IMessageError::CloudKit(format!("ckAppInit HTTP: {e}")))?;
        let raw = maybe_gunzip(Self::read_bounded_body(resp)?)?;
        self.apply_ck_app_init_payload(&raw)
    }

    /// Parse a JSON or plist `ckAppInit` payload and update endpoints, `owner_id`, and token.
    pub(crate) fn apply_ck_app_init_payload(&mut self, raw: &[u8]) -> Result<()> {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw) {
            if let Some(owner) = val
                .get("cloudKitUserId")
                .or_else(|| val.get("ownerRecordName"))
                .or_else(|| val.get("userRecordName"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                self.owner_id = owner.to_string();
            }
            if let Some(tok) = val
                .get("cloudKitToken")
                .or_else(|| val.get("userToken"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                self.user_token = Zeroizing::new(tok.to_string());
            }
            if let Some(db_url) = val
                .get("ckdatabasews")
                .and_then(|v| v.get("url").or(Some(v)))
                .or_else(|| val.get("cloudKitDatabaseUrl"))
                .or_else(|| val.get("url"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                crate::mmcs::validate_apple_mmcs_url(db_url, false)?;
                self.database_url = normalize_cloudkit_base_url(db_url);
            }
            if let Some(code_url) = val
                .get("ckcoderouter")
                .or_else(|| val.get("ckcodews"))
                .and_then(|v| v.get("url").or(Some(v)))
                .or_else(|| val.get("cloudKitCodeUrl"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                crate::mmcs::validate_apple_mmcs_url(code_url, false)?;
                if code_url.contains("ckcoderouter") {
                    self.code_url = normalize_cloudkit_base_url(code_url);
                }
            }
            return Ok(());
        }

        if let Ok(plist_val) = plist::from_bytes::<plist::Value>(raw) {
            if let Some(dict) = plist_val.as_dictionary() {
                if let Some(owner) = dict
                    .get("cloudKitUserId")
                    .or_else(|| dict.get("ownerRecordName"))
                    .and_then(plist::Value::as_string)
                    .filter(|s| !s.is_empty())
                {
                    self.owner_id = owner.to_string();
                }
                if let Some(tok) = dict
                    .get("cloudKitToken")
                    .or_else(|| dict.get("userToken"))
                    .and_then(plist::Value::as_string)
                    .filter(|s| !s.is_empty())
                {
                    self.user_token = Zeroizing::new(tok.to_string());
                }
                if let Some(db_url) = dict
                    .get("cloudKitDatabaseUrl")
                    .or_else(|| dict.get("url"))
                    .and_then(plist::Value::as_string)
                    .filter(|s| !s.is_empty())
                {
                    crate::mmcs::validate_apple_mmcs_url(db_url, false)?;
                    self.database_url = normalize_cloudkit_base_url(db_url);
                }
                return Ok(());
            }
        }

        Err(IMessageError::CloudKit(
            "ckAppInit response was neither valid JSON nor plist".into(),
        ))
    }

    fn build_request_header(&self, ani: &AnisetteData, request_uuid: &str) -> ckdp::request_operation::Header {
        let (hw, ver, _build) = crate::ids::device_hw_ver_build();
        let dev_id = if !ani.device_id.is_empty() {
            ani.device_id.clone()
        } else {
            self.device_id.clone()
        };
        ckdp::request_operation::Header {
            user_token: None,
            application_container: Some(self.container.clone()),
            application_bundle: Some(self.bundle.clone()),
            application_version: Some("1.0".into()),
            application_config_version: Some(self.app_config_version),
            global_config_version: Some(self.global_config_version),
            device_identifier: if dev_id.is_empty() {
                None
            } else {
                Some(ckdp::Identifier {
                    name: Some(dev_id.clone()),
                    r#type: Some(ckdp::identifier::Type::Device as i32),
                })
            },
            device_software_version: Some(ver.to_string()),
            device_hardware_version: Some(hw.to_string()),
            device_library_name: Some("CloudKitDaemon".into()),
            device_library_version: Some("2100".into()),
            device_protocol_version: Some(1),
            locale: Some(ckdp::Locale {
                language_code: Some("en".into()),
                region_code: Some("US".into()),
            }),
            mmcs_protocol_version: Some("4.0".into()),
            application_container_environment: Some(
                ckdp::request_operation::header::ContainerEnvironment::Production as i32,
            ),
            device_hardware_id: if dev_id.is_empty() { None } else { Some(dev_id) },
            target_database: Some(match self.scope {
                DatabaseScope::Private => ckdp::request_operation::header::Database::PrivateDb as i32,
                DatabaseScope::Public => ckdp::request_operation::header::Database::PublicDb as i32,
            }),
            isolation_level: Some(ckdp::request_operation::header::IsolationLevel::Zone as i32),
            request_uuid: Some(request_uuid.to_string()),
            ..Default::default()
        }
    }

    fn post_operation(
        &self,
        anisette: &mut dyn AnisetteProvider,
        base_url: &str,
        endpoint: &str,
        op: ckdp::RequestOperation,
    ) -> Result<Vec<ckdp::ResponseOperation>> {
        self.post_operation_with_options(anisette, base_url, endpoint, op, None, false)
    }

    fn post_operation_with_options(
        &self,
        anisette: &mut dyn AnisetteProvider,
        base_url: &str,
        endpoint: &str,
        mut op: ckdp::RequestOperation,
        routing_hint: Option<&str>,
        use_gzip: bool,
    ) -> Result<Vec<ckdp::ResponseOperation>> {
        let ani = anisette.get_data()?;
        let request_uuid = crate::mmcs::random_uuid_v4();
        if op.header.is_none() {
            op.header = Some(self.build_request_header(&ani, &request_uuid));
        }

        let clean_ep = endpoint.trim_start_matches('/');
        let url = format!("{}/{clean_ep}", base_url.trim_end_matches('/'));
        crate::mmcs::validate_apple_mmcs_url(&url, false)?;

        let wire = encode_delimited_request(&op);
        let body = if use_gzip { gzip_bytes(&wire)? } else { wire };
        let ck_user_id = self.owner_id();
        let mut req = Self::apply_anisette_headers(self.agent.post(&url), &ani)
            .set(
                "Content-Type",
                if use_gzip {
                    CK_PROTO_CONTENT_TYPE
                } else {
                    "application/x-protobuf"
                },
            )
            .set("Accept", "application/x-protobuf")
            .set("X-CloudKit-ContainerId", &self.container)
            .set("X-CloudKit-BundleId", &self.bundle)
            .set(
                "X-CloudKit-Environment",
                if use_gzip { "Production" } else { "production" },
            )
            .set(
                "X-CloudKit-DatabaseScope",
                match self.scope {
                    DatabaseScope::Private => "Private",
                    DatabaseScope::Public => "Public",
                },
            )
            .set("X-CloudKit-AuthToken", &self.user_token)
            .set("X-CloudKit-UserId", &ck_user_id)
            .set(
                "X-CloudKit-ProtocolVersion",
                "client=1;comments=1;device=1;presence=1;records=1;sharing=1;subscriptions=1;users=1;mescal=1;",
            )
            .set("X-Apple-Operation-Group-Id", &random_operation_id())
            .set("X-Apple-Operation-Id", &random_operation_id())
            .set("X-Apple-Request-UUID", &request_uuid)
            .set(
                "User-Agent",
                "CloudKitDaemon/2100 CFNetwork/1408.0.4 Darwin/22.5.0",
            );
        if use_gzip {
            req = req
                .set("Content-Encoding", "gzip")
                .set("Accept-Encoding", "gzip")
                .set("Cache-Control", "no-transform");
        }
        if let Some(hint) = routing_hint {
            req = req.set("X-CloudKit-FunctionRoutingHint", hint);
        }

        let resp = req
            .send_bytes(&body)
            .map_err(|e| IMessageError::CloudKit(format!("CloudKit {clean_ep} HTTP: {e}")))?;
        let raw = maybe_gunzip(Self::read_bounded_body(resp)?)?;
        let frames = decode_delimited_responses(&raw)?;
        for frame in &frames {
            check_response_result(frame)?;
        }
        Ok(frames)
    }

    /// Send a raw CloudKit `RequestOperation` to a database endpoint path (e.g. `"record/sync"`).
    pub fn send_operation(
        &self,
        anisette: &mut dyn AnisetteProvider,
        endpoint: &str,
        op: ckdp::RequestOperation,
    ) -> Result<Vec<ckdp::ResponseOperation>> {
        self.post_operation(anisette, &self.database_url, endpoint, op)
    }

    /// List all private-database CloudKit zone names in the active container.
    pub fn list_zones(&self, anisette: &mut dyn AnisetteProvider) -> Result<Vec<String>> {
        let op = ckdp::RequestOperation {
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::ZoneRetrieveType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            zone_retrieve_request: Some(ckdp::ZoneRetrieveRequest {
                zone_identifier: None,
            }),
            ..Default::default()
        };
        let frames = self.send_operation(anisette, "zone/retrieve", op)?;
        let mut zones = Vec::new();
        for frame in frames {
            if let Some(zr) = frame.zone_retrieve_response {
                for summary in zr.zone_summary {
                    if let Some(name) = summary
                        .target_zone
                        .and_then(|z| z.zone_identifier)
                        .and_then(|zi| zi.value)
                        .and_then(|v| v.name)
                    {
                        zones.push(name);
                    }
                }
            }
        }
        Ok(zones)
    }

    /// Fetch changed zones via `RetrieveZoneChangesRequest` (`zone/sync`).
    pub fn retrieve_zone_changes(
        &self,
        anisette: &mut dyn AnisetteProvider,
        sync_token: Option<&[u8]>,
        max_changed_zones: Option<u32>,
    ) -> Result<ZoneChangesPage> {
        let op = ckdp::RequestOperation {
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::ZoneRetrieveChangesType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            retrieve_zone_changes_request: Some(ckdp::RetrieveZoneChangesRequest {
                sync_continuation_token: sync_token.map(|t| t.to_vec()),
                max_changed_zones,
            }),
            ..Default::default()
        };
        let frames = self.send_operation(anisette, "zone/sync", op)?;
        let mut changed_zones = Vec::new();
        let mut continuation_token = None;
        let mut status = 0;

        for frame in frames {
            if let Some(r) = frame.retrieve_zone_changes_response {
                if let Some(t) = r.sync_continuation_token.filter(|t| !t.is_empty()) {
                    continuation_token = Some(t);
                }
                if let Some(s) = r.status {
                    status = s;
                }
                for ch in r.changes {
                    let zone_name = ch
                        .identifier
                        .as_ref()
                        .and_then(|zi| zi.value.as_ref())
                        .and_then(|v| v.name.clone())
                        .unwrap_or_default();
                    let owner_id = ch
                        .identifier
                        .as_ref()
                        .and_then(|zi| zi.owner_identifier.as_ref())
                        .and_then(|v| v.name.clone())
                        .unwrap_or_default();
                    changed_zones.push(ChangedZoneInfo {
                        zone_name,
                        owner_id,
                        change_type: ch.change_type.unwrap_or(0),
                        delete_type: ch.delete_type.unwrap_or(0),
                    });
                }
            }
        }
        Ok(ZoneChangesPage {
            changed_zones,
            continuation_token,
            status,
        })
    }

    /// Fetch a specific CloudKit zone (including its PCS `protection_info` and
    /// `record_protection_info`).
    pub fn fetch_zone(
        &self,
        anisette: &mut dyn AnisetteProvider,
        zone_name: &str,
        owner_id: &str,
    ) -> Result<ckdp::Zone> {
        let op = ckdp::RequestOperation {
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::ZoneRetrieveType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            zone_retrieve_request: Some(ckdp::ZoneRetrieveRequest {
                zone_identifier: Some(build_zone_identifier(zone_name, owner_id)),
            }),
            ..Default::default()
        };
        let frames = self.send_operation(anisette, "zone/retrieve", op)?;
        for frame in frames {
            if let Some(zr) = frame.zone_retrieve_response {
                for summary in zr.zone_summary {
                    if let Some(zone) = summary.target_zone {
                        return Ok(zone);
                    }
                }
            }
        }
        Err(IMessageError::CloudKit(format!(
            "CloudKit zone '{zone_name}' not found in response"
        )))
    }

    /// Fetch one page of record changes from `zone_name` via `RetrieveChangesRequest` (`record/sync`).
    pub fn retrieve_changes(
        &self,
        anisette: &mut dyn AnisetteProvider,
        zone_name: &str,
        owner_id: &str,
        sync_token: Option<&[u8]>,
    ) -> Result<RetrieveChangesPage> {
        self.retrieve_changes_opts(anisette, zone_name, owner_id, sync_token, 200, None)
    }

    /// Fetch one page of record changes with explicit `max_changes` and optional `newest_first`.
    pub fn retrieve_changes_opts(
        &self,
        anisette: &mut dyn AnisetteProvider,
        zone_name: &str,
        owner_id: &str,
        sync_token: Option<&[u8]>,
        max_changes: u32,
        newest_first: Option<bool>,
    ) -> Result<RetrieveChangesPage> {
        let op = ckdp::RequestOperation {
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::RecordRetrieveChangesType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            retrieve_changes_request: Some(ckdp::RetrieveChangesRequest {
                sync_continuation_token: sync_token.map(|t| t.to_vec()),
                zone_identifier: Some(build_zone_identifier(zone_name, owner_id)),
                max_changes: Some(max_changes),
                requested_changes_types: Some(1),
                newest_first,
                ..Default::default()
            }),
            ..Default::default()
        };
        let frames = self.send_operation(anisette, "record/sync", op)?;
        let mut changes = Vec::new();
        let mut continuation_token = None;
        let mut status = 0;

        for frame in frames {
            if let Some(rcr) = frame.retrieve_changes_response {
                if let Some(t) = rcr.sync_continuation_token.filter(|t| !t.is_empty()) {
                    continuation_token = Some(t);
                }
                if let Some(s) = rcr.status {
                    status = s;
                }
                for ch in rcr.change {
                    let record_id = ch
                        .identifier
                        .as_ref()
                        .and_then(|ri| ri.value.as_ref())
                        .and_then(|v| v.name.clone())
                        .or_else(|| {
                            ch.record
                                .as_ref()
                                .and_then(|r| r.record_identifier.as_ref())
                                .and_then(|ri| ri.value.as_ref())
                                .and_then(|v| v.name.clone())
                        })
                        .unwrap_or_default();
                    let record_type = ch
                        .record_type
                        .as_ref()
                        .and_then(|t| t.name.clone())
                        .or_else(|| {
                            ch.record
                                .as_ref()
                                .and_then(|r| r.r#type.as_ref())
                                .and_then(|t| t.name.clone())
                        })
                        .unwrap_or_default();
                    changes.push(RecordChangeEntry {
                        record_id,
                        record_type,
                        etag: ch.etag.unwrap_or_default(),
                        change_type: ch.r#type.unwrap_or(0),
                        record: ch.record,
                    });
                }
            }
        }
        Ok(RetrieveChangesPage {
            changes,
            continuation_token,
            status,
        })
    }

    /// Retrieve a single record by name from `zone_name`, optionally requesting
    /// downloadable MMCS asset URLs/tokens (`record/retrieve`).
    pub fn fetch_record(
        &self,
        anisette: &mut dyn AnisetteProvider,
        zone_name: &str,
        owner_id: &str,
        record_name: &str,
        download_assets: bool,
    ) -> Result<ckdp::Record> {
        let (record, _bundled) = self.fetch_record_with_assets(
            anisette,
            zone_name,
            owner_id,
            record_name,
            download_assets,
        )?;
        Ok(record)
    }

    /// Retrieve a single record along with any bundled MMCS `AssetGetResponse`
    /// payloads (`record/retrieve` with MMCS 5.0 headers).
    pub fn fetch_record_with_assets(
        &self,
        anisette: &mut dyn AnisetteProvider,
        zone_name: &str,
        owner_id: &str,
        record_name: &str,
        download_assets: bool,
    ) -> Result<(ckdp::Record, Vec<ckdp::AssetGetResponse>)> {
        let ani = anisette.get_data()?;
        let request_uuid = crate::mmcs::random_uuid_v4();
        let mut header = self.build_request_header(&ani, &request_uuid);
        if download_assets {
            let client_info = if ani.client_info.is_empty() {
                "<MacBookPro18,1> <macOS;15.0;24A335> <com.apple.cloudkit.CloudKitDaemon/2100 (com.apple.cloudd/2100)>".to_string()
            } else {
                ani.client_info.clone()
            };
            header.mmcs_headers = Some(ckdp::request_operation::header::MmcsHeaders {
                headers: vec![
                    ("x-apple-mmcs-proto-version", "5.0".to_string()),
                    (
                        "x-apple-mmcs-plist-sha256",
                        "fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=".to_string(),
                    ),
                    ("x-apple-mmcs-plist-version", "v1.0".to_string()),
                    ("x-mme-client-info", client_info),
                ]
                .into_iter()
                .map(|(name, value)| ckdp::NamedHeader {
                    name: Some(name.to_string()),
                    value: Some(value),
                })
                .collect(),
                flags: Some(0),
            });
        }
        let op = ckdp::RequestOperation {
            header: Some(header),
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::RecordRetrieveType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            record_retrieve_request: Some(ckdp::RecordRetrieveRequest {
                record_identifier: Some(ckdp::RecordIdentifier {
                    value: Some(ckdp::Identifier {
                        name: Some(record_name.to_string()),
                        r#type: Some(ckdp::identifier::Type::Record as i32),
                    }),
                    zone_identifier: Some(build_zone_identifier(zone_name, owner_id)),
                }),
                assets_to_download: if download_assets {
                    Some(ckdp::AssetsToDownload {
                        all_assets: Some(true),
                        asset_fields: None,
                    })
                } else {
                    None
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        let frames = self.send_operation(anisette, "record/retrieve", op)?;
        let mut found: Option<ckdp::Record> = None;
        let mut bundled = Vec::new();
        for frame in frames {
            if let Some(b) = frame.bundled {
                bundled.extend(b.requests);
            }
            if found.is_none() {
                if let Some(rr) = frame.record_retrieve_response {
                    if let Some(record) = rr.record {
                        found = Some(record);
                    }
                }
            }
        }
        let record = found.ok_or_else(|| {
            IMessageError::CloudKit(format!(
                "CloudKit record '{record_name}' not found in zone '{zone_name}'"
            ))
        })?;
        Ok((record, bundled))
    }

    /// Query records of `record_type` inside `zone_name` (`query/retrieve`).
    pub fn query_records(
        &self,
        anisette: &mut dyn AnisetteProvider,
        zone_name: &str,
        owner_id: &str,
        record_type: &str,
        limit: Option<u32>,
        continuation_marker: Option<&[u8]>,
    ) -> Result<(Vec<ckdp::Record>, Option<Vec<u8>>)> {
        let op = ckdp::RequestOperation {
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::QueryRetrieveType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            query_retrieve_request: Some(ckdp::QueryRetrieveRequest {
                query: Some(ckdp::Query {
                    types: vec![ckdp::record::Type {
                        name: Some(record_type.to_string()),
                    }],
                    ..Default::default()
                }),
                continuation_marker: continuation_marker.map(|m| m.to_vec()),
                limit,
                zone_identifier: Some(build_zone_identifier(zone_name, owner_id)),
                ..Default::default()
            }),
            ..Default::default()
        };
        let frames = self.send_operation(anisette, "query/retrieve", op)?;
        let mut records = Vec::new();
        let mut next_marker = None;
        for frame in frames {
            if let Some(qr) = frame.query_retrieve_response {
                if let Some(m) = qr.continuation_marker.filter(|m| !m.is_empty()) {
                    next_marker = Some(m);
                }
                for item in qr.query_results {
                    if let Some(rec) = item.record {
                        records.push(rec);
                    }
                }
            }
        }
        Ok((records, next_marker))
    }

    /// Save (create or update) a CloudKit record via `RecordSaveRequest` (`record/modify`).
    pub fn save_record(
        &self,
        anisette: &mut dyn AnisetteProvider,
        record: ckdp::Record,
    ) -> Result<ckdp::Record> {
        let op = ckdp::RequestOperation {
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::RecordSaveType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            record_save_request: Some(ckdp::RecordSaveRequest {
                record: Some(record),
                merge: Some(true),
                save_semantics: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        };
        let frames = self.send_operation(anisette, "record/modify", op)?;
        for frame in frames {
            if let Some(sr) = frame.record_save_response {
                if let Some(saved) = sr.server_fields {
                    return Ok(saved);
                }
            }
        }
        Ok(ckdp::Record::default())
    }

    /// Invoke a CloudKit Code / DirectPCS / Cuttlefish server function
    /// (`FunctionInvokeRequest`, operation type `1101`) over `ckcoderouter`
    /// (`code/invoke`, gzip-compressed delimited protobuf with
    /// `X-CloudKit-FunctionRoutingHint`).
    pub fn function_invoke(
        &self,
        anisette: &mut dyn AnisetteProvider,
        service: &str,
        function_name: &str,
        parameters: &[u8],
    ) -> Result<Vec<u8>> {
        let op = ckdp::RequestOperation {
            request: Some(ckdp::Operation {
                operation_uuid: Some(crate::mmcs::random_uuid_v4()),
                r#type: Some(ckdp::operation::Type::FunctionInvokeType as i32),
                synchronous_mode: Some(true),
                last: Some(true),
            }),
            function_invoke_request: Some(ckdp::FunctionInvokeRequest {
                service: Some(service.to_string()),
                name: Some(function_name.to_string()),
                parameters: Some(parameters.to_vec()),
            }),
            ..Default::default()
        };
        let routing_hint = format!("{service}/{function_name}");
        let frames = self.post_operation_with_options(
            anisette,
            &self.code_url,
            "code/invoke",
            op,
            Some(&routing_hint),
            true,
        )?;
        for frame in frames {
            if let Some(fi) = frame.function_invoke_response {
                if let Some(res) = fi.serialized_result {
                    return Ok(res);
                }
            }
        }
        Err(IMessageError::CloudKit(format!(
            "CloudKit code/invoke ({service}.{function_name}) returned no result"
        )))
    }

    /// Fetch all viable and partially-viable Octagon escrow bottles from Apple's
    /// Cuttlefish CloudKit Code service (`Cuttlefish/fetchViableBottles`).
    ///
    /// Strictly read-only: consumes 0 SecureBackup escrow attempts.
    pub fn fetch_all_viable_bottles(
        &mut self,
        anisette: &mut dyn AnisetteProvider,
        _alt_dsid: &str,
        flow_id: &str,
        device_session_id: &str,
    ) -> Result<Vec<ViableBottle>> {
        let params = encode_fetch_viable_bottles_request(flow_id, device_session_id);
        let raw = self.function_invoke(
            anisette,
            crate::octagon_join::CUTTLEFISH_SERVICE,
            crate::octagon_join::CUTTLEFISH_FN_FETCH_VIABLE_BOTTLES,
            &params,
        )?;
        parse_viable_bottles_response(&raw)
    }

    /// Fetch recoverable CKKS `tlkshare` and `synckey` records for `peer_id`
    /// via Cuttlefish (`Cuttlefish/fetchRecoverableTLKShares`).
    ///
    /// Strictly read-only: consumes 0 SecureBackup escrow attempts.
    pub fn fetch_recoverable_tlk_shares(
        &self,
        anisette: &mut dyn AnisetteProvider,
        peer_id: &str,
    ) -> Result<(Vec<(String, ckdp::Record)>, Vec<(String, ckdp::Record)>)> {
        let params = encode_fetch_recoverable_tlk_shares_request(peer_id);
        let raw = self.function_invoke(
            anisette,
            crate::octagon_join::CUTTLEFISH_SERVICE,
            crate::octagon_join::CUTTLEFISH_FN_FETCH_RECOVERABLE_TLK_SHARES,
            &params,
        )?;
        parse_recoverable_tlk_shares_response(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_session() -> CloudKitSession {
        CloudKitSession {
            cloud_kit_token: "ck-token-123".into(),
            mme_auth_token: "mme-token-456".into(),
            dsid: "123456789".into(),
            gateway_url: DEFAULT_DATABASE_URL.into(),
            ids_auth_token: None,
            ids_profile_id: None,
            ids_realm_user_id: None,
            escrow_proxy_url: None,
            contacts_url: None,
        }
    }

    #[test]
    fn constructors_set_expected_containers_and_bundles() {
        let sess = test_session();
        let msg = CloudKitClient::new(&sess);
        assert_eq!(msg.container(), CONTAINER_MESSAGES);
        assert_eq!(msg.bundle(), BUNDLE_MESSAGES);
        assert_eq!(msg.database_scope(), DatabaseScope::Private);

        let photos = CloudKitClient::for_photos(&sess);
        assert_eq!(photos.container(), CONTAINER_PHOTOS);
        assert_eq!(photos.bundle(), BUNDLE_PHOTOS);

        let kc = CloudKitClient::for_keychain(&sess);
        assert_eq!(kc.container(), CONTAINER_KEYCHAIN);
        assert_eq!(kc.bundle(), BUNDLE_KEYCHAIN);

        let nick = CloudKitClient::for_nicknames(&sess);
        assert_eq!(nick.container(), CONTAINER_NICKNAMES);
        assert_eq!(nick.bundle(), BUNDLE_MESSAGES);
        assert_eq!(nick.database_scope(), DatabaseScope::Public);
        let ani = AnisetteData {
            one_time_password: "otp".into(),
            machine_id: "mid".into(),
            routing_info: "1".into(),
            local_user_uuid: "lu".into(),
            device_id: "dev".into(),
            serial_number: String::new(),
            client_time: String::new(),
            timezone: String::new(),
            locale: String::new(),
            client_info: String::new(),
        };
        let hdr = nick.build_request_header(&ani, "req-1");
        assert_eq!(
            hdr.target_database,
            Some(ckdp::request_operation::header::Database::PublicDb as i32)
        );

        let custom = CloudKitClient::for_container(&sess, "com.apple.notes", "com.apple.Notes");
        assert_eq!(custom.container(), "com.apple.notes");
        assert_eq!(custom.bundle(), "com.apple.Notes");
    }

    #[test]
    fn delimited_protobuf_roundtrip_multiple_frames() {
        let r1 = ckdp::ResponseOperation {
            operation_cost: Some(1),
            result: Some(ckdp::response_operation::Result {
                code: Some(ckdp::response_operation::result::Code::Success as i32),
                error: None,
            }),
            zone_retrieve_response: Some(ckdp::ZoneRetrieveResponse {
                zone_summary: vec![ckdp::zone_retrieve_response::ZoneSummary {
                    target_zone: Some(ckdp::Zone {
                        zone_identifier: Some(build_zone_identifier("messageManateeZone", "_owner")),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        };
        let r2 = ckdp::ResponseOperation {
            operation_cost: Some(2),
            result: Some(ckdp::response_operation::Result {
                code: Some(ckdp::response_operation::result::Code::Success as i32),
                error: None,
            }),
            ..Default::default()
        };

        let mut wire = r1.encode_length_delimited_to_vec();
        wire.extend_from_slice(&r2.encode_length_delimited_to_vec());

        let decoded = decode_delimited_responses(&wire).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].operation_cost, Some(1));
        assert_eq!(decoded[1].operation_cost, Some(2));
        check_response_result(&decoded[0]).unwrap();

        // Truncated frame must fail cleanly
        assert!(decode_delimited_responses(&wire[..wire.len() - 1]).is_err());
    }

    #[test]
    fn ck_app_init_parses_json_and_rejects_non_apple_gateway() {
        let mut ck = CloudKitClient::new(&test_session());
        let good = br#"{
            "cloudKitUserId": "_abc123",
            "cloudKitToken": "fresh-tok",
            "ckdatabasews": { "url": "https://p42-ckdatabasews.icloud.com/database/1" }
        }"#;
        ck.apply_ck_app_init_payload(good).unwrap();
        assert_eq!(ck.owner_id(), "_abc123");
        assert_eq!(
            ck.database_url(),
            "https://p42-ckdatabasews.icloud.com/database/1/api/client"
        );

        // SSRF check: non-Apple gateway URL in ckAppInit must be rejected
        let evil = br#"{
            "cloudKitUserId": "_abc123",
            "ckdatabasews": { "url": "https://attacker.example.com/database/1" }
        }"#;
        assert!(ck.apply_ck_app_init_payload(evil).is_err());
    }

    #[test]
    fn error_response_surfaces_description_and_code() {
        let err_resp = ckdp::ResponseOperation {
            result: Some(ckdp::response_operation::Result {
                code: Some(ckdp::response_operation::result::Code::Error as i32),
                error: Some(ckdp::response_operation::result::Error {
                    client_error: Some(ckdp::response_operation::result::error::Client {
                        r#type: Some(
                            ckdp::response_operation::result::error::client::Code::ZoneNotFound
                                as i32,
                        ),
                    }),
                    error_description: Some("zone does not exist".into()),
                    error_key: Some("ZONE_NOT_FOUND".into()),
                    retry_after_seconds: None,
                }),
            }),
            ..Default::default()
        };
        let err = check_response_result(&err_resp).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ZONE_NOT_FOUND"));
        assert!(msg.contains("zone does not exist"));
    }

    #[test]
    fn fetch_viable_bottles_request_and_response_roundtrip() {
        // Empty flow/session matches Apple's canonical `source=1, metrics=""` bytes.
        let bare = encode_fetch_viable_bottles_request("", "");
        assert_eq!(bare, vec![0x08, 0x01, 0x12, 0x00]);

        let with_metrics = encode_fetch_viable_bottles_request("flow-1", "sess-1");
        let dec_req = ckdp::CuttlefishFetchViableBottleRequest::decode(with_metrics.as_slice())
            .unwrap();
        assert_eq!(dec_req.source, Some(1));
        assert_eq!(
            dec_req.metrics.as_ref().and_then(|m| m.flow_id.as_deref()),
            Some("flow-1")
        );
        assert_eq!(
            dec_req
                .metrics
                .as_ref()
                .and_then(|m| m.device_session_id.as_deref()),
            Some("sess-1")
        );

        // Response with both viableBottles (field 1) and partiallyViableBottles (field 2).
        let ot1 = ckdp::OtBottle {
            peer_id: Some("SHA256:peer-1".into()),
            bottle_id: Some("bottle-uuid-1".into()),
            escrowed_signing_key: Some(vec![0x30, 0x76]),
            ..Default::default()
        };
        let ot2 = ckdp::OtBottle {
            peer_id: Some("SHA256:peer-2".into()),
            bottle_id: Some("bottle-uuid-2".into()),
            ..Default::default()
        };
        let resp = ckdp::CuttlefishFetchViableBottleResponse {
            viable_bottles: vec![ckdp::CuttlefishEscrowPair {
                escrow_record_id: Some("com.apple.icdp.record.bottle-uuid-1".into()),
                bottle: Some(ckdp::Bottle {
                    bottle: Some(ot1.encode_to_vec()),
                    escrowed_signing_key: Some(vec![0x30, 0x76]),
                    escrowed_key_signature: Some(vec![0xAA; 8]),
                    peer_key_signature: Some(vec![0xBB; 8]),
                    peer_id: Some("SHA256:peer-1".into()),
                    bottle_id: Some("bottle-uuid-1".into()),
                }),
                record: None,
            }],
            partially_viable_bottles: vec![ckdp::CuttlefishEscrowPair {
                escrow_record_id: Some("com.apple.icdp.record.bottle-uuid-2".into()),
                bottle: Some(ckdp::Bottle {
                    bottle: Some(ot2.encode_to_vec()),
                    ..Default::default()
                }),
                record: None,
            }],
            legacy_records: vec![],
        };
        let parsed = parse_viable_bottles_response(&resp.encode_to_vec()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].escrow_record_id, "com.apple.icdp.record.bottle-uuid-1");
        assert_eq!(parsed[0].bottle_id, "bottle-uuid-1");
        assert_eq!(parsed[0].peer_id, "SHA256:peer-1");
        assert!(!parsed[0].partially_viable);
        assert_eq!(parsed[0].ot_bottle_bytes, ot1.encode_to_vec());
        assert_eq!(parsed[0].escrowed_signing_spki.as_deref(), Some(&[0x30, 0x76][..]));

        assert_eq!(parsed[1].escrow_record_id, "com.apple.icdp.record.bottle-uuid-2");
        assert_eq!(parsed[1].bottle_id, "bottle-uuid-2");
        assert_eq!(parsed[1].peer_id, "SHA256:peer-2");
        assert!(parsed[1].partially_viable);
        assert_eq!(parsed[1].ot_bottle_bytes, ot2.encode_to_vec());
    }

    #[test]
    fn gzip_roundtrip_and_passthrough() {
        let plain = b"cloudkit-protobuf-frame".to_vec();
        assert_eq!(maybe_gunzip(plain.clone()).unwrap(), plain);
        let compressed = gzip_bytes(&plain).unwrap();
        assert_eq!(&compressed[..2], &[0x1f, 0x8b]);
        assert_eq!(maybe_gunzip(compressed).unwrap(), plain);
    }

    #[test]
    fn parse_recoverable_tlk_shares_extracts_shares_and_viewkeys() {
        let req_bytes = encode_fetch_recoverable_tlk_shares_request("SHA256:sponsor-peer");
        let req = ckdp::CuttlefishFetchRecoverableTlkSharesRequest::decode(req_bytes.as_slice())
            .unwrap();
        assert_eq!(req.for_peer.as_deref(), Some("SHA256:sponsor-peer"));

        let mk_rec = |name: &str, rtype: &str| ckdp::Record {
            record_identifier: Some(ckdp::RecordIdentifier {
                value: Some(ckdp::Identifier {
                    name: Some(name.into()),
                    r#type: Some(ckdp::identifier::Type::Record as i32),
                }),
                zone_identifier: None,
            }),
            r#type: Some(ckdp::record::Type {
                name: Some(rtype.into()),
            }),
            ..Default::default()
        };
        let resp = ckdp::CuttlefishFetchRecoverableTlkSharesResponse {
            shares: vec![ckdp::CuttlefishRecoverableTlkShare {
                service: Some("ProtectedCloudStorage".into()),
                viewkeys: Some(ckdp::CuttlefishRecoverableViewKeys {
                    tlk: Some(ckdp::CuttlefishRecord {
                        inner: Some(mk_rec("tlk-1", "synckey")),
                    }),
                    class_a: Some(ckdp::CuttlefishRecord {
                        inner: Some(mk_rec("classA-1", "synckey")),
                    }),
                    class_c: Some(ckdp::CuttlefishRecord {
                        inner: Some(mk_rec("classC-1", "synckey")),
                    }),
                }),
                share: Some(ckdp::CuttlefishRecord {
                    inner: Some(mk_rec("share-1", "tlkshare")),
                }),
            }],
        };
        let (shares, synckeys) =
            parse_recoverable_tlk_shares_response(&resp.encode_to_vec()).unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].0, "ProtectedCloudStorage");
        assert_eq!(synckeys.len(), 3);
    }
}
