//! iCloud CardDAV Contacts client (`https://p*-contacts.icloud.com`).
//!
//! Authenticates with `X-MobileMe-AuthToken` + Anisette headers, discovers the
//! user's addressbook collection under `/<dsid>/carddavhome/`, syncs `.vcf`
//! contacts incrementally via RFC 6578 `sync-collection` (falling back to
//! `PROPFIND Depth: 1`), fetches full vCards via `GET` or chunked
//! `addressbook-multiget`, and downloads contact photo URIs from
//! `https://gateway.icloud.com/contacts/<dsid>/ck/card/<id>`.

use crate::anisette::AnisetteData;
use crate::error::{IMessageError, Result};
use base64::Engine as _;
use std::io::Read as _;

/// User-Agent sent by macOS AddressBookCore for iCloud CardDAV traffic.
pub const CARDDAV_USER_AGENT: &str = "macOS/15.2 (24C101) AddressBookCore/2681";

/// Maximum CardDAV XML response body accepted (32 MiB).
const MAX_CARDDAV_XML_BYTES: usize = 32 * 1024 * 1024;

/// Maximum individual vCard size accepted (4 MiB).
const MAX_VCARD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum contact photo size accepted (10 MiB).
pub const MAX_CONTACT_PHOTO_BYTES: usize = 10 * 1024 * 1024;

/// Threshold up to which individual `GET <vcf>` requests are used instead of
/// chunked `addressbook-multiget`.
const DIRECT_GET_THRESHOLD: usize = 25;

/// Number of `.vcf` hrefs fetched per `addressbook-multiget` batch.
const MULTIGET_BATCH_SIZE: usize = 50;

/// One synchronized vCard entry returned by [`CardDavClient::sync_vcards`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VCardEntry {
    pub href: String,
    pub etag: Option<String>,
    pub vcard: String,
}

/// Output of [`CardDavClient::sync_vcards`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardDavSyncResult {
    pub collection_url: String,
    pub entries: Vec<VCardEntry>,
    pub deleted_hrefs: Vec<String>,
    pub sync_token: Option<String>,
    pub full_resync: bool,
}

/// Blocking iCloud CardDAV client.
pub struct CardDavClient {
    agent: ureq::Agent,
}

impl Default for CardDavClient {
    fn default() -> Self {
        Self::new()
    }
}

impl CardDavClient {
    /// Create a CardDAV client trusting Apple + WebPKI roots with redirects disabled.
    pub fn new() -> Self {
        Self {
            agent: crate::tls::apple_no_redirect_agent(),
        }
    }

    /// Discover the user's primary addressbook collection URL under
    /// `<base_url>/<dsid>/carddavhome/` via `PROPFIND Depth: 1`, defaulting to
    /// `<base_url>/<dsid>/carddavhome/card/`.
    pub fn discover_addressbook_url(
        &self,
        base_url: &str,
        dsid: &str,
        mme_auth_token: &str,
        ani: &AnisetteData,
    ) -> Result<String> {
        validate_icloud_contacts_url(base_url)?;
        let origin = url_origin(base_url)?;
        let home_url = format!("{origin}/{dsid}/carddavhome/");
        let fallback_url = format!("{origin}/{dsid}/carddavhome/card/");

        let body = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/">
  <d:prop>
    <d:resourcetype/>
    <d:displayname/>
    <cs:getctag/>
    <d:sync-token/>
  </d:prop>
</d:propfind>"#;

        let req = apply_carddav_headers(
            self.agent.request("PROPFIND", &home_url),
            dsid,
            mme_auth_token,
            ani,
        )
        .set("Depth", "1")
        .set("Content-Type", "application/xml; charset=utf-8");

        let (status, xml) = send_text_request(req, body.as_bytes(), MAX_CARDDAV_XML_BYTES, "CardDAV PROPFIND")?;
        if status == 401 || status == 403 {
            return Err(IMessageError::Auth(format!(
                "CardDAV PROPFIND {home_url} rejected with HTTP {status}"
            )));
        }
        if status != 207 && status != 200 {
            return Ok(fallback_url);
        }

        if let Some(href) = parse_addressbook_collection_href(&xml, dsid) {
            let resolved = resolve_href(&origin, &href)?;
            validate_icloud_contacts_url(&resolved)?;
            return Ok(resolved);
        }
        Ok(fallback_url)
    }

    /// Synchronize vCards from the user's iCloud Contacts addressbook.
    ///
    /// Attempts RFC 6578 `REPORT sync-collection` first (retrying with an empty
    /// token on HTTP 403/412 expired sync token, and falling back to `PROPFIND
    /// Depth: 1` on HTTP 403/400/501). Changed `.vcf` entries are fetched via
    /// raw `GET` for `<= 25` contacts or chunked `addressbook-multiget` (50 per
    /// batch) for larger address books.
    pub fn sync_vcards(
        &self,
        base_url: &str,
        dsid: &str,
        mme_token: &str,
        ani: &AnisetteData,
        prev_sync_token: Option<&str>,
    ) -> Result<CardDavSyncResult> {
        validate_icloud_contacts_url(base_url)?;
        let origin = url_origin(base_url)?;
        let collection_url = self.discover_addressbook_url(base_url, dsid, mme_token, ani)?;

        let mut full_resync = prev_sync_token.is_none_or(|t| t.trim().is_empty());
        let (changed_refs, deleted_hrefs, sync_token) =
            match self.try_sync_collection(&collection_url, dsid, mme_token, ani, prev_sync_token)? {
                SyncAttempt::Ok {
                    changed,
                    deleted,
                    sync_token,
                } => (changed, deleted, sync_token),
                SyncAttempt::TokenExpired => {
                    full_resync = true;
                    match self.try_sync_collection(&collection_url, dsid, mme_token, ani, None)? {
                        SyncAttempt::Ok {
                            changed,
                            deleted,
                            sync_token,
                        } => (changed, deleted, sync_token),
                        SyncAttempt::TokenExpired | SyncAttempt::Unsupported => {
                            let (changed, sync_token) =
                                self.propfind_list_vcards(&collection_url, dsid, mme_token, ani)?;
                            (changed, Vec::new(), sync_token)
                        }
                    }
                }
                SyncAttempt::Unsupported => {
                    full_resync = true;
                    let (changed, sync_token) =
                        self.propfind_list_vcards(&collection_url, dsid, mme_token, ani)?;
                    (changed, Vec::new(), sync_token)
                }
            };

        let entries = if changed_refs.is_empty() {
            Vec::new()
        } else if changed_refs.len() <= DIRECT_GET_THRESHOLD {
            let mut out = Vec::with_capacity(changed_refs.len());
            for (href, etag) in &changed_refs {
                let full_url = resolve_href(&origin, href)?;
                validate_icloud_contacts_url(&full_url)?;
                let req = apply_carddav_headers(
                    self.agent.get(&full_url),
                    dsid,
                    mme_token,
                    ani,
                )
                .set("Accept", "text/vcard, text/x-vcard, */*");
                let (status, vcard) =
                    send_text_request(req, &[], MAX_VCARD_BYTES, "CardDAV GET vcard")?;
                if status == 200 && !vcard.trim().is_empty() {
                    out.push(VCardEntry {
                        href: href.clone(),
                        etag: etag.clone(),
                        vcard,
                    });
                }
            }
            out
        } else {
            self.fetch_vcards_multiget(&collection_url, dsid, mme_token, ani, &changed_refs)?
        };

        Ok(CardDavSyncResult {
            collection_url,
            entries,
            deleted_hrefs,
            sync_token,
            full_resync,
        })
    }

    /// Download a contact photo from an iCloud CardDAV `PHOTO;VALUE=uri:...` URL
    /// (e.g. `https://gateway.icloud.com/contacts/<dsid>/ck/card/<id>`).
    ///
    /// Enforces HTTPS + `*.icloud.com` host validation and a 10 MiB size cap.
    pub fn fetch_photo_url(
        &self,
        photo_url: &str,
        dsid: &str,
        mme_token: &str,
        ani: &AnisetteData,
    ) -> Result<Vec<u8>> {
        validate_icloud_photo_url(photo_url)?;
        let req = apply_carddav_headers(self.agent.get(photo_url), dsid, mme_token, ani)
            .set("Accept", "image/*, */*");
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(IMessageError::Network(format!(
                    "CardDAV photo GET failed with HTTP {code}"
                )));
            }
            Err(ureq::Error::Transport(e)) => {
                return Err(IMessageError::Network(format!("CardDAV photo GET transport: {e}")));
            }
        };
        read_bounded_bytes(resp, MAX_CONTACT_PHOTO_BYTES, "CardDAV contact photo")
    }

    fn try_sync_collection(
        &self,
        collection_url: &str,
        dsid: &str,
        mme_token: &str,
        ani: &AnisetteData,
        prev_sync_token: Option<&str>,
    ) -> Result<SyncAttempt> {
        let token_xml = match prev_sync_token.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tok) => format!("<d:sync-token>{}</d:sync-token>", xml_escape(tok)),
            None => "<d:sync-token/>".to_string(),
        };
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <d:sync-collection xmlns:d=\"DAV:\">\
               {token_xml}\
               <d:sync-level>1</d:sync-level>\
               <d:prop><d:getetag/></d:prop>\
             </d:sync-collection>"
        );
        let req = apply_carddav_headers(
            self.agent.request("REPORT", collection_url),
            dsid,
            mme_token,
            ani,
        )
        .set("Depth", "0")
        .set("Content-Type", "application/xml; charset=utf-8");

        let (status, xml) =
            send_text_request(req, body.as_bytes(), MAX_CARDDAV_XML_BYTES, "CardDAV sync-collection")?;
        match status {
            200 | 207 => {
                let parsed = parse_sync_collection_xml(&xml);
                Ok(SyncAttempt::Ok {
                    changed: parsed.changed,
                    deleted: parsed.deleted,
                    sync_token: parsed.sync_token,
                })
            }
            401 => Err(IMessageError::Auth(
                "CardDAV sync-collection rejected with HTTP 401".into(),
            )),
            412 => Ok(SyncAttempt::TokenExpired),
            403 => {
                if prev_sync_token.is_some_and(|t| !t.trim().is_empty()) {
                    Ok(SyncAttempt::TokenExpired)
                } else {
                    Ok(SyncAttempt::Unsupported)
                }
            }
            400 | 501 => Ok(SyncAttempt::Unsupported),
            other => Err(IMessageError::Network(format!(
                "CardDAV sync-collection failed with HTTP {other}"
            ))),
        }
    }

    fn propfind_list_vcards(
        &self,
        collection_url: &str,
        dsid: &str,
        mme_token: &str,
        ani: &AnisetteData,
    ) -> Result<(Vec<(String, Option<String>)>, Option<String>)> {
        let body = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:getetag/>
    <d:sync-token/>
  </d:prop>
</d:propfind>"#;
        let req = apply_carddav_headers(
            self.agent.request("PROPFIND", collection_url),
            dsid,
            mme_token,
            ani,
        )
        .set("Depth", "1")
        .set("Content-Type", "application/xml; charset=utf-8");
        let (status, xml) =
            send_text_request(req, body.as_bytes(), MAX_CARDDAV_XML_BYTES, "CardDAV PROPFIND list")?;
        if status == 401 || status == 403 {
            return Err(IMessageError::Auth(format!(
                "CardDAV PROPFIND list rejected with HTTP {status}"
            )));
        }
        if status != 207 && status != 200 {
            return Err(IMessageError::Network(format!(
                "CardDAV PROPFIND list failed with HTTP {status}"
            )));
        }
        let parsed = parse_sync_collection_xml(&xml);
        Ok((parsed.changed, parsed.sync_token))
    }

    fn fetch_vcards_multiget(
        &self,
        collection_url: &str,
        dsid: &str,
        mme_token: &str,
        ani: &AnisetteData,
        changed_refs: &[(String, Option<String>)],
    ) -> Result<Vec<VCardEntry>> {
        let mut out = Vec::with_capacity(changed_refs.len());
        for chunk in changed_refs.chunks(MULTIGET_BATCH_SIZE) {
            let mut hrefs_xml = String::new();
            for (href, _) in chunk {
                hrefs_xml.push_str("<d:href>");
                hrefs_xml.push_str(&xml_escape(href));
                hrefs_xml.push_str("</d:href>");
            }
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
                 <card:addressbook-multiget xmlns:d=\"DAV:\" xmlns:card=\"urn:ietf:params:xml:ns:carddav\">\
                   <d:prop><d:getetag/><card:address-data/></d:prop>\
                   {hrefs_xml}\
                 </card:addressbook-multiget>"
            );
            let req = apply_carddav_headers(
                self.agent.request("REPORT", collection_url),
                dsid,
                mme_token,
                ani,
            )
            .set("Depth", "1")
            .set("Content-Type", "application/xml; charset=utf-8");
            let (status, xml) = send_text_request(
                req,
                body.as_bytes(),
                MAX_CARDDAV_XML_BYTES,
                "CardDAV addressbook-multiget",
            )?;
            if status == 401 || status == 403 {
                return Err(IMessageError::Auth(format!(
                    "CardDAV multiget rejected with HTTP {status}"
                )));
            }
            if status != 207 && status != 200 {
                return Err(IMessageError::Network(format!(
                    "CardDAV multiget failed with HTTP {status}"
                )));
            }
            out.extend(parse_multiget_xml(&xml));
        }
        Ok(out)
    }
}

enum SyncAttempt {
    Ok {
        changed: Vec<(String, Option<String>)>,
        deleted: Vec<String>,
        sync_token: Option<String>,
    },
    TokenExpired,
    Unsupported,
}

/// Format the Apple MobileMe authorization header for CardDAV:
/// `X-MobileMe-AuthToken <base64("{dsid}:{mme_auth_token}")>`.
pub fn mobileme_auth_header(dsid: &str, mme_auth_token: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD
        .encode(format!("{dsid}:{mme_auth_token}").as_bytes());
    format!("X-MobileMe-AuthToken {encoded}")
}

/// Validate that a CardDAV or contact-photo URL uses HTTPS and points strictly
/// to an `*.icloud.com` host (SSRF guard).
pub fn validate_icloud_contacts_url(url: &str) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(IMessageError::Network(
            "CardDAV URL contains whitespace or control characters".into(),
        ));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .ok_or_else(|| {
            IMessageError::Network(format!("CardDAV URL must use https:// (got {trimmed})"))
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(IMessageError::Network(format!(
            "CardDAV URL has invalid authority: {trimmed}"
        )));
    }
    let (host_raw, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port_opt {
        if p.is_empty() || p.parse::<u16>().is_err() {
            return Err(IMessageError::Network(format!(
                "CardDAV URL has invalid port: {trimmed}"
            )));
        }
    }
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(IMessageError::Network(format!(
            "CardDAV URL has invalid host: {host}"
        )));
    }
    if host != "icloud.com" && !host.ends_with(".icloud.com") {
        return Err(IMessageError::Network(format!(
            "refusing non-iCloud CardDAV host '{host}'"
        )));
    }
    Ok(())
}

/// Stricter host guard for auth-bearing CardDAV `PHOTO;VALUE=uri` downloads:
/// permits only `gateway.icloud.com`, `contacts.icloud.com`, and `*-contacts.icloud.com`.
fn validate_icloud_photo_url(url: &str) -> Result<()> {
    validate_icloud_contacts_url(url)?;
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("HTTPS://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let allowed = host == "gateway.icloud.com"
        || host == "contacts.icloud.com"
        || (host.ends_with("-contacts.icloud.com") && host.len() > "-contacts.icloud.com".len());
    if !allowed {
        return Err(IMessageError::Network(format!(
            "refusing auth-bearing CardDAV photo host '{host}'"
        )));
    }
    Ok(())
}

fn url_origin(url: &str) -> Result<String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .ok_or_else(|| IMessageError::Network(format!("expected https:// URL: {trimmed}")))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(IMessageError::Network(format!("missing host in {trimmed}")));
    }
    Ok(format!("https://{authority}"))
}

fn resolve_href(origin: &str, href: &str) -> Result<String> {
    let trimmed = href.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("HTTPS://") {
        Ok(trimmed.to_string())
    } else if trimmed.starts_with('/') {
        Ok(format!("{origin}{trimmed}"))
    } else {
        Ok(format!("{origin}/{trimmed}"))
    }
}

fn carddav_client_info(ani: &AnisetteData) -> String {
    if !ani.client_info.trim().is_empty() {
        return ani.client_info.clone();
    }
    let (hw, ver, build) = crate::ids::device_hw_ver_build();
    format!("<{hw}> <macOS;{ver};{build}> <com.apple.AddressBookCore/2681 (com.apple.AddressBook/2681)>")
}

fn apply_carddav_headers(
    req: ureq::Request,
    dsid: &str,
    mme_auth_token: &str,
    ani: &AnisetteData,
) -> ureq::Request {
    let auth = mobileme_auth_header(dsid, mme_auth_token);
    let rinfo = ani.routing_info_decimal();
    let client_info = carddav_client_info(ani);
    req.set("Authorization", &auth)
        .set("User-Agent", CARDDAV_USER_AGENT)
        .set("X-Apple-I-MD", &ani.one_time_password)
        .set("X-Apple-I-MD-M", &ani.machine_id)
        .set("X-Apple-I-MD-RINFO", &rinfo)
        .set("X-Mme-Client-Info", &client_info)
}

fn send_text_request(
    req: ureq::Request,
    body: &[u8],
    max_bytes: usize,
    label: &str,
) -> Result<(u16, String)> {
    let resp_res = if body.is_empty() {
        req.call()
    } else {
        req.send_bytes(body)
    };
    let (status, resp) = match resp_res {
        Ok(r) => (r.status(), r),
        Err(ureq::Error::Status(code, r)) => (code, r),
        Err(ureq::Error::Transport(e)) => {
            return Err(IMessageError::Network(format!("{label} transport: {e}")));
        }
    };
    let bytes = read_bounded_bytes(resp, max_bytes, label)?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

fn read_bounded_bytes(resp: ureq::Response, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    resp.into_reader()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| IMessageError::Network(format!("{label} read: {e}")))?;
    if raw.len() > max_bytes {
        return Err(IMessageError::Network(format!(
            "{label} exceeded {max_bytes} byte limit"
        )));
    }
    Ok(raw)
}

// ---------------------------------------------------------------------------
// Namespace-agnostic WebDAV / CardDAV XML parsing & escaping
// ---------------------------------------------------------------------------

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Unescape XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&#13;`,
/// `&#10;`, decimal/hex numeric character references) while preserving literal CDATA bodies.
pub fn xml_unescape(input: &str) -> String {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("<![CDATA[") {
        if let Some(cdata_body) = rest.strip_suffix("]]>") {
            return cdata_body.to_string();
        }
    }
    let stripped = input;
    if !stripped.contains('&') {
        return stripped.to_string();
    }
    let mut out = String::with_capacity(stripped.len());
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = stripped[i + 1..].find(';') {
                let entity = &stripped[i + 1..i + 1 + rel_semi];
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                        u32::from_str_radix(&entity[2..], 16).ok().and_then(char::from_u32)
                    }
                    _ if entity.starts_with('#') => {
                        entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel_semi + 2;
                    continue;
                }
            }
        }
        let ch = stripped[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Extract inner XML slices for every element whose local name matches `local_name`
/// (ignoring any namespace prefix like `d:`, `D:`, `card:`, `C:`).
fn extract_elements<'a>(xml: &'a str, local_name: &str) -> Vec<&'a str> {
    let mut results = Vec::new();
    let bytes = xml.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(lt_rel) = xml[pos..].find('<') else {
            break;
        };
        let open_start = pos + lt_rel;
        if xml[open_start..].starts_with("<!--") {
            if let Some(end) = xml[open_start + 4..].find("-->") {
                pos = open_start + 4 + end + 3;
                continue;
            }
            break;
        }
        if xml[open_start..].starts_with("<![CDATA[") {
            if let Some(end) = xml[open_start + 9..].find("]]>") {
                pos = open_start + 9 + end + 3;
                continue;
            }
            break;
        }
        let Some(gt_rel) = xml[open_start..].find('>') else {
            break;
        };
        let open_end = open_start + gt_rel;
        let tag_body = xml[open_start + 1..open_end].trim();
        if tag_body.starts_with('/') || tag_body.starts_with('?') || tag_body.starts_with('!') {
            pos = open_end + 1;
            continue;
        }
        let self_closing = tag_body.ends_with('/');
        let raw_name = tag_body
            .trim_end_matches('/')
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        let tag_local = raw_name.rsplit(':').next().unwrap_or(raw_name);
        if !tag_local.eq_ignore_ascii_case(local_name) {
            pos = open_end + 1;
            continue;
        }
        if self_closing {
            results.push("");
            pos = open_end + 1;
            continue;
        }
        // Find matching closing tag, tracking nested elements of the same local name.
        let content_start = open_end + 1;
        let mut scan = content_start;
        let mut depth = 1usize;
        let mut close_start = None;
        while scan < bytes.len() {
            let Some(next_lt_rel) = xml[scan..].find('<') else {
                break;
            };
            let next_lt = scan + next_lt_rel;
            if xml[next_lt..].starts_with("<![CDATA[") {
                if let Some(end) = xml[next_lt + 9..].find("]]>") {
                    scan = next_lt + 9 + end + 3;
                    continue;
                }
                break;
            }
            if xml[next_lt..].starts_with("<!--") {
                if let Some(end) = xml[next_lt + 4..].find("-->") {
                    scan = next_lt + 4 + end + 3;
                    continue;
                }
                break;
            }
            let Some(next_gt_rel) = xml[next_lt..].find('>') else {
                break;
            };
            let next_gt = next_lt + next_gt_rel;
            let inner_tag = xml[next_lt + 1..next_gt].trim();
            if let Some(closing_rest) = inner_tag.strip_prefix('/') {
                let cname = closing_rest
                    .split(|c: char| c.is_ascii_whitespace())
                    .next()
                    .unwrap_or("");
                let clocal = cname.rsplit(':').next().unwrap_or(cname);
                if clocal.eq_ignore_ascii_case(local_name) {
                    depth -= 1;
                    if depth == 0 {
                        close_start = Some((next_lt, next_gt + 1));
                        break;
                    }
                }
            } else if !inner_tag.ends_with('/')
                && !inner_tag.starts_with('?')
                && !inner_tag.starts_with('!')
            {
                let oname = inner_tag
                    .split(|c: char| c.is_ascii_whitespace())
                    .next()
                    .unwrap_or("");
                let olocal = oname.rsplit(':').next().unwrap_or(oname);
                if olocal.eq_ignore_ascii_case(local_name) {
                    depth += 1;
                }
            }
            scan = next_gt + 1;
        }
        if let Some((cs, after)) = close_start {
            results.push(&xml[content_start..cs]);
            pos = after;
        } else {
            break;
        }
    }
    results
}

fn first_element_text(xml: &str, local_name: &str) -> Option<String> {
    extract_elements(xml, local_name)
        .into_iter()
        .next()
        .map(xml_unescape)
}

fn has_tag(xml: &str, local_name: &str) -> bool {
    !extract_elements(xml, local_name).is_empty()
}

/// Parse a `PROPFIND /<dsid>/carddavhome/` response to find the addressbook collection href.
pub fn parse_addressbook_collection_href(xml: &str, dsid: &str) -> Option<String> {
    let home_suffix = format!("/{dsid}/carddavhome/");
    let mut fallback_subcollection: Option<String> = None;

    for resp in extract_elements(xml, "response") {
        let Some(href_raw) = first_element_text(resp, "href") else {
            continue;
        };
        let href = href_raw.trim().to_string();
        if href.is_empty() || href.ends_with(&home_suffix) || href.ends_with("/carddavhome") {
            continue;
        }
        let is_addressbook = extract_elements(resp, "resourcetype")
            .into_iter()
            .any(|rt| has_tag(rt, "addressbook"));
        if is_addressbook {
            return Some(href);
        }
        if href.contains("/carddavhome/") && fallback_subcollection.is_none() {
            fallback_subcollection = Some(href);
        }
    }
    fallback_subcollection
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedSyncCollection {
    pub changed: Vec<(String, Option<String>)>,
    pub deleted: Vec<String>,
    pub sync_token: Option<String>,
}

/// Parse a WebDAV `sync-collection` or `PROPFIND` multistatus XML response.
pub(crate) fn parse_sync_collection_xml(xml: &str) -> ParsedSyncCollection {
    let mut out = ParsedSyncCollection::default();
    for resp in extract_elements(xml, "response") {
        let Some(href_raw) = first_element_text(resp, "href") else {
            continue;
        };
        let href = href_raw.trim().to_string();
        if href.is_empty() {
            continue;
        }
        let status_line = first_element_text(resp, "status").unwrap_or_default();
        let is_deleted = status_line.contains(" 404 ") || status_line.ends_with(" 404");
        if is_deleted {
            if !out.deleted.contains(&href) {
                out.deleted.push(href);
            }
            continue;
        }
        if !href.to_ascii_lowercase().ends_with(".vcf") {
            // Collection-level response may carry sync-token.
            if out.sync_token.is_none() {
                out.sync_token = first_element_text(resp, "sync-token")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            }
            continue;
        }
        let etag = first_element_text(resp, "getetag")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        out.changed.push((href, etag));
    }
    // Top-level `<d:sync-token>` inside `<d:multistatus>` (RFC 6578).
    if let Some(tok) = extract_elements(xml, "sync-token")
        .into_iter()
        .rev()
        .map(xml_unescape)
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
    {
        out.sync_token = Some(tok);
    }
    out
}

/// Parse a CardDAV `addressbook-multiget` multistatus XML response into [`VCardEntry`] items.
pub fn parse_multiget_xml(xml: &str) -> Vec<VCardEntry> {
    let mut entries = Vec::new();
    for resp in extract_elements(xml, "response") {
        let Some(href_raw) = first_element_text(resp, "href") else {
            continue;
        };
        let href = href_raw.trim().to_string();
        if href.is_empty() {
            continue;
        }
        let etag = first_element_text(resp, "getetag")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(vcard_raw) = first_element_text(resp, "address-data") else {
            continue;
        };
        let vcard = vcard_raw.trim().to_string();
        if !vcard.is_empty() {
            entries.push(VCardEntry { href, etag, vcard });
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobileme_auth_header_matches_apple_format() {
        let h = mobileme_auth_header("123456789", "AQAAAABmmeToken==");
        let expected_b64 =
            base64::engine::general_purpose::STANDARD.encode(b"123456789:AQAAAABmmeToken==");
        assert_eq!(h, format!("X-MobileMe-AuthToken {expected_b64}"));
    }

    #[test]
    fn ssrf_guard_allows_only_icloud_https() {
        assert!(validate_icloud_contacts_url("https://p172-contacts.icloud.com:443").is_ok());
        assert!(validate_icloud_contacts_url(
            "https://gateway.icloud.com/contacts/12345/ck/card/abc123"
        )
        .is_ok());
        assert!(validate_icloud_contacts_url("https://icloud.com/test").is_ok());

        for bad in [
            "http://p172-contacts.icloud.com/card",
            "https://evil.com/card",
            "https://icloud.com.evil.com/card",
            "https://user:pass@p172-contacts.icloud.com/card",
            "https://127.0.0.1/card",
            "https://169.254.169.254/latest/meta-data",
            "https://p172-contacts.icloud.com:99999/card",
            "https://p172-contacts.icloud.com/bad url",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_icloud_contacts_url(bad).is_err(),
                "expected SSRF guard to reject {bad}"
            );
        }
    }

    #[test]
    fn xml_unescape_handles_entities_numeric_refs_and_cdata() {
        assert_eq!(
            xml_unescape("FN:Tom &amp; Jerry &lt;3&gt;&#13;&#10;NOTE:&quot;Hi&apos; &#x2764;"),
            "FN:Tom & Jerry <3>\r\nNOTE:\"Hi' ❤"
        );
        assert_eq!(
            xml_unescape("<![CDATA[BEGIN:VCARD\r\nFN:A & B\r\nEND:VCARD]]>"),
            "BEGIN:VCARD\r\nFN:A & B\r\nEND:VCARD"
        );
    }

    #[test]
    fn parses_propfind_addressbook_discovery() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <multistatus xmlns="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
          <response>
            <href>/123456/carddavhome/</href>
            <propstat><prop><resourcetype><collection/></resourcetype></prop></propstat>
          </response>
          <response>
            <href>/123456/carddavhome/card/</href>
            <propstat>
              <prop>
                <resourcetype><collection/><card:addressbook/></resourcetype>
                <displayname>Contacts</displayname>
              </prop>
            </propstat>
          </response>
        </multistatus>"#;
        assert_eq!(
            parse_addressbook_collection_href(xml, "123456").as_deref(),
            Some("/123456/carddavhome/card/")
        );
    }

    #[test]
    fn parses_sync_collection_changed_deleted_and_token() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <d:multistatus xmlns:d="DAV:">
          <d:response>
            <d:href>/123456/carddavhome/card/AAA.vcf</d:href>
            <d:propstat>
              <d:prop><d:getetag>"etag-1"</d:getetag></d:prop>
              <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
          </d:response>
          <d:response>
            <d:href>/123456/carddavhome/card/OLD.vcf</d:href>
            <d:status>HTTP/1.1 404 Not Found</d:status>
          </d:response>
          <d:sync-token>HwoJabc123==</d:sync-token>
        </d:multistatus>"#;
        let parsed = parse_sync_collection_xml(xml);
        assert_eq!(
            parsed.changed,
            vec![(
                "/123456/carddavhome/card/AAA.vcf".to_string(),
                Some("\"etag-1\"".to_string())
            )]
        );
        assert_eq!(
            parsed.deleted,
            vec!["/123456/carddavhome/card/OLD.vcf".to_string()]
        );
        assert_eq!(parsed.sync_token.as_deref(), Some("HwoJabc123=="));
    }

    #[test]
    fn parses_addressbook_multiget_and_unescapes_vcard() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
          <D:response>
            <D:href>/123456/carddavhome/card/1.vcf</D:href>
            <D:propstat>
              <D:prop>
                <D:getetag>"e1"</D:getetag>
                <C:address-data>BEGIN:VCARD&#13;&#10;VERSION:3.0&#13;&#10;FN:Alice &amp; Bob&#13;&#10;TEL:+14155550100&#13;&#10;END:VCARD</C:address-data>
              </D:prop>
              <D:status>HTTP/1.1 200 OK</D:status>
            </D:propstat>
          </D:response>
        </D:multistatus>"#;
        let entries = parse_multiget_xml(xml);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].href, "/123456/carddavhome/card/1.vcf");
        assert_eq!(entries[0].etag.as_deref(), Some("\"e1\""));
        assert!(entries[0].vcard.contains("FN:Alice & Bob\r\n"));
        assert!(entries[0].vcard.contains("TEL:+14155550100\r\n"));
    }
}
