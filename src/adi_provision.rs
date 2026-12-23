//! ADI provisioning session: the Apple HTTP exchange that drives direct
//! ClearADI (`crate::adi_provision_direct`) to produce a provisioned state
//! for the anonymous account (`ds_id = -2`, no Apple ID required).
//!
//! Protocol (see `docs/02-adi-and-anisette.md`):
//!   1. GET  `https://gsa.apple.com/grandslam/GsService2/lookup` -> URL bag.
//!   2. POST `urls.midStartProvisioning` (empty plist Request) -> `spim`.
//!   3. Direct ClearADI session init + `build_cpim` -> `cpim`.
//!   4. POST `urls.midFinishProvisioning` (`Request.cpim` = base64 cpim)
//!      -> `ptm` + `tk`.
//!   5. Direct ClearADI `decrypt_ptm` -> metadata, client secret, and MID.
//!
//! Pure Rust: `ureq` for HTTP and `crate::adi_provision_direct` for crypto.
//! No emulator, no external runtime, and no Apple binary required.
//!
//! # Apple original
//!
//! `akd` performs this exchange through `AKADIProxy`
//! (`startProvisioningWithDSID:SPIM:SPIMLength:outCPIM:outCPIMLength:outSession:`
//! and `endProvisioningWithSession:PTM:PTMLength:TK:TKLength:`), calling
//! `libstoreservicescore` exports `ADIProvisioningStart` and `ADIProvisioningEnd`.
//!
//! # Protocol notes
//!
//! - Errors arrive in-band as `Response.Status.ec` (`em` = message) even on
//!   HTTP 200. `ec = -29002` means the device identity (`X-Mme-Device-Id`)
//!   was already provisioned: provision each identity once and persist it.
//! - The body is an XML plist although `Content-Type` is
//!   `application/x-www-form-urlencoded`.
//! - TLS: `gsa.apple.com` chains to Apple's private root, so the client pins
//!   the embedded Apple Root CA (`src/adi_apple_root.pem`).

use crate::error::{IMessageError, Result};
use std::collections::HashMap;

const LOOKUP_URL: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";

const START_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
                                     <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                                     <plist version="1.0">
                                     <dict>
                                     	<key>Header</key>
                                     	<dict/>
                                     	<key>Request</key>
                                     	<dict/>
                                     </dict>
                                     </plist>"#;

const END_BODY_TMPL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Header</key>
	<dict/>
	<key>Request</key>
	<dict>
		<key>cpim</key>
		<string>{cpim}</string>
	</dict>
</dict>
</plist>"#;

fn prov_err(msg: impl Into<String>) -> IMessageError {
    IMessageError::Anisette(format!("ADI provisioning session: {}", msg.into()))
}

/// Device identity sent in the AuthKit headers. Apple rejects (ec -29002)
/// re-provisioning of an already-used identity, so callers should generate a
/// fresh one per device and persist it alongside the resulting `adi.pb`.
#[derive(Debug, Clone)]
pub struct DeviceHeaders {
    /// X-Mme-Device-Id: uppercase UUID.
    pub unique_device_id: String,
    /// X-MMe-Client-Info, e.g.
    /// "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>".
    pub server_friendly_description: String,
    /// X-Apple-I-MD-LU: 64 uppercase hex chars.
    pub local_user_uuid: String,
}

impl DeviceHeaders {
    /// A fresh random identity (UUIDv4 + 32 random bytes hex).
    pub fn generate() -> Self {
        let mut b16 = [0u8; 16];
        let mut b32 = [0u8; 32];
        use std::io::Read;
        let mut ur = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
        ur.read_exact(&mut b16).expect("urandom");
        ur.read_exact(&mut b32).expect("urandom");
        // UUIDv4 variant/version bits
        b16[6] = (b16[6] & 0x0f) | 0x40;
        b16[8] = (b16[8] & 0x3f) | 0x80;
        let h = |b: &[u8]| b.iter().map(|x| format!("{:02X}", x)).collect::<String>();
        let u = h(&b16);
        let (hw, ver, build) = crate::ids::device_hw_ver_build();
        Self {
            unique_device_id: format!(
                "{}-{}-{}-{}-{}",
                &u[0..8], &u[8..12], &u[12..16], &u[16..20], &u[20..32]
            ),
            server_friendly_description: format!(
                "<{hw}> <Mac OS X;{ver};{build}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
            ),
            local_user_uuid: h(&b32),
        }
    }
}

/// The GrandSlam provisioning exchange. Not Clone: each session holds a ureq agent.
pub struct ProvisioningSession {
    agent: ureq::Agent,
    headers: DeviceHeaders,
    url_bag: HashMap<String, String>,
}

impl ProvisioningSession {
    /// Create a session for `headers`; call `load_url_bag` (or the
    /// top-level [`provision_direct`]) before starting a provisioning round.
    pub fn new(headers: DeviceHeaders) -> Self {
        Self {
            // TLS pinned to Apple's private root; see crate::tls.
            agent: crate::tls::apple_root_only_agent(),
            headers,
            url_bag: HashMap::new(),
        }
    }

    fn base_headers(&self, req: ureq::Request) -> ureq::Request {
        let mut r = req
            .set("User-Agent", "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0")
            .set("Content-Type", "text/x-xml-plist")
            .set("Connection", "keep-alive")
            .set("X-Mme-Device-Id", &self.headers.unique_device_id)
            .set("X-MMe-Client-Info", &self.headers.server_friendly_description)
            .set("X-Apple-I-MD-LU", &self.headers.local_user_uuid)
            .set("X-Apple-Client-App-Name", "Setup")
            .set("X-Apple-I-TimeZone", "UTC")
            .set("X-Apple-Locale", "en_US");
        if let Some(serial) = crate::ids::local_hardware_serial() {
            r = r.set("X-Apple-I-SRL-NO", &serial);
        }
        r
    }

    fn client_time() -> String {
        // ISO-8601 UTC timestamp with seconds precision.
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("{}", civil_from_days(secs))
    }

    fn get_plist(&self, url: &str) -> Result<plist::Value> {
        let resp = self
            .base_headers(self.agent.get(url))
            .call()
            .map_err(|e| prov_err(format!("GET {} failed: {}", url, e)))?;
        let body = resp
            .into_string()
            .map_err(|e| prov_err(format!("GET {}: body read failed: {}", url, e)))?;
        plist::from_bytes(body.as_bytes())
            .map_err(|e| prov_err(format!("GET {}: bad plist: {}", url, e)))
    }

    fn post_plist(&self, url: &str, body: &str) -> Result<plist::Value> {
        let req = self.base_headers(self.agent.post(url));
        let req = req.set("X-Apple-I-Client-Time", &Self::client_time());
        let resp = req
            .send_string(body)
            .map_err(|e| prov_err(format!("POST {} failed: {}", url, e)))?;
        let status = resp.status();
        let text = resp
            .into_string()
            .map_err(|e| prov_err(format!("POST {}: body read failed: {}", url, e)))?;
        let value: plist::Value = plist::from_bytes(text.as_bytes())
            .map_err(|e| prov_err(format!("POST {}: bad plist (http {}): {}", url, status, e)))?;
        // GrandSlam reports errors in-band: Response.Status.ec != 0
        if let Some(status_dict) = value
            .as_dictionary()
            .and_then(|d| d.get("Response"))
            .and_then(|r| r.as_dictionary())
            .and_then(|d| d.get("Status"))
            .and_then(|s| s.as_dictionary())
        {
            let ec = status_dict.get("ec").and_then(|v| v.as_signed_integer()).unwrap_or(0);
            if ec != 0 {
                let em = status_dict.get("em").and_then(|v| v.as_string()).unwrap_or("");
                return Err(prov_err(format!(
                    "POST {}: server error ec={} ({})",
                    url, ec, em
                )));
            }
        }
        Ok(value)
    }

    /// Fetch the GrandSlam url bag (midStartProvisioning / midFinishProvisioning).
    pub fn load_url_bag(&mut self) -> Result<()> {
        let value = self.get_plist(LOOKUP_URL)?;
        let urls = value
            .as_dictionary()
            .and_then(|d| d.get("urls"))
            .and_then(|u| u.as_dictionary())
            .ok_or_else(|| prov_err("lookup response has no urls dict"))?;
        self.url_bag = urls
            .iter()
            .filter_map(|(k, v)| v.as_string().map(|s| (k.clone(), s.to_string())))
            .collect();
        Ok(())
    }

    fn bag_url(&self, key: &str) -> Result<&str> {
        self.url_bag
            .get(key)
            .map(|s| s.as_str())
            .ok_or_else(|| prov_err(format!("url bag missing {}", key)))
    }
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| prov_err(format!("base64 decode failed: {}", e)))
}

fn b64_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Result of direct ClearADI provisioning, ready for `DirectAnisette`.
/// Zeroized on drop: client_secret is the long-lived device secret.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct DirectProvisioned {
    pub metadata: Vec<u8>,
    pub client_secret: [u8; 32],
    pub mid: [u8; 60],
    pub rinfo: String,
}

/// Provision directly through ClearADI (`crate::adi_provision_direct`).
pub fn provision_direct(ds_id: i64, headers: &DeviceHeaders) -> Result<DirectProvisioned> {
    let mut session = ProvisioningSession::new(headers.clone());
    session.load_url_bag()?;
    let start = session.post_plist(session.bag_url("midStartProvisioning")?, START_BODY)?;
    let spim_b64 = start
        .as_dictionary()
        .and_then(|d| d.get("Response"))
        .and_then(|r| r.as_dictionary())
        .and_then(|d| d.get("spim"))
        .and_then(|s| s.as_string())
        .ok_or_else(|| prov_err("startMachineProvisioning response has no spim"))?;
    let spim_bytes = b64_decode(spim_b64)?;
    let spim = crate::adi_provision_direct::parse_spim(&spim_bytes)
        .ok_or_else(|| prov_err("invalid spim framing"))?;
    let session_ctx = crate::adi_provision_direct::init_session(spim.payload);
    let random = crate::adi_provision_direct::CpimRandom::random();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs() as i64)
        .unwrap_or(0);
    let cpim = crate::adi_provision_direct::build_cpim(
        &session_ctx,
        spim.payload,
        spim.trailing,
        ds_id,
        now,
        &random,
    )?;
    let body = END_BODY_TMPL.replace("{cpim}", &b64_encode(&cpim));
    let end = session.post_plist(session.bag_url("midFinishProvisioning")?, &body)?;
    let response = end
        .as_dictionary()
        .and_then(|d| d.get("Response"))
        .and_then(|r| r.as_dictionary())
        .ok_or_else(|| prov_err("finishMachineProvisioning response has no Response dict"))?;
    let ptm_bytes = b64_decode(
        response
            .get("ptm")
            .and_then(|s| s.as_string())
            .ok_or_else(|| prov_err("finishMachineProvisioning response has no ptm"))?,
    )?;
    let tk = b64_decode(
        response
            .get("tk")
            .and_then(|s| s.as_string())
            .ok_or_else(|| prov_err("finishMachineProvisioning response has no tk"))?,
    )?;
    let rinfo = response
        .get("X-Apple-I-MD-RINFO")
        .and_then(|s| s.as_string())
        .unwrap_or_default()
        .to_string();
    let ptm = crate::adi_provision_direct::parse_ptm(&ptm_bytes)
        .ok_or_else(|| prov_err("invalid ptm framing"))?;
    let tk: &[u8; 16] = tk
        .as_slice()
        .try_into()
        .map_err(|_| prov_err(format!("tk must be 16 bytes, got {}", tk.len())))?;
    let key = crate::adi_provision_direct::encrypt(&session_ctx, None, tk);
    let key: &[u8; 16] = key
        .as_slice()
        .try_into()
        .map_err(|_| prov_err("derived key must be 16 bytes"))?;
    let decrypted = crate::adi_provision_direct::decrypt_ptm(key, ptm.payload, ptm.seed)?;
    let provisioned = crate::adi_provision_direct::ProvisionedData::from_decrypt(
        &decrypted,
        &random.draw1,
        &random.draw2,
        &random.draw3,
    )
    .ok_or_else(|| prov_err("PTM gate validation failed"))?;
    // Destructure without moving out of a Drop type: clone the fields and
    // let the ProvisionedData zeroize itself.
    Ok(DirectProvisioned {
        metadata: provisioned.metadata.clone(),
        client_secret: provisioned.client_secret,
        mid: provisioned.mid,
        rinfo,
    })
}

/// Seconds-since-epoch to civil date + clock time as an ISO-8601 string
/// "YYYY-MM-DDThh:mm:ss+00:00" (UTC). Howard Hinnant's days-from-civil
/// algorithm, no external dependency.
fn civil_from_days(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
