//! Anisette header generation (`AuthKit` / `AKNativeAnisetteService`).
//!
//! Produces per-request machine authentication headers (`X-Apple-I-MD`,
//! `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`,
//! `X-Mme-Device-Id`, `X-Apple-I-Client-Time`, `X-Apple-I-TimeZone`,
//! `X-Apple-Locale`, and optional `X-Apple-I-SRL-NO`) required by GrandSlam,
//! MME, and CloudKit endpoints.
//!
//! Two providers are available:
//! - [`DirectAnisette`]: pure-Rust ClearADI OTP generation using
//!   [`crate::adi_otp_direct::anisette_otp`] and persisted `0600` JSON state.
//! - [`MacAnisetteProvider`]: optional subprocess or HTTP Anisette helper
//!   configured via environment variables (`IMSG_ANISETTE_CMD` / `ANISETTE_CMD`
//!   or `IMSG_ANISETTE_URL` / `ANISETTE_URL`).

use crate::adi_provision::DirectProvisioned;
use crate::error::{IMessageError, Result};
use base64::Engine as _;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroize;

/// Default routing info value sent when the server omits `X-Apple-I-MD-RINFO`.
const DEFAULT_ROUTING_INFO: &str = "17106176";

/// Maximum response size accepted from an HTTP Anisette helper.
const MAX_HELPER_RESPONSE_BYTES: usize = 64 * 1024;

/// Fresh Anisette header values for a single Apple request.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AnisetteData {
    /// Base64-encoded one-time password (`X-Apple-I-MD`).
    pub one_time_password: String,
    /// Base64-encoded 60-byte machine identifier (`X-Apple-I-MD-M`).
    pub machine_id: String,
    /// Routing info (`X-Apple-I-MD-RINFO`), numeric decimal string or base64.
    pub routing_info: String,
    /// 64-char uppercase hex local user UUID (`X-Apple-I-MD-LU`).
    pub local_user_uuid: String,
    /// Uppercase UUID device identifier (`X-Mme-Device-Id`).
    pub device_id: String,
    /// Optional hardware serial number (`X-Apple-I-SRL-NO`).
    #[serde(default)]
    pub serial_number: String,
    /// UTC ISO-8601 timestamp (`X-Apple-I-Client-Time`, e.g. `2026-12-20T12:00:00Z`).
    pub client_time: String,
    /// Timezone abbreviation (`X-Apple-I-TimeZone`, e.g. `UTC`).
    pub timezone: String,
    /// POSIX locale (`X-Apple-Locale`, e.g. `en_US`).
    pub locale: String,
    /// Optional `X-MMe-Client-Info` string.
    #[serde(default)]
    pub client_info: String,
}

impl AnisetteData {
    /// Normalize `routing_info` into a decimal string suitable for
    /// `X-Apple-I-MD-RINFO`. Converts 8-byte base64 routing values into their
    /// big-endian `u64` decimal representation.
    pub fn routing_info_decimal(&self) -> String {
        let trimmed = self.routing_info.trim();
        if trimmed.is_empty() {
            return DEFAULT_ROUTING_INFO.to_string();
        }
        if trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return trimmed.to_string();
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
            if decoded.len() == 8 {
                let val = u64::from_be_bytes(decoded.try_into().expect("8 bytes"));
                return val.to_string();
            }
            if !decoded.is_empty() && decoded.len() < 8 {
                let mut buf = [0u8; 8];
                buf[8 - decoded.len()..].copy_from_slice(&decoded);
                return u64::from_be_bytes(buf).to_string();
            }
        }
        trimmed.to_string()
    }

    /// Return `client_info` if set, otherwise build a default AuthKit
    /// `X-MMe-Client-Info` header string from [`crate::ids::device_hw_ver_build`].
    pub fn client_info_or_default(&self) -> String {
        if !self.client_info.trim().is_empty() {
            return self.client_info.clone();
        }
        let (hw, ver, build) = crate::ids::device_hw_ver_build();
        format!("<{hw}> <Mac OS X;{ver};{build}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
    }

    /// Convert into the `cpd` (client-provided data) plist dictionary expected
    /// inside GrandSlam requests.
    pub fn to_plist_dictionary(&self) -> plist::Dictionary {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "X-Apple-I-Client-Time".to_string(),
            plist::Value::String(self.client_time.clone()),
        );
        dict.insert(
            "X-Apple-I-MD".to_string(),
            plist::Value::String(self.one_time_password.clone()),
        );
        dict.insert(
            "X-Apple-I-MD-M".to_string(),
            plist::Value::String(self.machine_id.clone()),
        );
        dict.insert(
            "X-Apple-I-MD-RINFO".to_string(),
            plist::Value::String(self.routing_info_decimal()),
        );
        dict.insert(
            "X-Apple-I-MD-LU".to_string(),
            plist::Value::String(self.local_user_uuid.clone()),
        );
        dict.insert(
            "X-Mme-Device-Id".to_string(),
            plist::Value::String(self.device_id.clone()),
        );
        if !self.timezone.is_empty() {
            dict.insert(
                "X-Apple-I-TimeZone".to_string(),
                plist::Value::String(self.timezone.clone()),
            );
        }
        if !self.locale.is_empty() {
            dict.insert(
                "X-Apple-Locale".to_string(),
                plist::Value::String(self.locale.clone()),
            );
        }
        if !self.serial_number.is_empty() {
            dict.insert(
                "X-Apple-I-SRL-NO".to_string(),
                plist::Value::String(self.serial_number.clone()),
            );
        }
        dict
    }
}

/// Pluggable provider of fresh per-request Anisette headers.
pub trait AnisetteProvider {
    /// Generate a fresh [`AnisetteData`] snapshot for the current timestamp.
    fn get_data(&mut self) -> Result<AnisetteData>;
}

/// Device and locale metadata accompanying a provisioned ClearADI state.
#[derive(Debug, Clone)]
pub struct AnisetteConfig {
    pub adi_identifier: String,
    pub ds_id: i64,
    pub routing_info: String,
    pub local_user_uuid: String,
    pub device_id: String,
    pub serial_number: String,
    pub timezone: String,
    pub locale: String,
    pub client_info: String,
}

/// Pure-Rust Anisette provider backed by ClearADI (`crate::adi_otp_direct`).
pub struct DirectAnisette {
    config: AnisetteConfig,
    provisioned: DirectProvisioned,
}

impl DirectAnisette {
    /// Create a provider from an [`AnisetteConfig`] and freshly provisioned
    /// [`DirectProvisioned`] material.
    pub fn new(config: AnisetteConfig, provisioned: DirectProvisioned) -> Self {
        Self {
            config,
            provisioned,
        }
    }

    /// Borrow the underlying device configuration.
    pub fn config(&self) -> &AnisetteConfig {
        &self.config
    }

    /// Persist the provisioned ClearADI state atomically with `0600`
    /// permissions on Unix.
    pub fn save_state(&self, path: &Path) -> Result<()> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let payload = serde_json::json!({
            "metadata": b64.encode(&self.provisioned.metadata),
            "client_secret": b64.encode(self.provisioned.client_secret),
            "mid": b64.encode(self.provisioned.mid),
            "rinfo": self.provisioned.rinfo,
        });
        let mut body = serde_json::to_string_pretty(&payload)
            .map_err(|e| IMessageError::Anisette(format!("encode direct state: {e}")))?;
        let res = write_atomic_0600(path, body.as_bytes());
        body.zeroize();
        res
    }

    /// Load a previously saved ClearADI state JSON file. Returns `Ok(None)`
    /// when `path` does not exist.
    pub fn load_state(path: &Path, mut config: AnisetteConfig) -> Result<Option<Self>> {
        let mut raw = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(IMessageError::Anisette(format!(
                    "read direct state {}: {e}",
                    path.display()
                )));
            }
        };
        let value: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| IMessageError::Anisette(format!("parse direct state: {e}")))?;
        raw.zeroize();

        let b64 = base64::engine::general_purpose::STANDARD;
        let decode_field = |key: &str| -> Result<Vec<u8>> {
            let s = value[key]
                .as_str()
                .ok_or_else(|| IMessageError::Anisette(format!("direct state missing {key}")))?;
            b64.decode(s)
                .map_err(|e| IMessageError::Anisette(format!("direct state {key} b64: {e}")))
        };

        let metadata = decode_field("metadata")?;
        let mut secret_vec = decode_field("client_secret")
            .or_else(|_| decode_field("clientSecret"))?;
        let client_secret: [u8; 32] = secret_vec.as_slice().try_into().map_err(|_| {
            IMessageError::Anisette(format!(
                "direct state client_secret must be 32 bytes, got {}",
                secret_vec.len()
            ))
        })?;
        secret_vec.zeroize();

        let mid_vec = decode_field("mid")?;
        let mid: [u8; 60] = mid_vec.as_slice().try_into().map_err(|_| {
            IMessageError::Anisette(format!(
                "direct state mid must be 60 bytes, got {}",
                mid_vec.len()
            ))
        })?;

        let rinfo = value["rinfo"].as_str().unwrap_or_default().to_string();
        if config.routing_info.is_empty() && !rinfo.is_empty() {
            config.routing_info = rinfo.clone();
        }

        Ok(Some(Self {
            config,
            provisioned: DirectProvisioned {
                metadata,
                client_secret,
                mid,
                rinfo,
            },
        }))
    }

    /// Generate [`AnisetteData`] at an explicit Unix timestamp (seconds).
    pub fn get_data_at(&self, unix_seconds: i64) -> AnisetteData {
        let b64 = base64::engine::general_purpose::STANDARD;
        let otp = crate::adi_otp_direct::anisette_otp(
            1,
            &self.provisioned.metadata,
            &self.provisioned.client_secret,
            unix_seconds,
        );
        let routing_info = if !self.config.routing_info.is_empty() {
            self.config.routing_info.clone()
        } else if !self.provisioned.rinfo.is_empty() {
            self.provisioned.rinfo.clone()
        } else {
            DEFAULT_ROUTING_INFO.to_string()
        };
        AnisetteData {
            one_time_password: b64.encode(otp),
            machine_id: b64.encode(self.provisioned.mid),
            routing_info,
            local_user_uuid: self.config.local_user_uuid.clone(),
            device_id: self.config.device_id.clone(),
            serial_number: self.config.serial_number.clone(),
            client_time: format_utc_iso8601(unix_seconds.max(0) as u64),
            timezone: if self.config.timezone.is_empty() {
                "UTC".to_string()
            } else {
                self.config.timezone.clone()
            },
            locale: if self.config.locale.is_empty() {
                "en_US".to_string()
            } else {
                self.config.locale.clone()
            },
            client_info: self.config.client_info.clone(),
        }
    }
}

impl AnisetteProvider for DirectAnisette {
    fn get_data(&mut self) -> Result<AnisetteData> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok(self.get_data_at(now))
    }
}

/// Optional external Anisette helper (local macOS `akd` subprocess or HTTP endpoint).
#[derive(Debug, Clone)]
pub enum MacAnisetteProvider {
    /// Execute a local helper command printing JSON to stdout.
    Command { program: String, args: Vec<String> },
    /// Fetch JSON Anisette headers from an HTTP(S) helper URL.
    Url(String),
}

impl MacAnisetteProvider {
    /// Check environment variables (`IMSG_ANISETTE_CMD`, `ANISETTE_CMD`,
    /// `IMSG_ANISETTE_URL`, `ANISETTE_URL`). Returns `Err` when none are set so
    /// callers cleanly fall back to [`DirectAnisette`].
    pub fn from_env() -> Result<Self> {
        for var in ["IMSG_ANISETTE_CMD", "ANISETTE_CMD"] {
            if let Ok(cmd) = std::env::var(var) {
                let trimmed = cmd.trim();
                if !trimmed.is_empty() {
                    return Self::from_command_line(trimmed);
                }
            }
        }
        for var in ["IMSG_ANISETTE_URL", "ANISETTE_URL"] {
            if let Ok(url) = std::env::var(var) {
                let trimmed = url.trim();
                if !trimmed.is_empty() {
                    return Ok(Self::Url(trimmed.to_string()));
                }
            }
        }
        Err(IMessageError::Anisette(
            "no external Anisette helper configured in environment".into(),
        ))
    }

    /// Build a subprocess provider from a whitespace-delimited command line.
    pub fn from_command_line(cmdline: &str) -> Result<Self> {
        let mut parts = cmdline.split_whitespace();
        let program = parts
            .next()
            .ok_or_else(|| IMessageError::Anisette("empty Anisette command line".into()))?
            .to_string();
        let args = parts.map(str::to_string).collect();
        Ok(Self::Command { program, args })
    }

    /// Build an HTTP helper provider from a URL.
    pub fn from_url(url: impl Into<String>) -> Self {
        Self::Url(url.into())
    }
}

impl AnisetteProvider for MacAnisetteProvider {
    fn get_data(&mut self) -> Result<AnisetteData> {
        let raw_json = match self {
            Self::Command { program, args } => {
                let output = std::process::Command::new(program.as_str())
                    .args(args.iter())
                    .output()
                    .map_err(|e| {
                        IMessageError::Anisette(format!("spawn Anisette helper {program}: {e}"))
                    })?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(IMessageError::Anisette(format!(
                        "Anisette helper exited with {}: {}",
                        output.status,
                        stderr.trim()
                    )));
                }
                String::from_utf8(output.stdout).map_err(|e| {
                    IMessageError::Anisette(format!("Anisette helper output is not UTF-8: {e}"))
                })?
            }
            Self::Url(url) => {
                let agent = crate::tls::apple_no_redirect_agent();
                let resp = agent
                    .get(url)
                    .call()
                    .map_err(|e| IMessageError::Anisette(format!("GET {url} failed: {e}")))?;
                let mut bytes = Vec::new();
                resp.into_reader()
                    .take((MAX_HELPER_RESPONSE_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map_err(|e| IMessageError::Anisette(format!("read {url}: {e}")))?;
                if bytes.len() > MAX_HELPER_RESPONSE_BYTES {
                    return Err(IMessageError::Anisette(
                        "Anisette helper response exceeded 64 KiB limit".into(),
                    ));
                }
                String::from_utf8(bytes).map_err(|e| {
                    IMessageError::Anisette(format!("Anisette helper response not UTF-8: {e}"))
                })?
            }
        };
        parse_helper_json(&raw_json)
    }
}

fn parse_helper_json(raw: &str) -> Result<AnisetteData> {
    let v: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| IMessageError::Anisette(format!("parse Anisette helper JSON: {e}")))?;
    let pick = |keys: &[&str]| -> String {
        for key in keys {
            if let Some(s) = v.get(*key).and_then(|x| x.as_str()) {
                return s.to_string();
            }
            if let Some(n) = v.get(*key).and_then(|x| x.as_u64()) {
                return n.to_string();
            }
        }
        String::new()
    };

    let otp = pick(&["one_time_password", "X-Apple-I-MD", "otp"]);
    let mid = pick(&["machine_id", "X-Apple-I-MD-M", "mid"]);
    if otp.is_empty() || mid.is_empty() {
        return Err(IMessageError::Anisette(
            "Anisette helper JSON missing X-Apple-I-MD or X-Apple-I-MD-M".into(),
        ));
    }
    let now_iso = format_utc_iso8601(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    let client_time = {
        let t = pick(&["client_time", "X-Apple-I-Client-Time"]);
        if t.is_empty() { now_iso } else { t }
    };
    let timezone = {
        let tz = pick(&["timezone", "X-Apple-I-TimeZone"]);
        if tz.is_empty() { "UTC".to_string() } else { tz }
    };
    let locale = {
        let loc = pick(&["locale", "X-Apple-Locale"]);
        if loc.is_empty() { "en_US".to_string() } else { loc }
    };

    Ok(AnisetteData {
        one_time_password: otp,
        machine_id: mid,
        routing_info: pick(&["routing_info", "X-Apple-I-MD-RINFO", "rinfo"]),
        local_user_uuid: pick(&["local_user_uuid", "X-Apple-I-MD-LU"]),
        device_id: pick(&["device_id", "X-Mme-Device-Id"]),
        serial_number: pick(&["serial_number", "X-Apple-I-SRL-NO"]),
        client_time,
        timezone,
        locale,
        client_info: pick(&["client_info", "X-MMe-Client-Info", "X-Mme-Client-Info"]),
    })
}

/// Format Unix seconds since epoch as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_utc_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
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

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                IMessageError::Anisette(format!("create dir {}: {e}", parent.display()))
            })?;
        }
    }
    #[cfg(unix)]
    {
        use rand::RngCore;
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let tmp = path.with_extension(format!(
            "adi-{}-{}-tmp",
            std::process::id(),
            hex::encode(suffix)
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Anisette(format!("open tmp: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| IMessageError::Anisette(format!("write tmp: {e}")))?;
        file.sync_all()
            .map_err(|e| IMessageError::Anisette(format!("sync tmp: {e}")))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| IMessageError::Anisette(format!("rename state: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
            .map_err(|e| IMessageError::Anisette(format!("write state: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> AnisetteConfig {
        AnisetteConfig {
            adi_identifier: "0123456789abcdef".into(),
            ds_id: -2,
            routing_info: "17106176".into(),
            local_user_uuid: "A".repeat(64),
            device_id: "11111111-2222-4333-8444-555555555555".into(),
            serial_number: "C02TEST12345".into(),
            timezone: "UTC".into(),
            locale: "en_US".into(),
            client_info: "<Mac16,9> <macOS;15.0;24A335> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                .into(),
        }
    }

    #[test]
    fn direct_anisette_save_load_and_otp_generation() {
        let dir = std::env::temp_dir().join(format!("imsg-ani-test-{}", std::process::id()));
        let path = dir.join("direct-state.json");
        let _ = std::fs::remove_file(&path);

        let prov = DirectProvisioned {
            metadata: vec![0x42; 0x190],
            client_secret: [0x17; 32],
            mid: [0x99; 60],
            rinfo: "17106176".into(),
        };
        let ani = DirectAnisette::new(sample_config(), prov);
        ani.save_state(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut loaded = DirectAnisette::load_state(&path, sample_config())
            .unwrap()
            .expect("state must load");
        let data = loaded.get_data_at(1_766_232_000);
        assert_eq!(data.client_time, "2025-12-20T12:00:00Z");

        let b64 = base64::engine::general_purpose::STANDARD;
        assert_eq!(b64.decode(&data.one_time_password).unwrap().len(), 28);
        assert_eq!(b64.decode(&data.machine_id).unwrap().len(), 60);

        let dict = data.to_plist_dictionary();
        assert_eq!(
            dict.get("X-Apple-I-MD-RINFO").and_then(|v| v.as_string()),
            Some("17106176")
        );
        assert_eq!(
            dict.get("X-Apple-I-SRL-NO").and_then(|v| v.as_string()),
            Some("C02TEST12345")
        );
        let _ = loaded.get_data().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn routing_info_converts_base64_and_preserves_decimal() {
        let mut d = AnisetteData {
            one_time_password: "otp".into(),
            machine_id: "mid".into(),
            routing_info: base64::engine::general_purpose::STANDARD
                .encode(17_106_176u64.to_be_bytes()),
            local_user_uuid: "LU".into(),
            device_id: "DEV".into(),
            serial_number: String::new(),
            client_time: "2026-12-20T12:00:00Z".into(),
            timezone: "UTC".into(),
            locale: "en_US".into(),
            client_info: String::new(),
        };
        assert_eq!(d.routing_info_decimal(), "17106176");

        d.routing_info = "50660608".into();
        assert_eq!(d.routing_info_decimal(), "50660608");

        d.routing_info = String::new();
        assert_eq!(d.routing_info_decimal(), DEFAULT_ROUTING_INFO);
    }

    #[test]
    fn helper_json_accepts_apple_header_names() {
        let raw = r#"{
            "X-Apple-I-MD": "b3Rw",
            "X-Apple-I-MD-M": "bWlk",
            "X-Apple-I-MD-RINFO": "17106176",
            "X-Apple-I-MD-LU": "ABCDEF",
            "X-Mme-Device-Id": "DEV-UUID"
        }"#;
        let parsed = parse_helper_json(raw).unwrap();
        assert_eq!(parsed.one_time_password, "b3Rw");
        assert_eq!(parsed.machine_id, "bWlk");
        assert_eq!(parsed.routing_info_decimal(), "17106176");
        assert_eq!(parsed.device_id, "DEV-UUID");
    }
}
