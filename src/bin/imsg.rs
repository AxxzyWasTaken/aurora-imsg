//! `imsg` - pure-Rust iMessage CLI client.
//!
//! State directory resolution (`IMSG_STATE_DIR` > `LIVE_STATE_DIR` >
//! existing `$HOME/.imsg-state` > `$XDG_DATA_HOME/imsg` > `$HOME/.local/share/imsg`):
//!   config.json        default handle, Apple ID email, and BAA signer config
//!   device.json        persistent device identity
//!   direct-state.json  provisioned ClearADI state      (`imsg provision`)
//!   client.json        GrandSlam + MME sessions        (`imsg login` / `twofa`)
//!   ids_auth.json      RSA-2048 reg key + auth cert    (`imsg auth-cert`)
//!   push_identity.json APNs push cert/key + token      (`imsg enroll-push` / `import-push`)
//!   ngm_identity.json  NGM/PQ3 device + prekey + Kyber (`imsg register`)
//!   ids_cert.der       IDS com.apple.madrid cert       (`imsg register`)
//!   ids_key.der        RSA-2048 IDS signing key        (`imsg register`)
//!   store.json         LocalStore (chats/messages/sync tokens/ratchet state)
//!   pcs_messages3.bin  PCS Messages3 service key       (optional, for `read`)
//!   pcs_photos.bin     PCS Photos service key          (optional, for `photos`)
//!
//! Never commit the state directory; it holds live tokens and cryptographic keys.

use imsg::adi_provision::{provision_direct, DeviceHeaders};
use imsg::anisette::{
    AnisetteConfig, AnisetteProvider, DirectAnisette, MacAnisetteProvider,
};
use imsg::apns::{
    obtain_push_identity, obtain_push_identity_aurora_sep, CourierLifecycle, PushIdentity, PushKey,
    RsaPrivateKey,
};
use imsg::aurora_baa::AuroraBaaClient;
use imsg::client::{AuthOutcome, Client};
use imsg::cloudkit::CloudKitClient;
use imsg::csr::{cert_validity_unix, IdsRegistrationRsaKeyPair};
use imsg::error::{IMessageError, Result};
use imsg::ids::{
    build_register_request, AuthSignatureMaterial, BaaSigner, IdsAuthMaterial, IdsClient,
    RemoteBaaSigner,
};
use imsg::messages::{
    IdSigningKey, IdsMessageIdentity, Messenger, ReceivedEvent, TOPIC_MADRID, TOPIC_PRIVATE_IDS,
};
use imsg::nac::{NacProvider, PureRustNacProvider};
use imsg::ngm::NgmIdentity;
use imsg::store::{LocalStore, StoredMessage};
use imsg::{msgtext, pcs, pcs_zone};
use rand::RngCore;
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MSG_ZONE: &str = "messageManateeZone";
const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// State directory & atomic helpers
// ---------------------------------------------------------------------------

fn state_dir() -> Result<PathBuf> {
    for var in ["IMSG_STATE_DIR", "LIVE_STATE_DIR"] {
        if let Ok(explicit) = std::env::var(var) {
            if !explicit.trim().is_empty() {
                return Ok(PathBuf::from(explicit));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let legacy = PathBuf::from(&home).join(".imsg-state");
        if legacy.exists() {
            return Ok(legacy);
        }
    }
    LocalStore::default_state_dir()
}

// ---------------------------------------------------------------------------
// User config & interactive prompt helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct CliConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apple_id_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    service_certs: HashMap<String, Vec<u8>>,
}

fn load_config(dir: &Path) -> CliConfig {
    let p = dir.join("config.json");
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_config(dir: &Path, cfg: &CliConfig) -> Result<()> {
    let val = serde_json::to_value(cfg)
        .map_err(|e| IMessageError::Storage(format!("encode config.json: {e}")))?;
    save_json_0600(&dir.join("config.json"), &val)
}

/// Normalize a bare email or phone number into an IDS URI (`mailto:` / `tel:`).
fn normalize_handle(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with("mailto:") || s.starts_with("tel:") {
        return s.to_string();
    }
    if s.contains('@') {
        return format!("mailto:{s}");
    }
    if s.starts_with('+') || s.chars().all(|c| c.is_ascii_digit() || matches!(c, '-' | ' ' | '(' | ')')) {
        let cleaned: String = s
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect();
        if !cleaned.is_empty() {
            return format!("tel:{cleaned}");
        }
    }
    s.to_string()
}

fn resolve_handle(dir: &Path) -> Result<String> {
    if let Ok(h) = std::env::var("IMSG_HANDLE") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return Ok(normalize_handle(trimmed));
        }
    }
    if let Some(h) = load_config(dir).default_handle {
        if !h.trim().is_empty() {
            return Ok(normalize_handle(&h));
        }
    }
    Err(IMessageError::Auth(
        "no default handle set; run: imsg setup (or set IMSG_HANDLE)".into(),
    ))
}

fn resolve_email(dir: &Path) -> Result<String> {
    if let Ok(e) = std::env::var("APPLE_ID_EMAIL") {
        let trimmed = e.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(e) = load_config(dir).apple_id_email {
        if !e.trim().is_empty() {
            return Ok(e);
        }
    }
    Err(IMessageError::Auth(
        "missing Apple ID email; run: imsg setup (or set APPLE_ID_EMAIL)".into(),
    ))
}

fn prompt_line(label: &str) -> Result<String> {
    use std::io::Write as _;
    print!("{label}");
    std::io::stdout()
        .flush()
        .map_err(IMessageError::Io)?;
    let mut buf = String::new();
    let n = std::io::stdin()
        .read_line(&mut buf)
        .map_err(IMessageError::Io)?;
    if n == 0 {
        return Err(IMessageError::Auth("input closed before response".into()));
    }
    Ok(buf.trim().to_string())
}

fn prompt_password(label: &str) -> Result<String> {
    use std::io::Write as _;
    print!("{label}");
    std::io::stdout()
        .flush()
        .map_err(IMessageError::Io)?;
    #[cfg(unix)]
    struct EchoGuard(bool);
    #[cfg(unix)]
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.0 {
                let _ = std::process::Command::new("stty").arg("echo").status();
            }
        }
    }
    #[cfg(unix)]
    let _guard = {
        let disabled = std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        EchoGuard(disabled)
    };
    let mut buf = String::new();
    let n = std::io::stdin()
        .read_line(&mut buf)
        .map_err(IMessageError::Io)?;
    println!();
    if n == 0 {
        return Err(IMessageError::Auth("input closed before password".into()));
    }
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_validity(not_after: u64) -> (bool, String) {
    let now = now_unix_secs();
    if not_after <= now {
        let ago = (now - not_after) / 86_400;
        (false, format!("expired {ago}d ago"))
    } else {
        let days = (not_after - now) / 86_400;
        (true, format!("valid, {days}d left"))
    }
}

fn load_json(p: &Path) -> Result<serde_json::Value> {
    let raw = std::fs::read_to_string(p)
        .map_err(|e| IMessageError::Storage(format!("read {}: {e}", p.display())))?;
    serde_json::from_str(&raw)
        .map_err(|e| IMessageError::Storage(format!("parse {}: {e}", p.display())))
}

fn save_json_0600(p: &Path, v: &serde_json::Value) -> Result<()> {
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = p.with_extension(format!("tmp-{}-{}", std::process::id(), hex::encode(suffix)));
    let body = serde_json::to_string_pretty(v)
        .map_err(|e| IMessageError::Storage(format!("encode {}: {e}", p.display())))?;
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("open tmp: {e}")))?;
        f.write_all(body.as_bytes())
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| IMessageError::Storage(format!("sync tmp: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, body.as_bytes())
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
    }
    std::fs::rename(&tmp, p).map_err(|e| IMessageError::Storage(format!("rename: {e}")))
}

// ---------------------------------------------------------------------------
// Device identity, anisette & Client session helpers
// ---------------------------------------------------------------------------

fn device_identity(dir: &Path) -> Result<(DeviceHeaders, String)> {
    let p = dir.join("device.json");
    if p.exists() {
        let v = load_json(&p)?;
        let get = |k: &str| {
            v[k].as_str()
                .map(str::to_owned)
                .ok_or_else(|| IMessageError::Storage(format!("device.json missing {k}")))
        };
        Ok((
            DeviceHeaders {
                unique_device_id: get("unique_device_id")?,
                server_friendly_description: get("server_friendly_description")?,
                local_user_uuid: get("local_user_uuid")?,
            },
            get("adi_identifier")?,
        ))
    } else {
        let dh = DeviceHeaders::generate();
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let adi_identifier = hex::encode(b);
        save_json_0600(
            &p,
            &json!({
                "unique_device_id": dh.unique_device_id,
                "server_friendly_description": dh.server_friendly_description,
                "local_user_uuid": dh.local_user_uuid,
                "adi_identifier": adi_identifier,
            }),
        )?;
        Ok((dh, adi_identifier))
    }
}

fn anisette(dir: &Path, adi_identifier: &str) -> Result<Box<dyn AnisetteProvider>> {
    if let Ok(mac) = MacAnisetteProvider::from_env() {
        return Ok(Box::new(mac));
    }
    let dh = load_json(&dir.join("device.json"))?;
    let config = AnisetteConfig {
        adi_identifier: adi_identifier.into(),
        ds_id: -2,
        routing_info: std::env::var("IMSG_RINFO")
            .unwrap_or_else(|_| dh["rinfo"].as_str().unwrap_or("").into()),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").into(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").into(),
        serial_number: imsg::ids::local_hardware_serial().unwrap_or_default(),
        timezone: "UTC".into(),
        locale: "en_US".into(),
        client_info: dh["server_friendly_description"].as_str().unwrap_or("").into(),
    };
    let state_path = dir.join("direct-state.json");
    let provider = DirectAnisette::load_state(&state_path, config)?.ok_or_else(|| {
        IMessageError::Auth(format!(
            "no direct anisette state at {}; run: imsg provision",
            state_path.display()
        ))
    })?;
    Ok(Box::new(provider))
}

fn client_state_path(dir: &Path) -> PathBuf {
    dir.join("client.json")
}

fn load_client(dir: &Path) -> Result<Client> {
    let mut client = Client::new();
    let path = client_state_path(dir);
    if client.load_state(&path)? {
        return Ok(client);
    }
    // Backwards compatibility with legacy gsa.json from older imsg runs.
    let legacy = dir.join("gsa.json");
    if legacy.exists() {
        let v = load_json(&legacy)?;
        let wrapped = json!({ "login": v, "cloudkit": serde_json::Value::Null });
        save_json_0600(&path, &wrapped)?;
        client.load_state(&path)?;
        return Ok(client);
    }
    Err(IMessageError::Auth("no session; run: imsg login".into()))
}

// (env/config resolution handled by resolve_handle / resolve_email above)

// ---------------------------------------------------------------------------
// Messages-in-iCloud record extraction
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Msg {
    record: String,
    text: Option<String>,
    chat: Option<String>,
    sender: Option<String>,
    guid: Option<String>,
    time_ns: Option<u64>,
}

fn unproto_string(v: &[u8]) -> Option<String> {
    if v.len() > 2 && v[0] == 0x32 {
        let mut l: usize = 0;
        let mut sh = 0u32;
        let mut pos = 1;
        loop {
            let b = *v.get(pos)?;
            pos += 1;
            if sh >= usize::BITS {
                return None;
            }
            l |= ((b & 0x7f) as usize) << sh;
            sh += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        if pos.checked_add(l)? <= v.len() {
            return String::from_utf8(v[pos..pos + l].to_vec()).ok();
        }
    }
    None
}

impl Msg {
    fn add(&mut self, field: &str, data: &[u8]) {
        match field {
            "msgProto" => {
                self.text = imsg::msgtext::msgproto_text(data).ok().flatten();
            }
            "chatID" => self.chat = unproto_string(data),
            "sender" => self.sender = unproto_string(data),
            "dcId" => {
                if self.sender.is_none() {
                    self.sender = unproto_string(data);
                }
            }
            "guid" => self.guid = unproto_string(data),
            "time"
                if !data.is_empty() && data[0] == 0x18 => {
                    let mut v: u64 = 0;
                    let mut sh = 0u32;
                    let mut valid = true;
                    for &b in &data[1..] {
                        if sh >= 64 {
                            valid = false;
                            break;
                        }
                        v |= ((b & 0x7f) as u64) << sh;
                        sh += 7;
                        if b & 0x80 == 0 {
                            break;
                        }
                    }
                    if valid {
                        self.time_ns = Some(v);
                    }
                }
            _ => {}
        }
    }

    fn is_empty(&self) -> bool {
        self.text.is_none() && self.chat.is_none()
    }

    fn readable(&self) -> String {
        let secs = self
            .time_ns
            .map(|n| (n / 1_000_000_000) as i64 + 978_307_200)
            .unwrap_or(0);
        let chat = self.chat.clone().unwrap_or_default();
        let sender = self.sender.clone().unwrap_or_else(|| "?".into());
        let text = self.text.clone().unwrap_or_else(|| "<non-text>".into());
        let first = text.lines().next().unwrap_or("").to_string();
        format!("[{}] {} | {}: {}", secs, chat, sender, first)
    }

    fn jsonl(&self) -> String {
        json!({
            "record": self.record,
            "text": self.text,
            "chat": self.chat,
            "sender": self.sender,
            "guid": self.guid,
            "time_ns": self.time_ns,
        })
        .to_string()
    }

    fn to_stored(&self) -> StoredMessage {
        StoredMessage {
            guid: self
                .guid
                .clone()
                .unwrap_or_else(|| self.record.clone()),
            chat_id: self
                .chat
                .clone()
                .or_else(|| self.sender.clone())
                .unwrap_or_else(|| "unknown".into()),
            sender: self.sender.clone().unwrap_or_default(),
            text: self.text.clone(),
            timestamp_ns: self.time_ns,
            ..Default::default()
        }
    }
}

struct Reader {
    ck: CloudKitClient,
    ani: Box<dyn AnisetteProvider>,
    record_key: Vec<u8>,
    owner: String,
}

fn open_reader(dir: &Path) -> Result<Reader> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };

    let mut ck = client.cloudkit_messages_client()?;
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    let key_path = std::env::var("KC_MSG_KEY")
        .unwrap_or_else(|_| dir.join("pcs_messages3.bin").to_string_lossy().into_owned());
    let raw = std::fs::read(&key_path).map_err(|e| {
        IMessageError::CloudKit(format!(
            "PCS Messages3 key at {}: {} (one-time extraction needed)",
            key_path, e
        ))
    })?;
    let (_pubx, svc_priv) = pcs_zone::parse_pcs_private_key(&raw)?;
    let owner = ck.owner_id();
    let zone_obj = ck.fetch_zone(&mut *ani, MSG_ZONE, &owner)?;
    let zone_pi = zone_obj
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| IMessageError::CloudKit("no zone protection".into()))?;
    let (_zm, zone_priv) = pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let record_key = zone_obj
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| pcs_zone::unwrap_record(&der, &zone_priv).ok())
        .ok_or_else(|| IMessageError::CloudKit("no record template key".into()))?;
    Ok(Reader {
        ck,
        ani,
        record_key,
        owner,
    })
}

impl Reader {
    /// Fetch one page of changes from `MSG_ZONE`. Returns
    /// `(messages, next_sync_token, more_coming)` where `more_coming` is true
    /// while CloudKit reports `RetrieveChangesResponse.status == 1` (or status
    /// omitted with non-empty changes).
    fn sync_page(&mut self, token: Option<&[u8]>) -> Result<(Vec<Msg>, Option<Vec<u8>>, bool)> {
        let page = self
            .ck
            .retrieve_changes(&mut *self.ani, MSG_ZONE, &self.owner, token)?;
        let more_coming = match page.status {
            1 => true,
            2 => false,
            _ => !page.changes.is_empty(),
        };
        let mut out = Vec::new();
        for c in &page.changes {
            let Some(rec) = &c.record else { continue };
            let name = rec
                .record_identifier
                .as_ref()
                .and_then(|ri| ri.value.as_ref())
                .and_then(|v| v.name.clone())
                .unwrap_or_default();
            let mut m = Msg {
                record: name.clone(),
                ..Default::default()
            };
            let mut decrypted_fields: Vec<(String, Vec<u8>)> = Vec::new();
            for f in &rec.record_field {
                let fname = f
                    .identifier
                    .as_ref()
                    .and_then(|i| i.name.clone())
                    .unwrap_or_default();
                let Some(v) = &f.value else { continue };
                let Some(ct) = &v.bytes_value else { continue };
                if v.is_encrypted == Some(true) {
                    let aad = format!("{}-{}-{}", MSG_ZONE, name, fname);
                    if let Ok(pt) = pcs::decrypt(&self.record_key, ct, aad.as_bytes()) {
                        m.add(&fname, &pt);
                        decrypted_fields.push((fname, pt));
                    }
                } else {
                    decrypted_fields.push((fname, ct.clone()));
                }
            }
            if m.text.is_none() || m.guid.is_none() || m.sender.is_none() || m.chat.is_none() {
                if let Ok(parsed) = msgtext::decode_message_v3_record(&name, &decrypted_fields) {
                    if m.text.is_none() {
                        m.text = parsed.text;
                    }
                    if m.guid.is_none() {
                        m.guid = parsed.guid;
                    }
                    if m.sender.is_none() {
                        m.sender = parsed.sender;
                    }
                    if m.chat.is_none() {
                        m.chat = parsed.chat_guid;
                    }
                    if m.time_ns.is_none() {
                        m.time_ns = parsed.timestamp;
                    }
                }
            }
            if !m.is_empty() {
                out.push(m);
            }
        }
        Ok((out, page.continuation_token, more_coming))
    }
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

fn cmd_provision(dir: &Path) -> Result<()> {
    let state_path = dir.join("direct-state.json");
    if state_path.exists() {
        println!(
            "direct anisette state already provisioned ({} bytes)",
            std::fs::metadata(&state_path)?.len()
        );
        return Ok(());
    }
    let (headers, adi_identifier) = device_identity(dir)?;
    println!(
        "fresh device identity: {} (adi id {})",
        headers.unique_device_id, adi_identifier
    );
    let provisioned = provision_direct(-2, &headers)?;
    let dh = load_json(&dir.join("device.json"))?;
    let config = AnisetteConfig {
        adi_identifier,
        ds_id: -2,
        routing_info: dh["rinfo"].as_str().unwrap_or("").into(),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").into(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").into(),
        serial_number: imsg::ids::local_hardware_serial().unwrap_or_default(),
        timezone: "UTC".into(),
        locale: "en_US".into(),
        client_info: dh["server_friendly_description"].as_str().unwrap_or("").into(),
    };
    let provider = DirectAnisette::new(config, provisioned);
    provider.save_state(&state_path)?;
    println!("provisioned direct ClearADI state: {}", state_path.display());
    Ok(())
}

fn is_gsa_env_mismatch(err: &IMessageError) -> bool {
    matches!(err, IMessageError::Auth(msg) if msg.contains("ec=-29004"))
}

fn login_with_reprovision_retry(
    dir: &Path,
    email: &str,
    password: &str,
) -> Result<(
    Client,
    AuthOutcome,
    imsg::adi_provision::DeviceHeaders,
    Box<dyn AnisetteProvider>,
)> {
    const MAX_ATTEMPTS: usize = 5;
    let using_external_anisette = MacAnisetteProvider::from_env().is_ok();
    for attempt in 1..=MAX_ATTEMPTS {
        let (headers, adi_identifier) = device_identity(dir)?;
        let mut ani = anisette(dir, &adi_identifier)?;
        let mut client = Client::new();
        match client.login(email, password, &mut *ani) {
            Ok(outcome) => return Ok((client, outcome, headers, ani)),
            Err(e) if !using_external_anisette && is_gsa_env_mismatch(&e) && attempt < MAX_ATTEMPTS => {
                eprintln!(
                    "GSA rejected provisioned identity with ec=-29004 (attempt {attempt}/{MAX_ATTEMPTS}); reprovisioning fresh identity..."
                );
                let _ = std::fs::remove_file(dir.join("direct-state.json"));
                let _ = std::fs::remove_file(dir.join("device.json"));
                cmd_provision(dir)?;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!("loop always returns on final attempt")
}

fn cmd_login(dir: &Path) -> Result<i32> {
    let email = match resolve_email(dir) {
        Ok(e) => e,
        Err(_) => prompt_line("Apple ID email: ")?,
    };
    let password = match std::env::var("APPLE_ID_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => prompt_password("Apple ID password: ")?,
    };
    let (mut client, outcome, headers, mut ani) =
        login_with_reprovision_retry(dir, &email, &password)?;
    let mut cfg = load_config(dir);
    cfg.apple_id_email = Some(email.clone());
    let _ = save_config(dir, &cfg);
    if outcome == AuthOutcome::NeedsTwoFactor {
        client.trigger_2fa(&mut *ani)?;
        client.save_state(&client_state_path(dir))?;
        println!("2FA_REQUIRED: check your trusted device, then run: imsg twofa <code>");
        return Ok(2);
    }
    let _ = client.mme_login(&email, &headers.unique_device_id, &mut *ani);
    client.save_state(&client_state_path(dir))?;
    println!(
        "login OK: dsid={}",
        client.login_session().map(|l| l.dsid.as_str()).unwrap_or("?")
    );
    Ok(0)
}

fn cmd_twofa(dir: &Path, code: &str) -> Result<()> {
    let email = match resolve_email(dir) {
        Ok(e) => e,
        Err(_) => prompt_line("Apple ID email: ")?,
    };
    let password = match std::env::var("APPLE_ID_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => prompt_password("Apple ID password: ")?,
    };
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    client.submit_2fa(code, &mut *ani)?;
    std::thread::sleep(Duration::from_secs(1));
    let outcome = client.login(&email, &password, &mut *ani)?;
    if outcome == AuthOutcome::NeedsTwoFactor {
        return Err(IMessageError::Auth("2FA still required after code submission".into()));
    }
    let _ = client.mme_login(&email, &headers.unique_device_id, &mut *ani);
    client.save_state(&client_state_path(dir))?;
    println!(
        "2FA complete; session saved (dsid={})",
        client.login_session().map(|l| l.dsid.as_str()).unwrap_or("?")
    );
    Ok(())
}

fn should_default_to_aurora_sep_push() -> bool {
    #[cfg(target_os = "linux")]
    {
        let has_albert = std::env::var("IMSG_ALBERT_FAIRPLAY_KEY_B64")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        !has_albert && AuroraBaaClient::default_socket().is_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn cmd_enroll_push(dir: &Path, force: bool, aurora_sep: bool) -> Result<()> {
    let out = dir.join("push_identity.json");
    if !force {
        if let Ok(Some(existing)) = PushIdentity::load_json(&out) {
            if !existing.token.is_empty() {
                if let Ok((_, na)) = cert_validity_unix(&existing.cert_der) {
                    if na > now_unix_secs() + 86_400 {
                        let (_, msg) = format_validity(na);
                        println!(
                            "APNs push identity already exists at {} ({msg}; pass --force to replace)",
                            out.display()
                        );
                        return Ok(());
                    }
                }
            }
        }
    }
    let use_aurora = aurora_sep || should_default_to_aurora_sep_push();
    let push = if use_aurora {
        println!(
            "Enrolling via local Apple Silicon hardware SEP BAA APNs push certificate (com.apple.apsd) and connecting to courier..."
        );
        obtain_push_identity_aurora_sep(None)?
    } else {
        println!("Enrolling APNs push certificate via Albert and connecting to courier...");
        obtain_push_identity()?
    };
    push.save_json(&out)?;
    let validity = cert_validity_unix(&push.cert_der)
        .map(|(_, na)| format_validity(na).1)
        .unwrap_or_else(|_| "unknown".into());
    let mode = if push.is_aurora_sep_baa() {
        "hardware-sep-baa"
    } else {
        "albert-rsa"
    };
    println!(
        "APNs push identity saved -> {} (mode={mode}, cert={}B, token={}B, {validity})",
        out.display(),
        push.cert_der.len(),
        push.token.len(),
    );
    Ok(())
}

fn cmd_doctor(dir: &Path) -> Result<i32> {
    println!("imsg doctor — state directory: {}", dir.display());
    let mut missing = 0usize;
    let cfg = load_config(dir);

    // 1. Device identity
    if dir.join("device.json").exists() {
        println!("[OK]      device.json present");
    } else {
        println!("[MISSING] device.json — run: imsg setup (or imsg provision)");
        missing += 1;
    }

    // 2. ClearADI state
    if dir.join("direct-state.json").exists() {
        println!("[OK]      ClearADI anisette state provisioned");
    } else {
        println!("[MISSING] direct-state.json — run: imsg provision");
        missing += 1;
    }

    // 3. Apple ID session
    match load_client(dir) {
        Ok(client) => match client.login_session() {
            Some(l) if !l.needs_2fa => {
                let mme = if client.cloudkit_session().is_some() {
                    "MME ready"
                } else {
                    "MME pending"
                };
                println!("[OK]      Apple ID session active (dsid={}, {mme})", l.dsid);
            }
            Some(_) => {
                println!("[WARN]    Apple ID session requires 2FA — run: imsg twofa <code>");
                missing += 1;
            }
            None => {
                println!("[MISSING] Apple ID login session — run: imsg login");
                missing += 1;
            }
        },
        Err(_) => {
            println!("[MISSING] Apple ID login session — run: imsg login");
            missing += 1;
        }
    }

    // 4. IDS auth certificate
    match IdsAuthMaterial::load_json(&dir.join("ids_auth.json")) {
        Ok(Some(auth)) => match auth.validity_unix() {
            Ok((_, na)) => {
                let (ok, msg) = format_validity(na);
                if ok {
                    println!("[OK]      IDS auth certificate ({msg})");
                } else {
                    println!("[WARN]    IDS auth certificate ({msg}) — run: imsg auth-cert --force");
                    missing += 1;
                }
            }
            Err(_) => println!("[OK]      IDS auth certificate present"),
        },
        _ => {
            println!("[MISSING] IDS auth certificate — run: imsg auth-cert");
            missing += 1;
        }
    }

    // 5. APNs push identity
    match PushIdentity::load_json(&dir.join("push_identity.json")) {
        Ok(Some(push)) => {
            let valid = cert_validity_unix(&push.cert_der)
                .map(|(_, na)| format_validity(na))
                .unwrap_or((true, "validity unknown".into()));
            if push.token.is_empty() {
                println!("[WARN]    APNs push identity has empty token — run: imsg enroll-push --force");
                missing += 1;
            } else if !valid.0 {
                println!("[WARN]    APNs push certificate ({}) — run: imsg enroll-push --force", valid.1);
                missing += 1;
            } else {
                println!(
                    "[OK]      APNs push identity ({}B token, {})",
                    push.token.len(),
                    valid.1
                );
            }
        }
        _ => {
            println!("[MISSING] APNs push identity — run: imsg enroll-push");
            missing += 1;
        }
    }

    // 6. IDS registration certificate + NGM/PQ3 identity
    match std::fs::read(dir.join("ids_cert.der")) {
        Ok(cert) => {
            let valid = cert_validity_unix(&cert)
                .map(|(_, na)| format_validity(na))
                .unwrap_or((true, "validity unknown".into()));
            if valid.0 {
                println!("[OK]      IDS registration certificate ({})", valid.1);
            } else {
                println!(
                    "[WARN]    IDS registration certificate ({}) — run: imsg register --force",
                    valid.1
                );
                missing += 1;
            }
        }
        Err(_) => {
            println!(
                "[MISSING] IDS registration certificate — run: imsg setup (requires SEP BAA signer)"
            );
            missing += 1;
        }
    }

    match NgmIdentity::load_json(&dir.join("ngm_identity.json")) {
        Ok(Some(ngm)) => println!(
            "[OK]      PQ3/NGM encryption identity (dev={}..)",
            hex::encode(&ngm.device_public_compact()[..4])
        ),
        _ => {
            println!("[MISSING] PQ3/NGM identity — created during imsg register");
            missing += 1;
        }
    }

    // 7. Default handle
    match resolve_handle(dir) {
        Ok(h) => println!("[OK]      Default handle: {h}"),
        Err(_) => {
            println!("[MISSING] Default handle — run: imsg setup (or set IMSG_HANDLE)");
            missing += 1;
        }
    }

    // 8. Optional CloudKit PCS key
    if dir.join("pcs_messages3.bin").exists() {
        println!("[OK]      Optional PCS Messages3 key present (CloudKit history ready)");
    } else {
        println!("[INFO]    Optional PCS Messages3 key not set — run: imsg recover-pcs (to sync past iCloud chats)");
    }

    if let Some(cmd) = cfg.baa_cmd.as_deref() {
        println!("[INFO]    Saved BAA signer command: {cmd}");
    } else if let Some(url) = cfg.baa_url.as_deref() {
        println!("[INFO]    Saved BAA signer URL: {url}");
    } else {
        let aurora = AuroraBaaClient::default_socket();
        if aurora.is_available() {
            println!(
                "[OK]      Local Apple Silicon hardware SEP BAA signer socket active ({})",
                aurora.socket_path().display()
            );
        }
    }

    if missing == 0 {
        println!("\nAll core checks passed. You can run `imsg query <handle>` or `imsg send <handle> \"hello\"`.");
        Ok(0)
    } else {
        println!("\n{missing} step(s) incomplete. Run `imsg setup` to finish setup.");
        Ok(1)
    }
}

const ENCLAVE_MESSAGES_REPO_URL: &str = "https://github.com/AxxzyWasTaken/enclave-messages";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupMode {
    Prompt,
    Ui,
    Cli,
}

fn parse_setup_mode(args: &[String]) -> Result<SetupMode> {
    let mut ui = false;
    let mut cli = false;
    for arg in args.iter().skip(2) {
        match arg.as_str() {
            "--ui" | "--gui" => ui = true,
            "--cli" | "--terminal" => cli = true,
            other => {
                return Err(IMessageError::Protocol(format!(
                    "unknown `imsg setup` option '{other}' (expected --ui or --cli)"
                )));
            }
        }
    }
    if ui && cli {
        return Err(IMessageError::Protocol(
            "cannot combine --ui and --cli on `imsg setup`".into(),
        ));
    }
    if ui {
        Ok(SetupMode::Ui)
    } else if cli {
        Ok(SetupMode::Cli)
    } else {
        Ok(SetupMode::Prompt)
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_enclave_messages_bin_in(
    override_bin: Option<PathBuf>,
    legacy_override_bin: Option<PathBuf>,
    sibling_dir: Option<PathBuf>,
    path_env: Option<&std::ffi::OsStr>,
    fixed_dirs: &[&str],
    home_dir: Option<PathBuf>,
) -> Option<PathBuf> {
    for candidate in [override_bin, legacy_override_bin].into_iter().flatten() {
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    for bin_name in ["enclave-messages", "aurora-messages"] {
        if let Some(dir) = sibling_dir.as_deref() {
            let candidate = dir.join(bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        if let Some(paths) = path_env {
            for dir in std::env::split_paths(paths) {
                let candidate = dir.join(bin_name);
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
        for fixed_dir in fixed_dirs {
            let p = Path::new(fixed_dir).join(bin_name);
            if is_executable_file(&p) {
                return Some(p);
            }
        }
        if let Some(home) = home_dir.as_deref() {
            let p = home.join(".local/bin").join(bin_name);
            if is_executable_file(&p) {
                return Some(p);
            }
        }
    }
    None
}

fn find_enclave_messages_bin() -> Option<PathBuf> {
    let override_bin = std::env::var_os("ENCLAVE_MESSAGES_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let legacy_override_bin = std::env::var_os("AURORA_MESSAGES_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let sibling_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let path_env = std::env::var_os("PATH");
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    find_enclave_messages_bin_in(
        override_bin,
        legacy_override_bin,
        sibling_dir,
        path_env.as_deref(),
        &["/usr/local/bin", "/usr/bin"],
        home_dir,
    )
}

fn has_graphical_display() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    for var in ["WAYLAND_DISPLAY", "DISPLAY"] {
        if std::env::var(var).ok().is_some_and(|v| !v.trim().is_empty()) {
            return true;
        }
    }
    false
}

fn launch_enclave_messages_ui(bin: &Path, dir: &Path) -> Result<()> {
    println!("Launching Enclave UI setup ({})...", bin.display());
    let status = std::process::Command::new(bin)
        .arg("--setup")
        .arg("--state-dir")
        .arg(dir)
        .status()
        .map_err(|e| {
            IMessageError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to launch {}: {e}", bin.display()),
            ))
        })?;
    if !status.success() {
        return Err(IMessageError::Protocol(format!(
            "Enclave UI ({}) exited with status {status}",
            bin.display()
        )));
    }
    Ok(())
}

fn install_enclave_messages_ui() -> Result<Option<PathBuf>> {
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    let tmp_dir = base.join(format!("enclave-messages-install-{}", hex::encode(suffix)));
    println!("Cloning {ENCLAVE_MESSAGES_REPO_URL}...");
    let clone_status = std::process::Command::new("git")
        .args(["clone", "--depth", "1", ENCLAVE_MESSAGES_REPO_URL])
        .arg(&tmp_dir)
        .status()
        .map_err(|e| {
            IMessageError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to run git clone: {e}"),
            ))
        })?;
    if !clone_status.success() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(IMessageError::Protocol(format!(
            "git clone {ENCLAVE_MESSAGES_REPO_URL} failed ({clone_status})"
        )));
    }
    println!("Building and installing Enclave (this may take a few minutes)...");
    let install_status = std::process::Command::new("bash")
        .arg(tmp_dir.join("install.sh"))
        .current_dir(&tmp_dir)
        .status();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let status = install_status.map_err(|e| {
        IMessageError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to run install.sh: {e}"),
        ))
    })?;
    if !status.success() {
        return Err(IMessageError::Protocol(format!(
            "enclave-messages install.sh failed ({status})"
        )));
    }
    Ok(find_enclave_messages_bin())
}

fn cmd_setup(dir: &Path, mode: SetupMode) -> Result<()> {
    println!("imsg {} guided setup", VERSION);
    println!("State directory: {}", dir.display());
    println!();

    let chosen = match mode {
        SetupMode::Ui => SetupMode::Ui,
        SetupMode::Cli => SetupMode::Cli,
        SetupMode::Prompt => {
            let ui_bin = find_enclave_messages_bin();
            let has_gui = has_graphical_display();
            let ui_status = match &ui_bin {
                Some(p) => format!("installed at {}", p.display()),
                None => "not installed yet".to_owned(),
            };
            println!("Choose setup interface:");
            println!("  1) Desktop UI — Enclave ({ui_status})");
            println!("  2) Terminal CLI — guided 6-step text setup");
            if !has_gui {
                println!("  (no graphical display detected — defaulting to Terminal CLI)");
            }
            let default_num = if has_gui { "1" } else { "2" };
            let pick = prompt_line(&format!("Select [{default_num}]: "))?;
            let choice = if pick.trim().is_empty() {
                default_num
            } else {
                pick.trim()
            };
            println!();
            if choice == "1"
                || choice.eq_ignore_ascii_case("ui")
                || choice.eq_ignore_ascii_case("gui")
            {
                SetupMode::Ui
            } else if choice == "2"
                || choice.eq_ignore_ascii_case("cli")
                || choice.eq_ignore_ascii_case("text")
                || choice.eq_ignore_ascii_case("terminal")
            {
                SetupMode::Cli
            } else {
                return Err(IMessageError::Protocol(format!(
                    "unrecognized selection '{choice}' (enter 1 for Desktop UI or 2 for Terminal CLI)"
                )));
            }
        }
    };

    if chosen == SetupMode::Ui {
        if let Some(bin) = find_enclave_messages_bin() {
            return launch_enclave_messages_ui(&bin, dir);
        }
        println!("Enclave desktop app was not found on PATH.");
        println!("Repo: {ENCLAVE_MESSAGES_REPO_URL}");
        if mode == SetupMode::Ui {
            return Err(IMessageError::Protocol(format!(
                "enclave-messages binary not found; install from {ENCLAVE_MESSAGES_REPO_URL} or run `imsg setup --cli`"
            )));
        }
        let ans = prompt_line("Clone and install Enclave now (requires git + cargo)? [Y/n]: ")?;
        if ans.is_empty() || ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
            match install_enclave_messages_ui()? {
                Some(bin) => return launch_enclave_messages_ui(&bin, dir),
                None => {
                    return Err(IMessageError::Protocol(
                        "Enclave installed, but `enclave-messages` was not found on PATH — add ~/.local/bin to PATH or set ENCLAVE_MESSAGES_BIN".into(),
                    ));
                }
            }
        }
        let fallback = prompt_line("Continue with Terminal CLI setup instead? [Y/n]: ")?;
        if fallback.is_empty()
            || fallback.eq_ignore_ascii_case("y")
            || fallback.eq_ignore_ascii_case("yes")
        {
            println!();
            return cmd_setup_cli(dir);
        }
        return Ok(());
    }

    cmd_setup_cli(dir)
}

fn cmd_setup_cli(dir: &Path) -> Result<()> {
    // Step 1: ClearADI provisioning
    println!("[Step 1/6] Device identity and ClearADI provisioning");
    cmd_provision(dir)?;
    println!();

    // Step 2: Apple ID sign-in + interactive 2FA
    println!("[Step 2/6] Apple ID sign-in");
    let mut cfg = load_config(dir);
    let already_logged_in = load_client(dir)
        .ok()
        .and_then(|c| c.login_session().map(|l| !l.needs_2fa))
        .unwrap_or(false);
    if already_logged_in {
        let reuse = prompt_line("Active Apple ID session found. Keep this session? [Y/n]: ")?;
        if reuse.eq_ignore_ascii_case("n") || reuse.eq_ignore_ascii_case("no") {
            let email = prompt_line("Apple ID email: ")?;
            let password = prompt_password("Apple ID password: ")?;
            setup_login_flow(dir, &email, &password, &mut cfg)?;
        }
    } else {
        let default_email = cfg
            .apple_id_email
            .clone()
            .or_else(|| std::env::var("APPLE_ID_EMAIL").ok())
            .unwrap_or_default();
        let email = if default_email.is_empty() {
            prompt_line("Apple ID email: ")?
        } else {
            let entered = prompt_line(&format!("Apple ID email [{default_email}]: "))?;
            if entered.is_empty() {
                default_email
            } else {
                entered
            }
        };
        let password = prompt_password("Apple ID password: ")?;
        setup_login_flow(dir, &email, &password, &mut cfg)?;
    }
    println!();

    // Step 3: IDS authentication certificate
    println!("[Step 3/6] IDS authentication certificate (authenticateDS)");
    cmd_auth_cert(dir, false)?;
    println!();

    // Step 4: APNs push identity
    println!("[Step 4/6] APNs push identity");
    let push_path = dir.join("push_identity.json");
    let has_push = PushIdentity::load_json(&push_path)
        .ok()
        .flatten()
        .map(|p| !p.token.is_empty())
        .unwrap_or(false);
    if has_push {
        println!("APNs push identity is already configured.");
    } else if AuroraBaaClient::default_socket().is_available() {
        println!("Choose how to configure an APNs push certificate:");
        println!("  1) Enroll natively via Apple Silicon hardware SEP BAA (recommended — 3-year ECDSA cert)");
        println!("  2) Import existing Apple Push Services cert and private key");
        println!("  3) Enroll via Apple Albert (requires IMSG_ALBERT_FAIRPLAY_KEY_B64 + cert chain)");
        let choice = prompt_line("Select [1]: ")?;
        if choice == "2" {
            let cert = prompt_line("Path to push cert (PEM or DER): ")?;
            let key = prompt_line("Path to push private key (PEM or DER): ")?;
            cmd_import_push(dir, &cert, &key, None, true)?;
        } else if choice == "3" {
            cmd_enroll_push(dir, false, false)?;
        } else {
            cmd_enroll_push(dir, false, true)?;
        }
    } else {
        println!("Choose how to configure an APNs push certificate:");
        println!("  1) Import existing Apple Push Services cert and private key (recommended)");
        println!("  2) Enroll via Apple Albert (requires IMSG_ALBERT_FAIRPLAY_KEY_B64 + cert chain)");
        let choice = prompt_line("Select [1]: ")?;
        if choice == "2" {
            cmd_enroll_push(dir, false, false)?;
        } else {
            let cert = prompt_line("Path to push cert (PEM or DER): ")?;
            let key = prompt_line("Path to push private key (PEM or DER): ")?;
            cmd_import_push(dir, &cert, &key, None, true)?;
        }
    }
    println!();

    // Step 5: Select default handle
    println!("[Step 5/6] Select default iMessage handle");
    let mut confirmed_handles: Vec<String> = Vec::new();
    if let (Ok(client), Ok(Some(auth)), Ok(Some(push))) = (
        load_client(dir),
        IdsAuthMaterial::load_json(&dir.join("ids_auth.json")),
        PushIdentity::load_json(&push_path),
    ) {
        if let Ok(h) = client.get_handles_signed(&auth, &push) {
            confirmed_handles = h.confirmed;
            confirmed_handles.sort_by_key(|u| !u.starts_with("tel:"));
        }
    }
    let handle = if !confirmed_handles.is_empty() {
        println!("Confirmed handles on your Apple ID:");
        for (idx, h) in confirmed_handles.iter().enumerate() {
            println!("  {}) {}", idx + 1, h);
        }
        let pick = prompt_line("Pick a number or enter a handle [1]: ")?;
        if pick.is_empty() {
            confirmed_handles[0].clone()
        } else if let Ok(n) = pick.parse::<usize>() {
            confirmed_handles
                .get(n.saturating_sub(1))
                .cloned()
                .unwrap_or_else(|| normalize_handle(&pick))
        } else {
            normalize_handle(&pick)
        }
    } else {
        let fallback = cfg
            .default_handle
            .clone()
            .or_else(|| cfg.apple_id_email.as_deref().map(normalize_handle))
            .unwrap_or_default();
        let entered = if fallback.is_empty() {
            prompt_line("Default iMessage handle (email or +phone): ")?
        } else {
            let v = prompt_line(&format!("Default iMessage handle [{fallback}]: "))?;
            if v.is_empty() { fallback } else { v }
        };
        normalize_handle(&entered)
    };
    cfg.default_handle = Some(handle.clone());
    save_config(dir, &cfg)?;
    println!("Saved default handle: {handle}");
    println!();

    // Step 6: IDS device registration (BAA)
    println!("[Step 6/6] IDS device registration and PQ3 keys");
    let has_cert = std::fs::read(dir.join("ids_cert.der"))
        .ok()
        .and_then(|c| cert_validity_unix(&c).ok())
        .map(|(_, na)| na > now_unix_secs() + 3600)
        .unwrap_or(false);
    if has_cert && dir.join("ngm_identity.json").exists() {
        println!("Valid IDS certificate and PQ3 keys already exist.");
    } else if AuroraBaaClient::default_socket().is_available() {
        println!(
            "Local Apple Silicon hardware SEP BAA signer detected at {}; registering automatically...",
            AuroraBaaClient::default_socket().socket_path().display()
        );
        cmd_register(dir, Some(&handle), true, None, None, None, false, false)?;
    } else {
        println!("Apple requires a Secure Enclave BAA signature from any genuine Apple device to register.");
        println!("Supported hardware: Apple Silicon / T2 Mac (Mac mini, MacBook, Mac Studio) or jailbroken iPhone/iPad.");
        println!("You do not need a new or unregistered Mac; this does not touch Messages.app.");
        println!("See scripts/baa-signer/README.md and docs/13-setup-and-baa-helper-guide.md.");
        println!("  1) Use a local or SSH command (--baa-cmd)");
        println!("  2) Use an HTTP signer URL (--baa-url)");
        println!("  3) Skip registration for now (finish later with `imsg register`)");
        let choice = prompt_line("Select [1]: ")?;
        if choice == "3" {
            println!("Skipped registration. Run `imsg register --handle {handle} --baa-cmd <cmd>` when ready.");
        } else {
            let (baa_url, baa_token, baa_cmd) = if choice == "2" {
                let url = prompt_line("BAA signer HTTP URL: ")?;
                let tok = prompt_line("Optional bearer token (leave empty if none): ")?;
                cfg.baa_url = Some(url.clone());
                cfg.baa_cmd = None;
                save_config(dir, &cfg)?;
                (
                    Some(url),
                    if tok.is_empty() { None } else { Some(tok) },
                    None,
                )
            } else {
                let default_cmd = cfg.baa_cmd.clone().unwrap_or_default();
                let cmd = if default_cmd.is_empty() {
                    prompt_line("BAA signer command (e.g. ./scripts/baa-signer/build-macos/identityservicesd or ssh host /path/to/identityservicesd): ")?
                } else {
                    let v = prompt_line(&format!("BAA signer command [{default_cmd}]: "))?;
                    if v.is_empty() { default_cmd } else { v }
                };
                cfg.baa_cmd = Some(cmd.clone());
                cfg.baa_url = None;
                save_config(dir, &cfg)?;
                (None, None, Some(cmd))
            };
            cmd_register(
                dir,
                Some(&handle),
                true,
                baa_url.as_deref(),
                baa_token.as_deref(),
                baa_cmd.as_deref(),
                false,
                false,
            )?;
        }
    }

    println!();
    // Optional Step 7: Messages in iCloud Past Chat Sync
    let pcs_key_path = std::env::var("KC_MSG_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| dir.join("pcs_messages3.bin"));
    let default_out = dir.join("messages.jsonl").to_string_lossy().into_owned();
    if pcs_key_path.exists() {
        println!("[iCloud] PCS Messages3 key already present — syncing past Messages in iCloud...");
        if let Err(e) = cmd_read(dir, &default_out) {
            eprintln!("[iCloud] Past chat sync skipped ({e}); run `imsg read` later to retry.");
        }
    } else {
        println!("[Optional] Messages in iCloud — Past Chat History");
        let answer = prompt_line("Sync past chats from Messages in iCloud now? [Y/n]: ")?;
        if answer.is_empty()
            || answer.eq_ignore_ascii_case("y")
            || answer.eq_ignore_ascii_case("yes")
        {
            if let Err(e) = cmd_recover_pcs(dir, false, false, None, false, false, false) {
                eprintln!("[iCloud] Recovery did not complete ({e}); run `imsg recover-pcs` later.");
            }
        }
    }

    println!();
    let _ = cmd_doctor(dir)?;
    Ok(())
}

fn setup_login_flow(dir: &Path, email: &str, password: &str, cfg: &mut CliConfig) -> Result<()> {
    let (mut client, outcome, headers, mut ani) =
        login_with_reprovision_retry(dir, email, password)?;
    cfg.apple_id_email = Some(email.to_string());
    save_config(dir, cfg)?;
    if outcome == AuthOutcome::NeedsTwoFactor {
        client.trigger_2fa(&mut *ani)?;
        client.save_state(&client_state_path(dir))?;
        println!("Apple sent a 6-digit verification code to your trusted device.");
        let code = prompt_line("Enter 6-digit 2FA code: ")?;
        client.submit_2fa(&code, &mut *ani)?;
        let outcome2 = client.login(email, password, &mut *ani)?;
        if outcome2 == AuthOutcome::NeedsTwoFactor {
            return Err(IMessageError::Auth(
                "2FA still required after submitting code".into(),
            ));
        }
    }
    let _ = client.mme_login(email, &headers.unique_device_id, &mut *ani);
    client.save_state(&client_state_path(dir))?;
    println!(
        "Signed in as {email} (dsid={})",
        client.login_session().map(|l| l.dsid.as_str()).unwrap_or("?")
    );
    Ok(())
}

fn cmd_status(dir: &Path) -> Result<()> {
    let store = LocalStore::open(dir)?;
    println!("state_dir:     {}", dir.display());
    println!(
        "adi_state:     {}",
        if dir.join("direct-state.json").exists() {
            "provisioned"
        } else {
            "missing (run: imsg provision)"
        }
    );
    match load_client(dir) {
        Ok(client) => {
            if let Some(l) = client.login_session() {
                println!("login_dsid:    {} (needs_2fa={})", l.dsid, l.needs_2fa);
            }
            println!(
                "mme_session:   {}",
                if client.cloudkit_session().is_some() {
                    "present"
                } else {
                    "none"
                }
            );
        }
        Err(_) => println!("login_session: none (run: imsg login)"),
    }
    println!(
        "local_store:   {} conversation(s), {} message(s)",
        store.conversations().len(),
        store.message_count()
    );
    println!(
        "ids_bag:       {}",
        match store.ids_bag() {
            Some(bag) => {
                let now_s = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                format!("cached ({} urls, fresh={})", bag.urls.len(), bag.is_fresh(now_s))
            }
            None => "none (fetched on demand)".into(),
        }
    );
    println!(
        "ids_auth_cert: {}",
        match IdsAuthMaterial::load_json(&dir.join("ids_auth.json")) {
            Ok(Some(auth)) => match auth.validity_unix() {
                Ok((nb, na)) => format!(
                    "present ({} bytes, valid {}..{})",
                    auth.auth_cert_der.len(),
                    nb,
                    na
                ),
                Err(_) => format!("present ({} bytes)", auth.auth_cert_der.len()),
            },
            _ => "none (run: imsg auth-cert)".into(),
        }
    );
    println!(
        "push_identity: {}",
        match PushIdentity::load_json(&dir.join("push_identity.json")) {
            Ok(Some(push)) => {
                let valid = cert_validity_unix(&push.cert_der)
                    .map(|(nb, na)| format!(", valid {}..{}", nb, na))
                    .unwrap_or_default();
                format!(
                    "present (cert={}B, token={}B{})",
                    push.cert_der.len(),
                    push.token.len(),
                    valid
                )
            }
            _ => "none (run: imsg import-push <cert> <key>)".into(),
        }
    );
    println!(
        "ids_cert:      {}",
        match std::fs::read(dir.join("ids_cert.der")) {
            Ok(cert) => match cert_validity_unix(&cert) {
                Ok((nb, na)) => format!("present ({}B, valid {}..{})", cert.len(), nb, na),
                Err(_) => format!("present ({}B)", cert.len()),
            },
            Err(_) => "none (run: imsg register --handle <uri> --baa-cmd ...)".into(),
        }
    );
    println!(
        "ngm_identity:  {}",
        match NgmIdentity::load_json(&dir.join("ngm_identity.json")) {
            Ok(Some(ngm)) => format!(
                "present (PQ3/Tetra enabled, device={}..)",
                hex::encode(&ngm.device_public_compact()[..4])
            ),
            Ok(None) => "none (legacy pair only; run: imsg register)".into(),
            Err(e) => format!("corrupt ({e})"),
        }
    );
    println!(
        "sync_token:    {}",
        if store.sync_token(MSG_ZONE).is_some() || dir.join("sync_token").exists() {
            "saved"
        } else {
            "none"
        }
    );
    Ok(())
}

fn cmd_chats(dir: &Path) -> Result<()> {
    let store = LocalStore::open(dir)?;
    let convs = store.conversations();
    if convs.is_empty() {
        println!("no conversations in local store yet (run: imsg read or imsg listen)");
        return Ok(());
    }
    for c in convs {
        println!(
            "{} | name={} | participants={} | unread={}",
            c.id,
            c.display_name.as_deref().unwrap_or("-"),
            c.participants.len(),
            c.unread_count
        );
    }
    Ok(())
}

fn cmd_history(dir: &Path, chat_id: &str) -> Result<()> {
    let store = LocalStore::open(dir)?;
    let msgs = store.messages_for_chat(chat_id);
    for m in msgs {
        let body = if m.unsent {
            "<unsent>".to_string()
        } else {
            m.text.clone().unwrap_or_else(|| "<non-text>".into())
        };
        println!("[{}] {}: {}", m.guid, m.sender, body);
    }
    Ok(())
}

fn cmd_auth_cert(dir: &Path, force: bool) -> Result<()> {
    let auth_path = dir.join("ids_auth.json");
    if !force {
        if let Some(existing) = IdsAuthMaterial::load_json(&auth_path)? {
            let valid = existing.validity_unix().ok();
            println!(
                "ids_auth_cert already present ({} bytes, validity={:?})",
                existing.auth_cert_der.len(),
                valid
            );
            return Ok(());
        }
    }
    let mut store = LocalStore::open(dir)?;
    let mut client = load_client(dir)?;
    if client.cloudkit_session().is_none() {
        let email = resolve_email(dir)?;
        let (headers, adi_identifier) = device_identity(dir)?;
        let mut ani = anisette(dir, &adi_identifier)?;
        client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
        client.save_state(&client_state_path(dir))?;
    }
    let bag = client.ensure_ids_bag()?.clone();
    store.set_ids_bag(bag);
    store.save()?;
    let reg_key = IdsRegistrationRsaKeyPair::generate()?;
    let auth_cert_der = client.authenticate_ds(&reg_key)?;
    let validity = cert_validity_unix(&auth_cert_der)?;
    let mat = IdsAuthMaterial {
        reg_key,
        auth_cert_der,
    };
    mat.save_json(&auth_path)?;
    println!(
        "authenticateDS OK: saved {} ({} bytes, valid {}..{})",
        auth_path.display(),
        mat.auth_cert_der.len(),
        validity.0,
        validity.1
    );
    Ok(())
}

fn cmd_import_push(
    dir: &Path,
    cert_path: &str,
    key_path: &str,
    token_hex_path: Option<&str>,
    connect: bool,
) -> Result<()> {
    let cert_bytes = std::fs::read(cert_path)
        .map_err(|e| IMessageError::Storage(format!("read push cert {cert_path}: {e}")))?;
    let key_bytes = std::fs::read(key_path)
        .map_err(|e| IMessageError::Storage(format!("read push key {key_path}: {e}")))?;
    let token = match token_hex_path {
        Some(p) => {
            let s = std::fs::read_to_string(p)
                .map_err(|e| IMessageError::Storage(format!("read push token {p}: {e}")))?;
            hex::decode(s.trim())
                .map_err(|e| IMessageError::Storage(format!("decode push token hex {p}: {e}")))?
        }
        None => Vec::new(),
    };
    let mut push = PushIdentity::from_pem_or_der(&cert_bytes, &key_bytes, token)?;
    let validity = cert_validity_unix(&push.cert_der).ok();
    let resumed_match = if connect {
        let prev = push.token.clone();
        push.refresh_token()?;
        if !prev.is_empty() {
            Some(prev == push.token)
        } else {
            None
        }
    } else {
        None
    };
    let out = dir.join("push_identity.json");
    push.save_json(&out)?;
    println!(
        "imported push identity -> {} (cert={}B, token={}B, resumed_same={:?}, validity={:?})",
        out.display(),
        push.cert_der.len(),
        push.token.len(),
        resumed_match,
        validity
    );
    Ok(())
}

fn save_bytes_0600(p: &Path, bytes: &[u8]) -> Result<()> {
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = p.with_extension(format!("tmp-{}-{}", std::process::id(), hex::encode(suffix)));
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("open tmp {}: {e}", tmp.display())))?;
        f.write_all(bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| IMessageError::Storage(format!("sync tmp: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
    }
    std::fs::rename(&tmp, p).map_err(|e| IMessageError::Storage(format!("rename: {e}")))
}

fn build_baa_signer(
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
) -> Result<Option<Box<dyn BaaSigner>>> {
    match (baa_url, baa_cmd) {
        (Some(_), Some(_)) => Err(IMessageError::Auth(
            "pass either --baa-url or --baa-cmd, not both".into(),
        )),
        (Some(url), None) => Ok(Some(Box::new(RemoteBaaSigner::http(
            url,
            baa_token.map(str::to_string),
        )))),
        (None, Some(cmd)) => Ok(Some(Box::new(RemoteBaaSigner::from_command_line(cmd)?))),
        (None, None) => {
            let aurora = AuroraBaaClient::default_socket();
            if aurora.is_available() {
                Ok(Some(Box::new(RemoteBaaSigner::aurora_socket(
                    aurora.socket_path().to_path_buf(),
                ))))
            } else {
                Ok(None)
            }
        }
    }
}

fn preflight_baa_signer(signer: &dyn BaaSigner) -> Result<(usize, usize, usize)> {
    let chain = signer.baa_cert_chain()?;
    let sig = signer.sign_ecdsa_sha256(b"imsg-baa-preflight")?;
    Ok((chain.leaf_der.len(), chain.intermediate_der.len(), sig.len()))
}

fn find_self_target<'a>(
    targets: &'a [imsg::messages::DeviceTarget],
    push_token: &[u8],
) -> Option<&'a imsg::messages::DeviceTarget> {
    targets.iter().find(|t| t.push_token == push_token)
}

fn verify_self_published(dir: &Path, handle: &str, expected_token: &[u8]) -> Result<(usize, bool, bool)> {
    let mut bundle = open_courier_bundle(dir, handle)?;
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[handle.to_string()], &signer)?;
    let Some(self_target) = find_self_target(&targets, expected_token) else {
        return Err(IMessageError::Ids(format!(
            "routing verification failed: Apple returned {} device(s) for {handle}, \
             none matching this client's push token ({}..). \
             This happens when id-register lacks valid Secure Enclave BAA attestation.",
            targets.len(),
            hex::encode(&expected_token[..expected_token.len().min(6)])
        )));
    };
    Ok((
        targets.len(),
        self_target.ngm.is_some(),
        self_target.tetra.is_some(),
    ))
}

fn cmd_verify(
    dir: &Path,
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
    check_baa_only: bool,
    loopback: bool,
) -> Result<()> {
    println!("imsg verify — independent live verification");

    // 1. Verify BAA signer (for registration and ~90-day renewal) without spending a slot
    if let Some(signer) = build_baa_signer(baa_url, baa_token, baa_cmd)? {
        let (leaf_b, interm_b, sig_b) = preflight_baa_signer(signer.as_ref())?;
        println!(
            "[OK] BAA signer ready for registration/renewal (leaf={leaf_b}B, intermediate={interm_b}B, sig={sig_b}B)"
        );
    } else if check_baa_only {
        return Err(IMessageError::Auth(
            "no BAA signer configured (pass --baa-cmd or --baa-url, or save one via imsg setup)"
                .into(),
        ));
    } else {
        println!("[INFO] No BAA signer configured (needed only for initial register and ~90-day renewal)");
    }

    if check_baa_only {
        return Ok(());
    }

    // 2. Verify local registration artifacts & expiry window
    let handle = resolve_handle(dir)?;
    let push = PushIdentity::load_json(&dir.join("push_identity.json"))?.ok_or_else(|| {
        IMessageError::Apns("missing push_identity.json (run: imsg enroll-push)".into())
    })?;
    let ids_cert = std::fs::read(dir.join("ids_cert.der")).map_err(|_| {
        IMessageError::Ids("missing ids_cert.der (run: imsg register)".into())
    })?;
    let (_, na) = cert_validity_unix(&ids_cert)?;
    let (valid, msg) = format_validity(na);
    if !valid {
        return Err(IMessageError::Ids(format!(
            "ids_cert.der is expired ({msg}); re-run: imsg register --force"
        )));
    }
    println!("[OK] Local IDS cert for {handle} ({msg})");

    // 3. Live APNs courier connect + live IDS id-query proving THIS push token is published
    let (total_devices, has_ngm, has_tetra) = verify_self_published(dir, &handle, &push.token)?;
    println!(
        "[OK] Live IDS reachability verified: Apple published this device among {total_devices} device(s) (token={}.., ngm={has_ngm}, tetra={has_tetra})",
        hex::encode(&push.token[..push.token.len().min(6)])
    );

    // 4. Optional live loopback send + delivery confirmation check
    if loopback {
        let mut store = LocalStore::open(dir)?;
        let mut bundle = open_courier_bundle(dir, &handle)?;
        let _ = store.restore_messenger(&mut bundle.messenger);
        let signer = IdSigningKey::Rsa {
            key: &bundle.ids_key,
            cert_der: &bundle.ids_cert,
        };
        let probe_text = format!("imsg verify loopback {}", now_unix_secs());
        let msg = imsg::messages::IMMessage::new_text(
            &probe_text,
            vec![handle.clone()],
            handle.clone(),
        );
        let targets = bundle.messenger.query_devices(std::slice::from_ref(&handle), &signer)?;
        let guid = bundle.messenger.send_message_to_devices(&msg, &targets)?;
        println!("[INFO] Sent PQ3 loopback probe guid={guid}; waiting up to 10s for Apple confirm/delivery...");
        let known = HashMap::new();
        let events = bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(10),
            &known,
            Some(&signer),
        )?;
        let mut confirmed = false;
        let mut received_back = false;
        for ev in &events {
            print_received_event(ev);
            match ev {
                ReceivedEvent::SendConfirm { status: 0, .. } => confirmed = true,
                ReceivedEvent::Message { msg: m, .. } if m.text == probe_text => received_back = true,
                _ => {}
            }
        }
        store.snapshot_messenger(&bundle.messenger)?;
        store.save()?;
        if !confirmed && !received_back {
            return Err(IMessageError::Ids(
                "loopback probe did not receive SendConfirm status=0 or incoming message within 10s"
                    .into(),
            ));
        }
        println!(
            "[OK] Loopback delivery verified (send_confirm={confirmed}, incoming_received={received_back})"
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_register(
    dir: &Path,
    explicit_handle: Option<&str>,
    all_handles: bool,
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
    force: bool,
    skip_verify: bool,
) -> Result<()> {
    let ids_cert_path = dir.join("ids_cert.der");
    let ngm_path = dir.join("ngm_identity.json");
    if ids_cert_path.exists() && ngm_path.exists() && !force {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(existing) = std::fs::read(&ids_cert_path) {
            if let Ok((_nb, na)) = cert_validity_unix(&existing) {
                if na > now_s + 3600 {
                    return Err(IMessageError::Ids(format!(
                        "valid ids_cert.der (expires unix {na}) and ngm_identity.json already exist; \
                         refusing redundant id-register to protect Apple's ~10/serial cap (pass --force to override)"
                    )));
                }
            }
        }
    }

    let client = load_client(dir)?;
    let dsid = client
        .login_session()
        .map(|l| l.dsid.clone())
        .ok_or_else(|| IMessageError::Auth("missing login session (run: imsg login)".into()))?;
    let user_id = format!("D:{dsid}");

    let auth = IdsAuthMaterial::load_json(&dir.join("ids_auth.json"))?
        .ok_or_else(|| IMessageError::Auth("missing ids_auth.json (run: imsg auth-cert)".into()))?;
    let push = PushIdentity::load_json(&dir.join("push_identity.json"))?.ok_or_else(|| {
        IMessageError::Apns("missing push_identity.json (run: imsg import-push)".into())
    })?;
    if push.token.is_empty() {
        return Err(IMessageError::Apns(
            "push_identity.json has an empty push token (re-run imsg import-push --connect)".into(),
        ));
    }

    let msg_ec_path = dir.join("msg_ec.der");
    let msg_rsa_path = dir.join("msg_rsa.der");
    let msg_id = if msg_ec_path.exists() && msg_rsa_path.exists() {
        IdsMessageIdentity::from_der(
            &std::fs::read(&msg_ec_path)?,
            &std::fs::read(&msg_rsa_path)?,
        )?
    } else {
        let fresh = IdsMessageIdentity::generate()?;
        save_bytes_0600(&msg_ec_path, fresh.signing_pkcs8())?;
        save_bytes_0600(&msg_rsa_path, &fresh.encryption_pkcs1())?;
        fresh
    };

    let ngm = match NgmIdentity::load_json(&ngm_path)? {
        Some(existing) => existing,
        None => {
            let fresh = NgmIdentity::generate()?;
            fresh.save_json(&ngm_path)?;
            fresh
        }
    };
    // Ensure prekey_blob + tetra_sig are generated and persisted atomically
    // so restarts keep the exact registered prekey hash.
    let prekey_data = ngm.build_prekey_data()?;
    let kt_loggable = ngm.kt_loggable_data()?;
    ngm.save_json(&ngm_path)?;

    let baa_signer = build_baa_signer(baa_url, baa_token, baa_cmd)?;
    if let Some(ref signer) = baa_signer {
        let (leaf_b, interm_b, sig_b) = preflight_baa_signer(signer.as_ref())?;
        println!(
            "BAA signer preflight OK (leaf={leaf_b}B, intermediate={interm_b}B, sig={sig_b}B)"
        );
    }

    let mut nac = PureRustNacProvider::new();
    let vd_b64 = nac.generate_validation_data()?;
    let vd = base64::engine::Engine::decode(&base64::engine::general_purpose::STANDARD, vd_b64.trim())
        .map_err(|e| IMessageError::Crypto(format!("decode NAC vd: {e}")))?;

    let (registered_uris, primary_handle, cert_der, service_certs) = if all_handles {
        let mut fallbacks: Vec<String> = Vec::new();
        if let Some(h) = explicit_handle {
            fallbacks.push(h.to_string());
        } else if let Ok(h) = resolve_handle(dir) {
            fallbacks.push(h);
        }
        let reg = imsg::ids::register_all_handles(
            &client,
            &user_id,
            &auth,
            &push,
            &msg_id,
            &ngm,
            &vd,
            baa_signer.as_deref(),
            &fallbacks,
            explicit_handle,
            None,
        )?;
        if explicit_handle.is_none() {
            let mut cfg = load_config(dir);
            if cfg.default_handle.as_deref() != Some(reg.default_handle.as_str()) {
                cfg.default_handle = Some(reg.default_handle.clone());
                let _ = save_config(dir, &cfg);
            }
        }
        (
            reg.registered_uris,
            reg.default_handle,
            reg.cert_der,
            reg.service_certs,
        )
    } else {
        let single_handle = explicit_handle
            .map(str::to_owned)
            .or_else(|| resolve_handle(dir).ok())
            .ok_or_else(|| IMessageError::Ids("missing handle for id-register".into()))?;
        let uris = vec![single_handle.clone()];
        let mut req = build_register_request(
            &user_id,
            &uris,
            &vd,
            &msg_id.encode_public(),
            &prekey_data,
            &kt_loggable,
            None,
            None,
            None,
        )?;
        let reg_rsa = RsaPrivateKey::from_pkcs1_der(auth.reg_key.pkcs1_der())?;
        let push_sig = push.try_push_signature_material(&req.body_bytes)?;
        let auth_sig = AuthSignatureMaterial::from_rsa_key(
            &reg_rsa,
            &auth.auth_cert_der,
            &req.body_bytes,
            &push.token,
        );
        req = req.with_signatures(Some(&push_sig), Some(&auth_sig));
        if baa_signer.is_some() {
            req.headers.push(("absinthe-baa".into(), "true".into()));
        }
        let ids_client = IdsClient::new();
        let resp = ids_client.register_with_baa(&req, &push.token, baa_signer.as_deref(), true)?;
        let service_certs = imsg::ids::extract_register_service_certs(&resp)?;
        let cert_der = imsg::ids::extract_register_cert_der(&resp)?;
        (uris, single_handle, cert_der, service_certs)
    };

    save_bytes_0600(&ids_cert_path, &cert_der)?;
    save_bytes_0600(&dir.join("ids_key.der"), auth.reg_key.pkcs1_der())?;
    if !service_certs.is_empty() {
        let mut cfg = load_config(dir);
        cfg.service_certs = service_certs.clone();
        let _ = save_config(dir, &cfg);
    }

    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let validity = cert_validity_unix(&cert_der).ok();
    let renew_at_s = validity
        .map(|(_nb, na)| na.saturating_sub(7 * 86_400).max(now_s + 3600))
        .unwrap_or(now_s + 30 * 86_400);
    if let Ok(mut store) = LocalStore::open(dir) {
        store.set_registration_schedule(now_s, renew_at_s);
        store.set_cert_der(cert_der.clone());
        store.set_service_certs(service_certs);
        let _ = store.save();
    }

    println!(
        "id-register status=0 for {} (handles=[{}]) -> {} (cert={}B, baa={}, ngm_dev={}.., validity={:?})",
        primary_handle,
        registered_uris.join(", "),
        ids_cert_path.display(),
        cert_der.len(),
        baa_signer.is_some(),
        hex::encode(&ngm.device_public_compact()[..4]),
        validity
    );

    if !skip_verify {
        println!("Verifying live IDS reachability (confirming Apple published this push token)...");
        match verify_self_published(dir, &primary_handle, &push.token) {
            Ok((total, has_ngm, has_tetra)) => {
                println!(
                    "[verify] OK: Apple published this device among {total} device(s) (ngm={has_ngm}, tetra={has_tetra})"
                );
            }
            Err(IMessageError::Ids(msg)) if msg.starts_with("routing verification failed:") => {
                let _ = std::fs::remove_file(&ids_cert_path);
                return Err(IMessageError::Ids(format!(
                    "{msg} (removed unroutable {} so `imsg doctor` does not report a false ready state; pass --skip-verify only for debugging)",
                    ids_cert_path.display()
                )));
            }
            Err(e) => {
                return Err(IMessageError::Ids(format!(
                    "post-register verification failed ({e}); kept {} — run `imsg verify` to retry without re-registering",
                    ids_cert_path.display()
                )));
            }
        }
    }
    Ok(())
}

fn cmd_zones(dir: &Path) -> Result<()> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    if let Ok(bundle) = client.fetch_account_settings(&mut *ani) {
        println!(
            "account:  escrow={:?} iCDPEnabled={:?} pcsDeleted={:?}",
            bundle.escrow_proxy_url, bundle.policy.i_cdp_enabled, bundle.policy.pcs_deleted
        );
    }
    for (label, mut ck) in [
        ("messages", client.cloudkit_messages_client()?),
        ("photos", client.cloudkit_photos_client()?),
    ] {
        let ani_data = ani.get_data()?;
        ck.ck_app_init(&mme_token, &ani_data)?;
        let zones = ck.list_zones(&mut *ani)?;
        let zch = ck.retrieve_zone_changes(&mut *ani, None, Some(50));
        let changed = zch.map(|r| r.changed_zones.len()).unwrap_or(0);
        println!(
            "{label:8}: {} zone(s) ({} changed): {:?}",
            zones.len(),
            changed,
            zones
        );
    }
    Ok(())
}

fn cmd_handles(dir: &Path) -> Result<()> {
    let mut store = LocalStore::open(dir)?;
    let mut client = load_client(dir)?;
    if client.cloudkit_session().is_none() {
        let email = resolve_email(dir)?;
        let (headers, adi_identifier) = device_identity(dir)?;
        let mut ani = anisette(dir, &adi_identifier)?;
        client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
        client.save_state(&client_state_path(dir))?;
    }
    if let Ok(bag) = client.ensure_ids_bag() {
        store.set_ids_bag(bag.clone());
        let _ = store.save();
    }
    let auth = IdsAuthMaterial::load_json(&dir.join("ids_auth.json"))?;
    let push = PushIdentity::load_json(&dir.join("push_identity.json"))?;
    let handles = match (auth, push) {
        (Some(auth), Some(mut push)) => {
            if push.token.is_empty() {
                push.refresh_token()?;
                push.save_json(&dir.join("push_identity.json"))?;
            }
            client.get_handles_signed(&auth, &push)?
        }
        (None, _) => {
            return Err(IMessageError::Ids(
                "signed id-get-handles requires an IDS auth cert (run: imsg auth-cert) and a push identity (imsg import-push <cert> <key> --connect)".into(),
            ));
        }
        (Some(_), None) => {
            return Err(IMessageError::Ids(
                "signed id-get-handles requires a push identity (run: imsg import-push <cert> <key> --connect)".into(),
            ));
        }
    };
    println!("confirmed: {:?}", handles.confirmed);
    println!("candidate: {:?}", handles.candidate);
    Ok(())
}

fn open_private_append(path: &str) -> Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

fn ensure_mme_client(dir: &Path) -> Result<(Client, Box<dyn AnisetteProvider>, String)> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    Ok((client, ani, mme_token))
}

fn format_escrow_device_line(idx: usize, dev: &imsg::keychain_recovery::EscrowDeviceInfo) -> String {
    let label = dev.display_label();
    let attempts = match dev.remaining_attempts {
        Some(n) => format!("{n} attempt(s) left"),
        None => "attempts unknown".to_string(),
    };
    format!(
        "  {}) {} [id={}] — {} (silent={})",
        idx + 1,
        label,
        dev.record_id,
        attempts,
        dev.silent_attempt_allowed
    )
}

fn refresh_pet_interactive(dir: &Path, email: &str) -> Result<(Client, Box<dyn AnisetteProvider>)> {
    let mut password = match std::env::var("APPLE_ID_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => prompt_password("Apple ID password (input hidden, not saved): ")?,
    };
    if password.is_empty() {
        zeroize::Zeroize::zeroize(&mut password);
        return Err(IMessageError::Auth("Apple ID password cannot be empty".into()));
    }

    let login_res = login_with_reprovision_retry(dir, email, &password);
    let (mut client, outcome, headers, mut ani) = match login_res {
        Ok(v) => v,
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut password);
            return Err(e);
        }
    };

    let mut cfg = load_config(dir);
    cfg.apple_id_email = Some(email.to_string());
    let _ = save_config(dir, &cfg);

    if outcome == AuthOutcome::NeedsTwoFactor {
        if let Err(e) = client.trigger_2fa(&mut *ani) {
            zeroize::Zeroize::zeroize(&mut password);
            return Err(e);
        }
        println!("Apple sent a 6-digit verification code to your trusted device.");
        let code = match prompt_line("Enter 6-digit 2FA code: ") {
            Ok(c) => c,
            Err(e) => {
                zeroize::Zeroize::zeroize(&mut password);
                return Err(e);
            }
        };
        if let Err(e) = client.submit_2fa(&code, &mut *ani) {
            zeroize::Zeroize::zeroize(&mut password);
            return Err(e);
        }
        std::thread::sleep(Duration::from_secs(1));
        let outcome2 = client.login(email, &password, &mut *ani);
        zeroize::Zeroize::zeroize(&mut password);
        let outcome2 = outcome2?;
        if outcome2 == AuthOutcome::NeedsTwoFactor {
            return Err(IMessageError::Auth(
                "2FA still required after code submission".into(),
            ));
        }
    } else {
        zeroize::Zeroize::zeroize(&mut password);
    }

    client.mme_login(email, &headers.unique_device_id, &mut *ani)?;
    client.save_state(&client_state_path(dir))?;
    Ok((client, ani))
}

fn cmd_recover_pcs(
    dir: &Path,
    list_only: bool,
    preflight: bool,
    record_id: Option<&str>,
    use_recovery_key: bool,
    no_sync: bool,
    reauth: bool,
) -> Result<()> {
    let (mut client, mut ani, _mme_token) = ensure_mme_client(dir)?;

    if preflight {
        let report = imsg::keychain_recovery::preflight_escrow_recovery(&mut client, &mut *ani)?;
        println!(
            "iCloud Keychain Escrow preflight (read-only, 0 escrow attempts consumed):"
        );
        println!(
            "  Cuttlefish bottles: {} viable, {} partially viable",
            report.viable_bottle_count, report.partially_viable_bottle_count
        );
        println!(
            "  Escrow devices: {} total, {} matched to a Cuttlefish OTBottle",
            report.devices.len(),
            report.matched_device_count
        );
        for (idx, item) in report.devices.iter().enumerate() {
            let status = if item.matched_bottle && !item.matched_partially_viable {
                "MATCHED Cuttlefish bottle"
            } else if item.matched_bottle {
                "MATCHED partial Cuttlefish bottle"
            } else {
                "NO matching Cuttlefish bottle"
            };
            let peer_hint = item
                .matched_peer_id
                .as_deref()
                .map(|p| {
                    let short: String = p.chars().take(20).collect();
                    format!(", peer={short}...")
                })
                .unwrap_or_default();
            println!(
                "{}  [{status}{peer_hint}]",
                format_escrow_device_line(idx, &item.device)
            );
        }
        println!(
            "  CKKS zones discovered ({}): {}",
            report.discovered_zones.len(),
            if report.discovered_zones.is_empty() {
                "(none listed; queried defaults)".to_string()
            } else {
                report.discovered_zones.join(", ")
            }
        );
        if report.zone_stats.is_empty() {
            println!("  CKKS zone records: none fetched");
        } else {
            for st in &report.zone_stats {
                println!(
                    "  Zone {}: {} total ({} tlkshare, {} synckey, {} item, {} PCS item)",
                    st.zone_name,
                    st.total_records,
                    st.tlk_share_count,
                    st.synckey_count,
                    st.item_count,
                    st.pcs_item_count
                );
            }
        }
        for line in &report.tlk_diagnostics {
            println!("  [TLK] {line}");
        }
        return Ok(());
    }

    let devices = imsg::keychain_recovery::list_escrow_devices(&mut client, &mut *ani)?;

    if devices.is_empty() {
        println!("No iCloud Keychain Escrow records found for this Apple ID.");
        return Ok(());
    }

    println!("iCloud Keychain Escrow devices ({} record(s), read-only):", devices.len());
    for (idx, dev) in devices.iter().enumerate() {
        println!("{}", format_escrow_device_line(idx, dev));
    }

    if list_only {
        return Ok(());
    }

    let email = match resolve_email(dir) {
        Ok(e) => e,
        Err(_) => {
            let e = prompt_line("Apple ID email: ")?;
            if e.trim().is_empty() {
                return Err(IMessageError::Auth("Apple ID email cannot be empty".into()));
            }
            let mut cfg = load_config(dir);
            cfg.apple_id_email = Some(e.clone());
            let _ = save_config(dir, &cfg);
            e
        }
    };

    let chosen_record_id = match record_id {
        Some(id) => Some(id.to_string()),
        None if devices.len() == 1 => Some(devices[0].record_id.clone()),
        None => {
            let pick = prompt_line("Select device number or press Enter for [1]: ")?;
            if pick.is_empty() {
                Some(devices[0].record_id.clone())
            } else if let Ok(n) = pick.parse::<usize>() {
                devices
                    .get(n.saturating_sub(1))
                    .map(|d| d.record_id.clone())
                    .ok_or_else(|| IMessageError::Escrow(format!("invalid device index {n}")))?
                    .into()
            } else {
                Some(pick)
            }
        }
    };

    if reauth
        || client
            .login_session()
            .is_none_or(|l| l.pet_token.trim().is_empty())
    {
        println!();
        println!("Apple requires a fresh sign-in token (PET) to authorize Keychain Escrow unlock (0 passcode attempts used).");
        let refreshed = refresh_pet_interactive(dir, &email)?;
        client = refreshed.0;
        ani = refreshed.1;
    }

    println!();
    println!("Note: Apple limits escrow unlock attempts (~10). This command tries ONCE and never retries automatically.");
    let prompt_text = if use_recovery_key {
        "Enter 28-character Apple Recovery Key (input hidden): "
    } else {
        "Enter device passcode / iCloud Security Code (input hidden): "
    };
    let mut raw_secret = prompt_password(prompt_text)?;
    if raw_secret.trim().is_empty() {
        zeroize::Zeroize::zeroize(&mut raw_secret);
        return Err(IMessageError::Escrow("aborted: empty secret entered".into()));
    }
    let secret = if use_recovery_key {
        imsg::recover::RecoverySecret::RecoveryKey(raw_secret.clone())
    } else {
        imsg::recover::RecoverySecret::Passcode(raw_secret.clone())
    };
    zeroize::Zeroize::zeroize(&mut raw_secret);

    println!("Unlocking iCloud Keychain Escrow and extracting Messages3 PCS key...");
    let mut pcs_bytes = match imsg::keychain_recovery::recover_messages3_pcs_key_with_pet(
        &mut client,
        &mut *ani,
        Some(&email),
        chosen_record_id.clone(),
        secret.clone(),
    ) {
        Ok(bytes) => bytes,
        Err(e) if imsg::keychain_recovery::is_pet_reauth_required(&e) => {
            // SRP_INIT failed with HTTP 401 / -3001 (expired PET) — 0 passcode attempts were consumed.
            println!(
                "Saved Apple ID sign-in token (PET) expired (0 passcode attempts used). Re-authenticate to mint a fresh token:"
            );
            let (mut fresh_client, mut fresh_ani) = refresh_pet_interactive(dir, &email)?;
            println!("Continuing iCloud Keychain Escrow unlock with fresh sign-in token...");
            imsg::keychain_recovery::recover_messages3_pcs_key_with_pet(
                &mut fresh_client,
                &mut *fresh_ani,
                Some(&email),
                chosen_record_id,
                secret,
            )?
        }
        Err(e) => return Err(e),
    };

    let out_key_path = std::env::var("KC_MSG_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| dir.join("pcs_messages3.bin"));
    let save_res = save_bytes_0600(&out_key_path, &pcs_bytes);
    zeroize::Zeroize::zeroize(&mut pcs_bytes);
    save_res?;
    println!(
        "Saved validated PCS Messages3 key -> {} (mode 0600)",
        out_key_path.display()
    );

    if !no_sync {
        let out_jsonl = dir.join("messages.jsonl").to_string_lossy().into_owned();
        println!("Syncing past Messages in iCloud...");
        cmd_read(dir, &out_jsonl)?;
    }
    Ok(())
}

fn cmd_read(dir: &Path, out_path: &str) -> Result<()> {
    let mut store = LocalStore::open(dir)?;
    let (client, mut ani, mme_token) = ensure_mme_client(dir)?;
    let mut ck = client.cloudkit_messages_client()?;
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;

    let key_path = std::env::var("KC_MSG_KEY")
        .unwrap_or_else(|_| dir.join("pcs_messages3.bin").to_string_lossy().into_owned());
    let mut raw_key = std::fs::read(&key_path).map_err(|e| {
        IMessageError::CloudKit(format!(
            "PCS Messages3 key at {}: {} (run: imsg recover-pcs)",
            key_path, e
        ))
    })?;

    // Migrate legacy standalone sync_token file into LocalStore if present.
    if store.sync_token(MSG_ZONE).is_none() {
        if let Ok(legacy_tok) = std::fs::read(dir.join("sync_token")) {
            if !legacy_tok.is_empty() {
                store.set_sync_token(MSG_ZONE, &legacy_tok);
            }
        }
    }

    let self_handle = resolve_handle(dir).ok();
    let sync_res = imsg::cloud_records::sync_messages_from_icloud(
        &ck,
        &raw_key,
        &mut store,
        self_handle.as_deref(),
        &mut *ani,
        |_count, _running, _status| {},
    );
    zeroize::Zeroize::zeroize(&mut raw_key);
    let summary = sync_res?;

    if let Some(tok) = store.sync_token(MSG_ZONE) {
        let _ = save_bytes_0600(&dir.join("sync_token"), &tok);
    }

    let mut out = open_private_append(out_path)?;
    use std::io::Write as _;
    for m in &summary.messages {
        let secs = m
            .timestamp_ns
            .map(|n| (n / 1_000_000_000) as i64)
            .unwrap_or(0);
        let sender = if m.sender.is_empty() { "?" } else { m.sender.as_str() };
        let text = m.text.as_deref().unwrap_or("<non-text>");
        let first = text.lines().next().unwrap_or("");
        println!("[{}] {} | {}: {}", secs, m.chat_id, sender, first);
        writeln!(
            out,
            "{}",
            json!({
                "guid": m.guid,
                "chat": m.chat_id,
                "sender": m.sender,
                "text": m.text,
                "time_ns": m.timestamp_ns,
                "reply_to_guid": m.reply_to_guid,
                "attachments": m.attachments.len(),
            })
        )?;
    }

    store.save()?;
    println!(
        "done: {} chat(s), {} message(s) ({} new) -> {}",
        summary.synced_chats, summary.synced_messages, summary.new_messages, out_path
    );
    Ok(())
}

fn cmd_poll(dir: &Path, interval: u64, out_path: &str) -> Result<()> {
    let mut store = LocalStore::open(dir)?;
    let mut r = open_reader(dir)?;
    let mut token: Option<Vec<u8>> = store
        .sync_token(MSG_ZONE)
        .or_else(|| std::fs::read(dir.join("sync_token")).ok());
    loop {
        let (_msgs, next, more_coming) = r.sync_page(token.as_deref())?;
        let unchanged = next.as_deref() == token.as_deref();
        if let Some(t) = next.filter(|t| !t.is_empty()) {
            store.set_sync_token(MSG_ZONE, &t);
            let _ = std::fs::write(dir.join("sync_token"), &t);
            token = Some(t);
        } else {
            break;
        }
        if !more_coming || unchanged {
            break;
        }
    }
    store.save()?;
    eprintln!(
        "imsg poll: caught up; following new messages every {}s (Ctrl-C to stop)",
        interval
    );
    let mut out = open_private_append(out_path)?;
    use std::io::Write as _;
    loop {
        match r.sync_page(token.as_deref()) {
            Ok((msgs, next, _more_coming)) => {
                let mut changed = false;
                for m in &msgs {
                    println!("{}", m.readable());
                    let _ = writeln!(out, "{}", m.jsonl());
                    store.upsert_message(m.to_stored());
                    changed = true;
                }
                if let Some(t) = next {
                    if !t.is_empty() && Some(t.as_slice()) != token.as_deref() {
                        store.set_sync_token(MSG_ZONE, &t);
                        let _ = std::fs::write(dir.join("sync_token"), &t);
                        token = Some(t);
                        changed = true;
                    }
                }
                if changed {
                    let _ = store.save();
                }
            }
            Err(e) => eprintln!("poll sync error (will retry): {}", e),
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

struct CourierBundle {
    lifecycle: CourierLifecycle,
    messenger: Messenger,
    ids_cert: Vec<u8>,
    ids_key: RsaPrivateKey,
}

fn open_courier_bundle(dir: &Path, handle: &str) -> Result<CourierBundle> {
    let (push_cert, push_key, push_token, push_from_json) =
        if let Some(push) = PushIdentity::load_json(&dir.join("push_identity.json"))? {
            let tok = if push.token.is_empty() { None } else { Some(push.token) };
            (push.cert_der, push.key, tok, true)
        } else {
            let push_cert = std::fs::read(dir.join("push_cert.der")).map_err(|_| {
                IMessageError::Apns(format!(
                    "missing {} or push_cert.der (run: imsg enroll-push or imsg import-push <cert> <key> --connect)",
                    dir.join("push_identity.json").display()
                ))
            })?;
            let push_key = PushKey::Rsa(RsaPrivateKey::from_pkcs1_der(&std::fs::read(
                dir.join("push_key.der"),
            )?)?);
            let push_token = std::fs::read(dir.join("push_token.bin")).ok();
            (push_cert, push_key, push_token, false)
        };
    let ids_cert = std::fs::read(dir.join("ids_cert.der"))?;
    let ids_key = RsaPrivateKey::from_pkcs1_der(&std::fs::read(dir.join("ids_key.der"))?)?;
    let msg_id = IdsMessageIdentity::from_der(
        &std::fs::read(dir.join("msg_ec.der"))?,
        &std::fs::read(dir.join("msg_rsa.der"))?,
    )?;
    let mut lifecycle =
        CourierLifecycle::new_with_push_key(push_cert.clone(), push_key.clone(), push_token);
    lifecycle.set_topics(&[
        "com.apple.private.alloy.sms".into(),
        TOPIC_MADRID.into(),
        TOPIC_PRIVATE_IDS.into(),
    ]);
    let courier = lifecycle.connect()?;
    if let Some(tok) = lifecycle.token() {
        if push_from_json {
            let updated = PushIdentity {
                key: push_key,
                cert_der: push_cert,
                token: tok.to_vec(),
            };
            let _ = updated.save_json(&dir.join("push_identity.json"));
        } else {
            let _ = std::fs::write(dir.join("push_token.bin"), tok);
        }
    }
    let mut messenger = Messenger::new(courier, msg_id, handle.to_string())?;
    if let Some(ngm) = NgmIdentity::load_json(&dir.join("ngm_identity.json"))? {
        messenger.set_ngm(ngm);
    }
    Ok(CourierBundle {
        lifecycle,
        messenger,
        ids_cert,
        ids_key,
    })
}

#[derive(Default)]
struct SendOptions {
    wait_secs: u64,
    group_id: Option<String>,
    group_name: Option<String>,
    subject: Option<String>,
    reply_to: Option<String>,
    reply_part: Option<u64>,
    effect: Option<String>,
    url_preview: Option<String>,
    url_title: Option<String>,
    retry_5032: bool,
    bold: bool,
    italic: bool,
    underline: bool,
    strikethrough: bool,
    text_effect: Option<String>,
}

fn parse_effect_id(name: &str) -> String {
    use imsg::message_ops::MessageEffect;
    match name.to_ascii_lowercase().as_str() {
        "slam" => MessageEffect::Slam.as_id().to_string(),
        "loud" => MessageEffect::Loud.as_id().to_string(),
        "gentle" => MessageEffect::Gentle.as_id().to_string(),
        "invisible" | "invisible-ink" | "invisibleink" => {
            MessageEffect::InvisibleInk.as_id().to_string()
        }
        "echo" => MessageEffect::Echo.as_id().to_string(),
        "spotlight" => MessageEffect::Spotlight.as_id().to_string(),
        "balloons" => MessageEffect::Balloons.as_id().to_string(),
        "confetti" => MessageEffect::Confetti.as_id().to_string(),
        "love" => MessageEffect::Love.as_id().to_string(),
        "lasers" => MessageEffect::Lasers.as_id().to_string(),
        "fireworks" => MessageEffect::Fireworks.as_id().to_string(),
        "shooting-star" | "shootingstar" => MessageEffect::ShootingStar.as_id().to_string(),
        "celebration" => MessageEffect::Celebration.as_id().to_string(),
        "happy-birthday" | "happybirthday" => {
            "com.apple.messages.effect.CKHappyBirthdayEffect".to_string()
        }
        _ => name.to_string(),
    }
}

fn canonical_participants(recipients: &[String], self_handle: &str) -> Vec<String> {
    let mut parts: Vec<String> = recipients.to_vec();
    parts.sort();
    parts.dedup();
    parts.retain(|p| p != self_handle);
    parts.push(self_handle.to_string());
    parts
}

fn cmd_courier_send_rich(
    dir: &Path,
    recipients: &[String],
    text: &str,
    opts: &SendOptions,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };

    let participants = canonical_participants(recipients, &handle);
    let group_id = match &opts.group_id {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.clone()
        }
        None => store.get_or_create_group_id(&participants),
    };

    let mut uris = recipients.to_vec();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }

    if let Some(preview_url) = &opts.url_preview {
        let targets = bundle.messenger.query_devices(&uris, &signer)?;
        let payload = imsg::message_ops::UrlPreviewPayload {
            url: preview_url.clone(),
            original_url: Some(preview_url.clone()),
            title: opts.url_title.clone().or_else(|| {
                if text.is_empty() {
                    None
                } else {
                    Some(text.to_string())
                }
            }),
            summary: None,
            site_name: None,
            image_data: None,
            participants: participants.clone(),
            group_id: Some(group_id.clone()),
            group_name: opts.group_name.clone(),
        };
        bundle.messenger.send_url_preview(&payload, &targets)?;
        println!("sent url-preview url={preview_url} group_id={group_id}");
    } else {
        let has_rich = opts.bold
            || opts.italic
            || opts.underline
            || opts.strikethrough
            || opts.text_effect.is_some();
        let mut msg = if has_rich {
            let fx = match opts.text_effect.as_deref() {
                Some(name) => Some(
                    imsg::message_ops::TextEffect::from_name(name).ok_or_else(|| {
                        IMessageError::Protocol(format!("unknown --text-effect '{name}'"))
                    })?,
                ),
                None => None,
            };
            let run = imsg::message_ops::RichTextRun {
                text: text.to_string(),
                bold: opts.bold,
                italic: opts.italic,
                underline: opts.underline,
                strikethrough: opts.strikethrough,
                effect: fx,
                mention_uri: None,
            };
            imsg::messages::IMMessage::new_rich_text(
                vec![run],
                participants.clone(),
                handle.clone(),
            )
        } else {
            imsg::messages::IMMessage::new_text(
                text,
                participants.clone(),
                handle.clone(),
            )
        };
        msg.group_id = group_id.clone();
        msg.group_name = opts.group_name.clone();
        msg.subject = opts.subject.clone();
        msg.reply_to_guid = opts.reply_to.clone();
        msg.reply_to_part = opts.reply_part;
        msg.effect = opts.effect.as_deref().map(parse_effect_id);

        let guid = if opts.retry_5032 {
            bundle.messenger.send_with_5032_retry(
                &msg,
                recipients,
                &signer,
                Duration::from_secs(opts.wait_secs.max(5)),
            )?
        } else {
            let targets = bundle.messenger.query_devices(&uris, &signer)?;
            bundle.messenger.send_message_to_devices(&msg, &targets)?
        };
        println!("sent guid={guid} group_id={group_id}");
    }

    if opts.wait_secs > 0 && !opts.retry_5032 {
        let known = HashMap::new();
        let events = bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(opts.wait_secs),
            &known,
            Some(&signer),
        )?;
        for ev in &events {
            store.apply_event(ev);
            print_received_event(ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn guess_file_types(path: &Path) -> (Option<&'static str>, Option<&'static str>) {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => (Some("public.png"), Some("image/png")),
        Some("jpg" | "jpeg") => (Some("public.jpeg"), Some("image/jpeg")),
        Some("heic" | "heif") => (Some("public.heic"), Some("image/heic")),
        Some("gif") => (Some("com.compuserve.gif"), Some("image/gif")),
        Some("pdf") => (Some("com.adobe.pdf"), Some("application/pdf")),
        Some("caf") => (Some("com.apple.coreaudio-format"), Some("audio/x-caf")),
        Some("txt") => (Some("public.plain-text"), Some("text/plain")),
        _ => (Some("public.data"), Some("application/octet-stream")),
    }
}

fn cmd_courier_send_file(
    dir: &Path,
    uri: &str,
    file_path: &str,
    caption: Option<&str>,
    group_id_opt: Option<&str>,
    wait_secs: u64,
    verify_download: bool,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let path = Path::new(file_path);
    let data = std::fs::read(path)
        .map_err(|e| IMessageError::Storage(format!("read {file_path}: {e}")))?;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin");
    let (uti, mime) = guess_file_types(path);

    let (headers, _) = device_identity(dir)?;
    let mmcs_cfg = imsg::mmcs_upload::MmcsConfig {
        mme_client_info: headers.server_friendly_description.clone(),
        user_agent: format!("IMTransferAgent/1000 {}", imsg::ids::device_ua()),
        mini_ua: imsg::ids::device_ua(),
        allow_insecure_http: false,
    };

    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let recipients: Vec<String> = uri
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_handle)
        .collect();
    let participants = canonical_participants(&recipients, &handle);
    let group_id = match group_id_opt {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&participants),
    };
    let mut uris = recipients.clone();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }
    let targets = bundle.messenger.query_devices(&uris, &signer)?;
    let (guid, att) = bundle.messenger.send_attachment_with_meta(
        &group_id,
        filename,
        &data,
        uti,
        mime,
        caption,
        &targets,
        &mmcs_cfg,
    )?;
    // Persist the advanced PQ3/Tetra ratchet send_index immediately so a
    // downstream --verify-download or --wait error cannot roll it back.
    let _ = store.snapshot_messenger(&bundle.messenger);
    let _ = store.save();
    println!(
        "sent attachment guid={guid} group_id={group_id} file={filename} ({} bytes) mmcs_url={} owner={}",
        data.len(),
        att.mmcs_url,
        att.mmcs_owner,
    );
    if verify_download {
        let downloaded = bundle.messenger.download_attachment(&att, &mmcs_cfg)?;
        use sha2::Digest as _;
        let orig_sha = hex::encode(sha2::Sha256::digest(&data));
        let dl_sha = hex::encode(sha2::Sha256::digest(&downloaded));
        if downloaded != data {
            return Err(IMessageError::Crypto(format!(
                "MMCS download round-trip mismatch: orig={}B ({orig_sha}) vs downloaded={}B ({dl_sha})",
                data.len(),
                downloaded.len()
            )));
        }
        println!(
            "[mmcs-verify] c=151 + MMCS download round-trip OK: {} bytes, sha256={dl_sha}",
            downloaded.len()
        );
    }
    if wait_secs > 0 {
        let known = HashMap::new();
        let events = bundle
            .messenger
            .poll_messages_with_signer(Duration::from_secs(wait_secs), &known, Some(&signer))?;
        for ev in &events {
            store.apply_event(ev);
            print_received_event(ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_courier_send_voice(
    dir: &Path,
    uri: &str,
    file_path: &str,
    group_id_opt: Option<&str>,
    wait_secs: u64,
    verify_download: bool,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let path = Path::new(file_path);
    let data = std::fs::read(path)
        .map_err(|e| IMessageError::Storage(format!("read {file_path}: {e}")))?;

    let (headers, _) = device_identity(dir)?;
    let mmcs_cfg = imsg::mmcs_upload::MmcsConfig {
        mme_client_info: headers.server_friendly_description.clone(),
        user_agent: format!("IMTransferAgent/1000 {}", imsg::ids::device_ua()),
        mini_ua: imsg::ids::device_ua(),
        allow_insecure_http: false,
    };

    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let recipients: Vec<String> = uri
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_handle)
        .collect();
    if recipients.is_empty() {
        return Err(IMessageError::Protocol(
            "send-voice requires at least one recipient handle".into(),
        ));
    }
    let participants = canonical_participants(&recipients, &handle);
    let group_id = match group_id_opt {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&participants),
    };
    let mut uris = recipients.clone();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }
    let targets = bundle.messenger.query_devices(&uris, &signer)?;
    let (guid, att) = bundle
        .messenger
        .send_audio_message(&group_id, &data, &targets, &mmcs_cfg)?;

    let chat_id = if recipients.len() > 1 {
        group_id.as_str()
    } else {
        recipients[0].as_str()
    };
    let local_path_str = std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok());
    store.record_outgoing_audio_message(
        &guid,
        chat_id,
        &handle,
        &att,
        Some(&local_path_str),
        now_ns,
    );
    // Persist the advanced PQ3/Tetra ratchet send_index immediately so a
    // downstream --verify-download or --wait error cannot roll it back.
    let _ = store.snapshot_messenger(&bundle.messenger);
    let _ = store.save();
    println!(
        "sent voice message guid={guid} group_id={group_id} file={} ({} bytes) mmcs_url={} owner={}",
        att.name,
        data.len(),
        att.mmcs_url,
        att.mmcs_owner,
    );
    if verify_download {
        let downloaded = bundle.messenger.download_attachment(&att, &mmcs_cfg)?;
        use sha2::Digest as _;
        let orig_sha = hex::encode(sha2::Sha256::digest(&data));
        let dl_sha = hex::encode(sha2::Sha256::digest(&downloaded));
        if downloaded != data {
            return Err(IMessageError::Crypto(format!(
                "MMCS download round-trip mismatch: orig={}B ({orig_sha}) vs downloaded={}B ({dl_sha})",
                data.len(),
                downloaded.len()
            )));
        }
        println!(
            "[mmcs-verify] c=151 + MMCS download round-trip OK: {} bytes, sha256={dl_sha}",
            downloaded.len()
        );
    }
    if wait_secs > 0 {
        let known = HashMap::new();
        let events = bundle
            .messenger
            .poll_messages_with_signer(Duration::from_secs(wait_secs), &known, Some(&signer))?;
        for ev in &events {
            store.apply_event(ev);
            print_received_event(ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_group_rename(
    dir: &Path,
    recipients: &[String],
    group_id: Option<&str>,
    new_name: &str,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let participants = canonical_participants(recipients, &handle);
    let gid = match group_id {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&participants),
    };
    let mut uris = recipients.to_vec();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }
    let targets = bundle.messenger.query_devices(&uris, &signer)?;
    let payload = imsg::message_ops::RenamePayload {
        new_name: new_name.to_string(),
        old_name: None,
        participants,
        sender_guid: Some(gid.clone()),
    };
    bundle.messenger.rename_group(&payload, &targets)?;
    println!("renamed group_id={gid} name={new_name}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_group_participants(
    dir: &Path,
    old_recipients: &[String],
    new_recipients: &[String],
    group_id: Option<&str>,
    version: u64,
    group_name: Option<&str>,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let source_participants = canonical_participants(old_recipients, &handle);
    let new_participants = canonical_participants(new_recipients, &handle);
    let gid = match group_id {
        Some(explicit) => {
            store.set_group_id(&new_participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&new_participants),
    };
    let mut all_uris = source_participants.clone();
    for u in &new_participants {
        if !all_uris.contains(u) {
            all_uris.push(u.clone());
        }
    }
    let targets = bundle.messenger.query_devices(&all_uris, &signer)?;
    let payload = imsg::message_ops::ParticipantChange {
        new_participants,
        source_participants,
        group_version: version,
        group_name: group_name.map(str::to_string),
        sender_guid: Some(gid.clone()),
    };
    bundle.messenger.change_group(&payload, &targets)?;
    println!("updated group participants group_id={gid} version={version}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_group_photo(
    dir: &Path,
    recipients: &[String],
    group_id: Option<&str>,
    version: u64,
    photo_path: Option<&str>,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let participants = canonical_participants(recipients, &handle);
    let gid = match group_id {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&participants),
    };
    let mut uris = recipients.to_vec();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }
    let targets = bundle.messenger.query_devices(&uris, &signer)?;
    let photo = if let Some(path_str) = photo_path {
        let path = Path::new(path_str);
        let data = std::fs::read(path)
            .map_err(|e| IMessageError::Storage(format!("read {path_str}: {e}")))?;
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("photo.png")
            .to_string();
        let (uti, mime) = guess_file_types(path);
        let (headers, _) = device_identity(dir)?;
        let mmcs_cfg = imsg::mmcs_upload::MmcsConfig {
            mme_client_info: headers.server_friendly_description,
            user_agent: format!("IMTransferAgent/1000 {}", imsg::ids::device_ua()),
            mini_ua: imsg::ids::device_ua(),
            allow_insecure_http: false,
        };
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let prepared = imsg::mmcs_upload::prepare_attachment(&data, key);
        let agent = imsg::mmcs::mmcs_agent();
        let mut mid = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut mid);
        let msg_id = (i32::from_be_bytes(mid) & 0x7fff_ffff).max(1);
        let uploaded = imsg::mmcs_upload::upload_attachment(
            &mut bundle.messenger.courier,
            &agent,
            &mmcs_cfg,
            &prepared,
            msg_id,
        )?;
        let dims = imsg::mmcs_upload::parse_image_dimensions(&data);
        Some(imsg::message_ops::AttachmentXml {
            name: filename,
            mmcs_url: uploaded.url.clone(),
            mmcs_owner: uploaded.object.clone(),
            signature: uploaded.signature.clone(),
            decryption_key: key,
            file_size: uploaded.size as u64,
            uti_type: uti.map(str::to_owned),
            mime_type: mime.map(str::to_owned),
            width: dims.map(|(w, _)| w as u64),
            height: dims.map(|(_, h)| h as u64),
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        })
    } else {
        None
    };
    let payload = imsg::message_ops::GroupPhotoPayload {
        participants,
        group_id: Some(gid.clone()),
        group_version: version,
        photo,
    };
    bundle.messenger.set_group_photo(&payload, &targets)?;
    println!("updated group photo group_id={gid} version={version}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_courier_receipt(
    dir: &Path,
    uri: &str,
    guid: &str,
    kind: &str,
    wait_secs: u64,
) -> Result<()> {
    let command: u8 = match kind.to_ascii_lowercase().as_str() {
        "delivered" => 101,
        "read" => 102,
        "played" => 103,
        "saved" => 104,
        _ => {
            return Err(IMessageError::Protocol(format!(
                "invalid receipt kind '{kind}' (expected delivered|read|played|saved)"
            )));
        }
    };
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle.clone()], &signer)?;
    if command == imsg::messages::RECEIPT_PLAYED {
        bundle.messenger.send_played_receipt(guid, &targets)?;
        store.mark_played(guid, &handle);
    } else {
        bundle
            .messenger
            .send_receipt_with_self_sync(command, guid, &targets)?;
    }
    println!("sent receipt kind={kind} (c={command}) guid={guid}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_courier_query(dir: &Path, uri: &str) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string()], &signer)?;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    store.cache_peer_targets(&targets, now_s);
    store.save()?;
    for t in &targets {
        println!(
            "{} | token={} | ngm={} | tetra={} | emoji_tapback={} | typing={} | balloons={}",
            t.participant,
            hex::encode(&t.push_token),
            t.ngm.is_some(),
            t.tetra.is_some(),
            t.capabilities.supports_emoji_tapbacks,
            t.capabilities.supports_typing,
            t.capabilities.supports_balloons
        );
    }
    Ok(())
}

fn cmd_courier_edit(dir: &Path, uri: &str, guid: &str, text: &str) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle], &signer)?;
    bundle.messenger.send_edit_plain(guid, 0, text, &targets)?;
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    println!("edited guid={guid}");
    Ok(())
}

fn cmd_courier_unsend(dir: &Path, uri: &str, guid: &str) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle], &signer)?;
    bundle.messenger.retract(guid, &targets)?;
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    println!("unsent guid={guid}");
    Ok(())
}

fn cmd_courier_react(
    dir: &Path,
    uri: &str,
    guid: &str,
    rtype: i64,
    emoji: Option<&str>,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle.clone()], &signer)?;
    let (enable, idx) = if (2000..3000).contains(&rtype) {
        (true, (rtype - 2000) as u64)
    } else if (3000..4000).contains(&rtype) {
        (false, (rtype - 3000) as u64)
    } else {
        return Err(IMessageError::Protocol(format!(
            "invalid reaction type {rtype} (expected 2000..2006 or 3000..3006)"
        )));
    };
    let reaction =
        imsg::message_ops::Reaction::from_index(idx, emoji.map(str::to_string))?;
    let payload = imsg::message_ops::ReactionPayload {
        target_guid: guid.to_string(),
        target_part: Some(0),
        target_text: String::new(),
        reaction,
        enable,
        participants: vec![uri.to_string(), handle],
        after_guid: None,
        sender_guid: None,
        group_name: None,
        sticker_attachment: None,
    };
    bundle.messenger.send_reaction(&payload, &targets)?;
    println!("reacted guid={guid} type={rtype} emoji={emoji:?}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_courier_typing(dir: &Path, uri: &str, is_typing: bool) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string()], &signer)?;
    let payload = imsg::message_ops::TypingPayload {
        is_typing,
        participants: vec![uri.to_string(), handle],
        group_id: None,
        guid: None,
    };
    bundle.messenger.send_typing(&payload, &targets)?;
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    println!("typing={is_typing} sent to {uri}");
    Ok(())
}

fn print_received_event(ev: &ReceivedEvent) {
    use std::io::Write as _;
    match ev {
        ReceivedEvent::Message {
            msg,
            sender,
            verified,
            ..
        } => {
            println!(
                "[msg] {} ({}, verified={:?}, attachments={}): {}",
                sender,
                msg.id,
                verified,
                msg.attachments.len(),
                msg.text
            );
            for att in &msg.attachments {
                println!(
                    "  [file] name={} size={} uti={:?} mime={:?} url={}",
                    att.name, att.file_size, att.uti_type, att.mime_type, att.mmcs_url
                );
            }
        }
        ReceivedEvent::Reaction { payload, meta } => {
            println!(
                "[react] {:?} -> {} ({:?}, enable={})",
                meta.sender, payload.target_guid, payload.reaction, payload.enable
            );
        }
        ReceivedEvent::Edit { payload, .. } => {
            println!("[edit] {} -> {}", payload.target_guid, payload.new_text);
        }
        ReceivedEvent::Unsend { payload, .. } => {
            println!("[unsend] {}", payload.target_guid);
        }
        ReceivedEvent::Typing { payload, meta } => {
            println!("[typing] {:?} is_typing={}", meta.sender, payload.is_typing);
        }
        ReceivedEvent::SendConfirm { uuid, status } => {
            println!("[confirm] uuid={:?} status={status}", uuid);
        }
        ReceivedEvent::Delivered { uuid, sender, .. } => {
            println!("[delivered] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Read { uuid, sender, .. } => {
            println!("[read] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Played { uuid, sender, .. } => {
            println!("[played] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Saved { uuid, sender, .. } => {
            println!("[saved] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Error {
            for_uuid,
            status,
            error,
            sender,
            sender_token: _,
        } => {
            eprintln!(
                "[error] for_uuid={:?} sender={:?} status={:?} error={:?}",
                for_uuid, sender, status, error
            );
        }
        ReceivedEvent::RegistrationRefreshRequired { command } => {
            eprintln!("[ids] registration refresh required (command={command})");
        }
        ReceivedEvent::DecodeError {
            command,
            outer_keys,
            error,
        } => {
            eprintln!("[decode-error] c={command} keys={outer_keys:?} error={error}");
        }
        ReceivedEvent::FaceTime(ft) => {
            println!("[facetime] {ft:?}");
        }
        _ => {}
    }
    let _ = std::io::stdout().flush();
}

struct ListenOptions {
    poll_secs: u64,
    duration_secs: Option<u64>,
    auto_renew: bool,
    baa_url: Option<String>,
    baa_token: Option<String>,
    baa_cmd: Option<String>,
    download_attachments_dir: Option<PathBuf>,
}

fn sanitize_message_id(id: &str) -> String {
    let sanitized: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        return "msg".to_string();
    }
    trimmed[..trimmed.len().min(64)].to_string()
}

fn sanitize_filename(name: &str) -> String {
    let Some(base) = name.rsplit(['/', '\\']).find(|seg| !seg.is_empty()) else {
        return "attachment.bin".to_string();
    };
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_start_matches('.');
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.' || c == '_') {
        return "attachment.bin".to_string();
    }
    trimmed[..trimmed.len().min(128)].to_string()
}

fn save_downloaded_attachment(
    att_dir: &Path,
    msg_id: &str,
    idx: usize,
    att_name: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    let safe_id = sanitize_message_id(msg_id);
    let safe_name = sanitize_filename(att_name);
    let fname = format!("{safe_id}_{idx}_{safe_name}");
    let mut comps = Path::new(&fname).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => {}
        _ => {
            return Err(IMessageError::Storage(format!(
                "refusing unsafe attachment filename: {fname:?}"
            )));
        }
    }
    let out_path = att_dir.join(&fname);
    if out_path.parent() != Some(att_dir) {
        return Err(IMessageError::Storage(format!(
            "refusing attachment write outside target directory: {}",
            out_path.display()
        )));
    }
    save_bytes_0600(&out_path, bytes)?;
    Ok(out_path)
}

fn cmd_listen(dir: &Path, opts: &ListenOptions) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let (dev_headers, _) = device_identity(dir)?;
    let mmcs_cfg = imsg::mmcs_upload::MmcsConfig {
        mme_client_info: dev_headers.server_friendly_description,
        user_agent: format!("IMTransferAgent/1000 {}", imsg::ids::device_ua()),
        mini_ua: imsg::ids::device_ua(),
        allow_insecure_http: false,
    };

    if let Some(att_dir) = &opts.download_attachments_dir {
        std::fs::create_dir_all(att_dir)
            .map_err(|e| IMessageError::Storage(format!("create attachments dir: {e}")))?;
    }

    // Warm peer target cache so incoming PQ3/Tetra initiations verify against IDS.
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    if let Ok(targets) = bundle.messenger.query_devices(std::slice::from_ref(&handle), &signer) {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        store.cache_peer_targets(&targets, now_s);
    }
    eprintln!("imsg listen: connected as {handle}; draining events (Ctrl-C to stop)");
    let known = HashMap::new();
    let deadline = opts
        .duration_secs
        .map(|s| std::time::Instant::now() + Duration::from_secs(s));
    loop {
        if opts.auto_renew {
            let now_s = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let due = store
                .registration_schedule()
                .map(|(_reg, renew)| now_s >= renew)
                .unwrap_or(false);
            if due {
                eprintln!("[ids] scheduled cert renewal due; renewing via RemoteBaaSigner...");
                match cmd_register(
                    dir,
                    Some(&handle),
                    true,
                    opts.baa_url.as_deref(),
                    opts.baa_token.as_deref(),
                    opts.baa_cmd.as_deref(),
                    true,
                    false,
                ) {
                    Ok(()) => {
                        if let Ok(reloaded) = LocalStore::open(dir) {
                            store = reloaded;
                        }
                        if let Ok(cert) = std::fs::read(dir.join("ids_cert.der")) {
                            bundle.ids_cert = cert;
                        }
                    }
                    Err(e) => eprintln!("[ids] auto-renew failed: {e}"),
                }
            }
        }

        let slice = match deadline {
            Some(d) => match d.checked_duration_since(std::time::Instant::now()) {
                Some(rem) if !rem.is_zero() => rem.min(Duration::from_secs(opts.poll_secs)),
                _ => {
                    let _ = store.snapshot_messenger(&bundle.messenger);
                    let _ = store.save();
                    return Ok(());
                }
            },
            None => Duration::from_secs(opts.poll_secs),
        };
        let signer = IdSigningKey::Rsa {
            key: &bundle.ids_key,
            cert_der: &bundle.ids_cert,
        };
        match bundle
            .messenger
            .poll_messages_with_signer(slice, &known, Some(&signer))
        {
            Ok(events) => {
                let mut mutated = false;
                let mut need_renew = false;
                for ev in &events {
                    if store.apply_event(ev) {
                        mutated = true;
                    }
                    print_received_event(ev);
                    if let ReceivedEvent::RegistrationRefreshRequired { .. } = ev {
                        need_renew = true;
                    }
                    if let (Some(att_dir), ReceivedEvent::Message { msg, .. }) =
                        (&opts.download_attachments_dir, ev)
                    {
                        for (idx, att) in msg.attachments.iter().enumerate() {
                            match bundle.messenger.download_attachment(att, &mmcs_cfg) {
                                Ok(bytes) => {
                                    match save_downloaded_attachment(
                                        att_dir, &msg.id, idx, &att.name, &bytes,
                                    ) {
                                        Ok(out_path) => {
                                            println!(
                                                "  [file-saved] {} ({} bytes)",
                                                out_path.display(),
                                                bytes.len()
                                            );
                                        }
                                        Err(e) => eprintln!("[file] save failed: {e}"),
                                    }
                                }
                                Err(e) => eprintln!("[file] download failed ({}): {e}", att.name),
                            }
                        }
                    }
                }
                if mutated {
                    let _ = store.snapshot_messenger(&bundle.messenger);
                    let _ = store.save();
                }
                if need_renew && opts.auto_renew {
                    eprintln!("[ids] server requested registration refresh; renewing...");
                    match cmd_register(
                        dir,
                        Some(&handle),
                        true,
                        opts.baa_url.as_deref(),
                        opts.baa_token.as_deref(),
                        opts.baa_cmd.as_deref(),
                        true,
                        false,
                    ) {
                        Ok(()) => {
                            if let Ok(reloaded) = LocalStore::open(dir) {
                                store = reloaded;
                            }
                            if let Ok(cert) = std::fs::read(dir.join("ids_cert.der")) {
                                bundle.ids_cert = cert;
                            }
                        }
                        Err(e) => eprintln!("[ids] auto-renew failed: {e}"),
                    }
                }
            }
            Err(e @ (IMessageError::Network(_) | IMessageError::Apns(_) | IMessageError::Io(_))) => {
                eprintln!("courier transport error ({e}); reconnecting with backoff...");
                match bundle.messenger.reconnect(&mut bundle.lifecycle) {
                    Ok(token_changed) => {
                        if let Some(tok) = bundle.lifecycle.token() {
                            let _ = std::fs::write(dir.join("push_token.bin"), tok);
                        }
                        if token_changed {
                            eprintln!("APNs rotated push token; IDS re-registration required");
                        }
                    }
                    Err(re) => eprintln!("reconnect failed: {re}"),
                }
            }
            Err(e) => {
                eprintln!("courier event error ({e}); continuing on live session");
            }
        }
    }
}

fn cmd_photos(dir: &Path, deleted_only: bool) -> Result<()> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    let mut ck = client.cloudkit_photos_client()?;
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    let owner = ck.owner_id();
    let zone = std::env::var("KC_PHOTOS_ZONE").unwrap_or_else(|_| "PrimarySync".into());

    if deleted_only {
        let (deleted, _) =
            imsg::photos::list_deleted_photos(&ck, &zone, &owner, None, &mut *ani)?;
        for d in &deleted {
            println!(
                "{} | type={} | deleted={} | expunged={} | tombstone={}",
                d.record_name, d.record_type, d.is_deleted, d.is_expunged, d.is_tombstone
            );
        }
        println!("total deleted/expunged: {}", deleted.len());
        return Ok(());
    }
    let key_path = std::env::var("KC_PHOTOS_KEY")
        .unwrap_or_else(|_| dir.join("pcs_photos.bin").to_string_lossy().into_owned());
    let raw = std::fs::read(&key_path).map_err(|e| {
        IMessageError::CloudKit(format!("PCS Photos key at {}: {}", key_path, e))
    })?;
    let (_pubx, svc_priv) = pcs_zone::parse_pcs_private_key(&raw)?;
    let recs = imsg::photos::decrypt_photos_pcs_all(
        &ck,
        &svc_priv,
        &zone,
        &owner,
        &mut *ani,
    )?;
    for r in &recs {
        println!("{} ({} decrypted fields)", r.record_name, r.fields.len());
    }
    println!("total photos records: {}", recs.len());
    Ok(())
}

fn cmd_attachment(
    dir: &Path,
    record_name: &str,
    zone_name: &str,
    field_name: Option<&str>,
    out_path: &str,
) -> Result<()> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    let mut ck = client.cloudkit_messages_client()?;
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    let key_path = std::env::var("KC_MSG_KEY")
        .unwrap_or_else(|_| dir.join("pcs_messages3.bin").to_string_lossy().into_owned());
    let raw = std::fs::read(&key_path).map_err(|e| {
        IMessageError::CloudKit(format!("PCS Messages3 key at {}: {}", key_path, e))
    })?;
    let (_pubx, svc_priv) = pcs_zone::parse_pcs_private_key(&raw)?;
    let owner = ck.owner_id();
    let zone_obj = ck.fetch_zone(&mut *ani, zone_name, &owner)?;
    let zone_pi = zone_obj
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| IMessageError::CloudKit("no zone protection".into()))?;
    let (_zm, zone_priv) = pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let record_key = zone_obj
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| pcs_zone::unwrap_record(&der, &zone_priv).ok())
        .ok_or_else(|| IMessageError::CloudKit("no record template key".into()))?;
    let agent = imsg::mmcs::mmcs_agent();
    let (fname, plaintext) = imsg::mmcs::download_record_asset(
        &agent,
        &ck,
        &mut *ani,
        &record_key,
        zone_name,
        &owner,
        record_name,
        field_name,
    )?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(out_path)?;
    use std::io::Write as _;
    f.write_all(&plaintext)?;
    println!(
        "downloaded & decrypted attachment {record_name} (zone={zone_name}, field={fname}, {} bytes) -> {out_path}",
        plaintext.len()
    );
    Ok(())
}

fn cmd_import(
    dir: &Path,
    source: &Path,
    attachments_dir: Option<PathBuf>,
    backup_password: Option<String>,
    copy_attachments: bool,
) -> Result<()> {
    let mut store = LocalStore::open(dir)?;
    let opts = imsg::apple_import::AppleImportOptions {
        attachments_dir,
        backup_password,
        copy_attachments,
        self_handle: resolve_handle(dir).ok(),
    };
    let summary = imsg::apple_import::import_apple_messages(source, dir, &mut store, &opts)?;
    store.save()?;
    println!("imported from {}:", summary.source_kind);
    println!("  chats: {}", summary.chats_imported);
    println!(
        "  messages: {} new, {} updated",
        summary.messages_imported, summary.messages_updated
    );
    println!(
        "  tapbacks: {}, edits: {}, unsends: {}",
        summary.tapbacks_imported, summary.edits_imported, summary.unsends_imported
    );
    println!("  attachments copied: {}", summary.attachments_copied);
    println!("  contacts imported: {}", summary.contacts_imported.len());
    Ok(())
}

fn print_help(dir: &Path) {
    eprintln!("imsg {} (Enclave) - pure-Rust iMessage client and CLI", VERSION);
    eprintln!("state dir: {} (override via IMSG_STATE_DIR)", dir.display());
    eprintln!();
    eprintln!("Getting started:");
    eprintln!("  setup [--ui | --cli]               Interactive setup (Desktop UI or Terminal CLI)");
    eprintln!("  doctor                             Check local certs, keys, and setup readiness");
    eprintln!("  verify [--baa-only] [--loopback] [--baa-cmd CMD | --baa-url URL]");
    eprintln!("                                     Live-verify BAA signer, IDS reachability, and delivery");
    eprintln!("  status                             Show local session, ADI, certs, and store status");
    eprintln!();
    eprintln!("Authentication & registration:");
    eprintln!("  provision                          One-time ClearADI provisioning");
    eprintln!("  login                              GrandSlam + MME login (prompts or reads env vars)");
    eprintln!("  twofa <code>                       Submit 6-digit 2FA code");
    eprintln!("  auth-cert [--force]                Mint and save an Apple IDS auth cert (authenticateDS)");
    eprintln!("  enroll-push [--sep-baa] [--force]  Enroll APNs push cert (auto hardware SEP BAA or Albert) and fetch token");
    eprintln!("  import-push <cert> <key> [--connect] Import APNs push cert+key (PEM/DER) and optionally fetch token");
    eprintln!("  register [--handle <uri>] [--baa-url URL [--baa-token TOK] | --baa-cmd CMD] [--force] [--skip-verify]");
    eprintln!("                                     Register com.apple.madrid with persistent NGM/PQ3 identity (verifies reachability)");
    eprintln!("  handles                            List verified/candidate IDS account handles (signed)");
    eprintln!();
    eprintln!("Messaging & APNs courier:");
    eprintln!("  query  <handle>                    Resolve peer IDS devices and capabilities");
    eprintln!("  send   <h1[,h2]> [opts] <text>     Send iMessage (--reply-to GUID --subject S --effect E --text-effect E --bold --italic --url-preview URL --group-id ID --retry-5032 --wait N)");
    eprintln!("  send-file <h1[,h2]> <path> [--caption TEXT] [--group-id ID] [--verify-download] [--wait N]");
    eprintln!("                                     Upload attachment via MMCS (c=150) and send over PQ3");
    eprintln!("  send-voice <h1[,h2]> <file.caf> [--group-id ID] [--verify-download] [--wait N]");
    eprintln!("                                     Upload voice note via MMCS (c=150) and send as Audio Message (am=true)");
    eprintln!("  group-rename <h1,h2> [--group-id ID] [--wait N] <name>");
    eprintln!("                                     Rename a group chat (c=190)");
    eprintln!("  group-participants <old_csv> <new_csv> [--group-id ID] [--version N] [--name N] [--wait N]");
    eprintln!("                                     Update group participants (c=190)");
    eprintln!("  group-photo <h1,h2> [--group-id ID] [--version N] [--wait N] [path]");
    eprintln!("                                     Set or clear group photo (c=190)");
    eprintln!("  react  <handle> <guid> <type> [--emoji E] [--wait N]");
    eprintln!("                                     Send tapback (2000-2006 / 3000-3006)");
    eprintln!("  receipt <handle> <guid> <delivered|read|played|saved> [--wait N]");
    eprintln!("                                     Send receipt (c=101-104)");
    eprintln!("  edit   <handle> <guid> <text>      Edit a previously sent message");
    eprintln!("  unsend <handle> <guid>             Retract (unsend) a previously sent message");
    eprintln!("  typing <handle> [on|off]           Send typing indicator");
    eprintln!("  listen [--interval N] [--duration N] [--auto-renew --baa-cmd CMD] [--download-attachments DIR]");
    eprintln!("                                     Run APNs courier daemon and update LocalStore");
    eprintln!();
    eprintln!("Local store & iCloud:");
    eprintln!("  chats                              List locally stored conversations");
    eprintln!("  history <chat_id>                  Show stored messages for a conversation");
    eprintln!("  zones                              List live CloudKit zones and account policy");
    eprintln!("  recover-pcs [--list] [--preflight] [--record-id ID] [--recovery-key] [--no-sync] [--reauth]");
    eprintln!("                                     List/preflight escrow devices or recover pcs_messages3.bin and sync history");
    eprintln!("  read   [--out FILE]                Sync Messages-in-iCloud chats & messages into store + JSONL");
    eprintln!("  import <PATH> [--attachments-dir DIR] [--backup-password PASS] [--no-attachments]");
    eprintln!("                                     Import macOS chat.db or iPhone backup (Manifest.db) into LocalStore");
    eprintln!("  attachment <rec> --out FILE        Download and decrypt a Messages-in-iCloud attachment");
    eprintln!("  poll   [--interval N] [--out FILE] Follow new Messages-in-iCloud records");
    eprintln!("  photos [--deleted]                 List iCloud Photos records (or Recently Deleted)");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.get(1).map(String::as_str), Some("--version" | "-V")) {
        println!("imsg {}", VERSION);
        return;
    }
    let dir = match state_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if matches!(args.get(1).map(String::as_str), None | Some("--help" | "-h" | "help")) {
        print_help(&dir);
        return;
    }
    let _ = LocalStore::open(&dir);

    let result: Result<i32> = match args[1].as_str() {
        "setup" => parse_setup_mode(&args).and_then(|mode| cmd_setup(&dir, mode)).map(|_| 0),
        "doctor" => cmd_doctor(&dir),
        "verify" => {
            let cfg = load_config(&dir);
            let baa_url = flag_value(&args, "--baa-url")
                .or_else(|| std::env::var("IMSG_BAA_SIGNER_URL").ok())
                .or_else(|| std::env::var("IMSG_BAA_URL").ok())
                .or(cfg.baa_url);
            let baa_token = flag_value(&args, "--baa-token")
                .or_else(|| std::env::var("IMSG_BAA_SIGNER_TOKEN").ok())
                .or_else(|| std::env::var("IMSG_BAA_TOKEN").ok());
            let baa_cmd = flag_value(&args, "--baa-cmd")
                .or_else(|| std::env::var("IMSG_BAA_SIGNER_CMD").ok())
                .or_else(|| std::env::var("IMSG_BAA_CMD").ok())
                .or(cfg.baa_cmd);
            let baa_only = args.iter().any(|a| a == "--baa-only");
            let loopback = args.iter().any(|a| a == "--loopback");
            cmd_verify(
                &dir,
                baa_url.as_deref(),
                baa_token.as_deref(),
                baa_cmd.as_deref(),
                baa_only,
                loopback,
            )
            .map(|_| 0)
        }
        "provision" => cmd_provision(&dir).map(|_| 0),
        "login" => cmd_login(&dir),
        "twofa" => match args.get(2) {
            Some(code) => cmd_twofa(&dir, code).map(|_| 0),
            None => Err(IMessageError::Auth("usage: imsg twofa <code>".into())),
        },
        "status" => cmd_status(&dir).map(|_| 0),
        "auth-cert" => {
            let force = args.iter().any(|a| a == "--force");
            cmd_auth_cert(&dir, force).map(|_| 0)
        }
        "enroll-push" => {
            let force = args.iter().any(|a| a == "--force");
            let sep_baa = args.iter().any(|a| a == "--sep-baa" || a == "--aurora-sep");
            cmd_enroll_push(&dir, force, sep_baa).map(|_| 0)
        }
        "import-push" => match (args.get(2), args.get(3)) {
            (Some(cert), Some(key)) => {
                let connect = args.iter().any(|a| a == "--connect");
                let tok_hex = flag_value(&args, "--token-hex");
                cmd_import_push(&dir, cert, key, tok_hex.as_deref(), connect).map(|_| 0)
            }
            _ => Err(IMessageError::Apns(
                "usage: imsg import-push <cert.pem|der> <key.pem|der> [--token-hex <file>] [--connect]".into(),
            )),
        },
        "register" => {
            let explicit_handle = flag_value(&args, "--handle").map(|h| normalize_handle(&h));
            let all_handles = explicit_handle.is_none() || args.iter().any(|a| a == "--all-handles");
            let cfg = load_config(&dir);
            let baa_url = flag_value(&args, "--baa-url")
                .or_else(|| std::env::var("IMSG_BAA_SIGNER_URL").ok())
                .or_else(|| std::env::var("IMSG_BAA_URL").ok())
                .or(cfg.baa_url);
            let baa_token = flag_value(&args, "--baa-token")
                .or_else(|| std::env::var("IMSG_BAA_SIGNER_TOKEN").ok())
                .or_else(|| std::env::var("IMSG_BAA_TOKEN").ok());
            let baa_cmd = flag_value(&args, "--baa-cmd")
                .or_else(|| std::env::var("IMSG_BAA_SIGNER_CMD").ok())
                .or_else(|| std::env::var("IMSG_BAA_CMD").ok())
                .or(cfg.baa_cmd);
            let force = args.iter().any(|a| a == "--force");
            let skip_verify = args.iter().any(|a| a == "--skip-verify");
            cmd_register(
                &dir,
                explicit_handle.as_deref(),
                all_handles,
                baa_url.as_deref(),
                baa_token.as_deref(),
                baa_cmd.as_deref(),
                force,
                skip_verify,
            )
            .map(|_| 0)
        }
        "zones" => cmd_zones(&dir).map(|_| 0),
        "recover-pcs" => {
            let list_only = args.iter().any(|a| a == "--list");
            let preflight = args.iter().any(|a| a == "--preflight");
            let record_id = flag_value(&args, "--record-id");
            let use_recovery_key = args.iter().any(|a| a == "--recovery-key");
            let no_sync = args.iter().any(|a| a == "--no-sync");
            let reauth = args.iter().any(|a| a == "--reauth");
            cmd_recover_pcs(
                &dir,
                list_only,
                preflight,
                record_id.as_deref(),
                use_recovery_key,
                no_sync,
                reauth,
            )
            .map(|_| 0)
        }
        "chats" => cmd_chats(&dir).map(|_| 0),
        "history" => match args.get(2) {
            Some(chat) => cmd_history(&dir, chat).map(|_| 0),
            None => Err(IMessageError::Storage("usage: imsg history <chat_id>".into())),
        },
        "handles" => cmd_handles(&dir).map(|_| 0),
        "read" => {
            let out = flag_value(&args, "--out")
                .unwrap_or_else(|| dir.join("messages.jsonl").to_string_lossy().into_owned());
            cmd_read(&dir, &out).map(|_| 0)
        }
        "attachment" => match (args.get(2), flag_value(&args, "--out")) {
            (Some(rec), Some(out)) => {
                let zone = flag_value(&args, "--zone")
                    .unwrap_or_else(|| "attachmentManateeZone".to_string());
                let field = flag_value(&args, "--field");
                cmd_attachment(&dir, rec, &zone, field.as_deref(), &out).map(|_| 0)
            }
            _ => Err(IMessageError::CloudKit(
                "usage: imsg attachment <record_name> [--zone ZONE] [--field FIELD] --out <path>"
                    .into(),
            )),
        },
        "poll" => {
            let interval = flag_value(&args, "--interval")
                .and_then(|s| s.parse().ok())
                .unwrap_or(15);
            let out = flag_value(&args, "--out")
                .unwrap_or_else(|| dir.join("messages.jsonl").to_string_lossy().into_owned());
            cmd_poll(&dir, interval, &out).map(|_| 0)
        }
        "query" => match args.get(2) {
            Some(uri) => cmd_courier_query(&dir, &normalize_handle(uri)).map(|_| 0),
            None => Err(IMessageError::Ids("usage: imsg query <handle>".into())),
        },
        "send" | "group-send" => match args.get(2) {
            Some(uri_csv) => {
                let recipients: Vec<String> = uri_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let mut opts = SendOptions::default();
                let mut text_parts = Vec::new();
                let mut i = 3;
                while i < args.len() {
                    match args[i].as_str() {
                        "--wait" if i + 1 < args.len() => {
                            opts.wait_secs = args[i + 1].parse().unwrap_or(0);
                            i += 2;
                        }
                        "--group-id" if i + 1 < args.len() => {
                            opts.group_id = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--name" if i + 1 < args.len() => {
                            opts.group_name = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--subject" if i + 1 < args.len() => {
                            opts.subject = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--reply-to" if i + 1 < args.len() => {
                            opts.reply_to = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--reply-part" if i + 1 < args.len() => {
                            opts.reply_part = args[i + 1].parse().ok();
                            i += 2;
                        }
                        "--effect" if i + 1 < args.len() => {
                            opts.effect = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--text-effect" if i + 1 < args.len() => {
                            opts.text_effect = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--bold" => {
                            opts.bold = true;
                            i += 1;
                        }
                        "--italic" => {
                            opts.italic = true;
                            i += 1;
                        }
                        "--underline" => {
                            opts.underline = true;
                            i += 1;
                        }
                        "--strikethrough" => {
                            opts.strikethrough = true;
                            i += 1;
                        }
                        "--url-preview" if i + 1 < args.len() => {
                            opts.url_preview = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--title" if i + 1 < args.len() => {
                            opts.url_title = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--retry-5032" => {
                            opts.retry_5032 = true;
                            i += 1;
                        }
                        other => {
                            text_parts.push(other);
                            i += 1;
                        }
                    }
                }
                if text_parts.is_empty() && opts.url_preview.is_none() {
                    Err(IMessageError::Protocol(
                        "usage: imsg send <uri[,uri2]> [opts] <text>".into(),
                    ))
                } else {
                    cmd_courier_send_rich(&dir, &recipients, &text_parts.join(" "), &opts)
                        .map(|_| 0)
                }
            }
            None => Err(IMessageError::Protocol(
                "usage: imsg send <uri[,uri2]> [opts] <text>".into(),
            )),
        },
        "send-file" => match (args.get(2), args.get(3)) {
            (Some(uri), Some(path)) => {
                let caption = flag_value(&args, "--caption");
                let gid = flag_value(&args, "--group-id");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let verify_dl = args.iter().any(|a| a == "--verify-download");
                cmd_courier_send_file(
                    &dir,
                    uri,
                    path,
                    caption.as_deref(),
                    gid.as_deref(),
                    wait_secs,
                    verify_dl,
                )
                .map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg send-file <uri[,uri2]> <path> [--caption TEXT] [--group-id ID] [--verify-download] [--wait N]".into(),
            )),
        },
        "send-voice" => match (args.get(2), args.get(3)) {
            (Some(uri), Some(path)) => {
                let gid = flag_value(&args, "--group-id");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let verify_dl = args.iter().any(|a| a == "--verify-download");
                cmd_courier_send_voice(
                    &dir,
                    uri,
                    path,
                    gid.as_deref(),
                    wait_secs,
                    verify_dl,
                )
                .map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg send-voice <uri[,uri2]> <file.caf> [--group-id ID] [--verify-download] [--wait N]".into(),
            )),
        },
        "group-rename" => match args.get(2) {
            Some(uri_csv) => {
                let recipients: Vec<String> = uri_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let gid = flag_value(&args, "--group-id");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut name_parts = Vec::new();
                let mut i = 3;
                while i < args.len() {
                    if matches!(args[i].as_str(), "--group-id" | "--wait") {
                        i += 2;
                    } else {
                        name_parts.push(args[i].as_str());
                        i += 1;
                    }
                }
                if name_parts.is_empty() {
                    Err(IMessageError::Protocol(
                        "usage: imsg group-rename <u1,u2> [--group-id ID] [--wait N] <name>".into(),
                    ))
                } else {
                    cmd_group_rename(
                        &dir,
                        &recipients,
                        gid.as_deref(),
                        &name_parts.join(" "),
                        wait_secs,
                    )
                    .map(|_| 0)
                }
            }
            None => Err(IMessageError::Protocol(
                "usage: imsg group-rename <u1,u2> [--group-id ID] [--wait N] <name>".into(),
            )),
        },
        "group-participants" => match (args.get(2), args.get(3)) {
            (Some(old_csv), Some(new_csv)) => {
                let old_r: Vec<String> = old_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let new_r: Vec<String> = new_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let gid = flag_value(&args, "--group-id");
                let version = flag_value(&args, "--version")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1);
                let name = flag_value(&args, "--name");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cmd_group_participants(
                    &dir,
                    &old_r,
                    &new_r,
                    gid.as_deref(),
                    version,
                    name.as_deref(),
                    wait_secs,
                )
                .map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg group-participants <old_csv> <new_csv> [--group-id ID] [--version N] [--name N] [--wait N]".into(),
            )),
        },
        "group-photo" => match args.get(2) {
            Some(uri_csv) => {
                let recipients: Vec<String> = uri_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let gid = flag_value(&args, "--group-id");
                let version = flag_value(&args, "--version")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1);
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut photo_path = None;
                let mut i = 3;
                while i < args.len() {
                    if matches!(args[i].as_str(), "--group-id" | "--version" | "--wait") {
                        i += 2;
                    } else {
                        photo_path = Some(args[i].as_str());
                        break;
                    }
                }
                cmd_group_photo(&dir, &recipients, gid.as_deref(), version, photo_path, wait_secs)
                    .map(|_| 0)
            }
            None => Err(IMessageError::Protocol(
                "usage: imsg group-photo <u1,u2> [--group-id ID] [--version N] [--wait N] [path]".into(),
            )),
        },
        "react" => match (
            args.get(2),
            args.get(3),
            args.get(4).and_then(|s| s.parse::<i64>().ok()),
        ) {
            (Some(uri), Some(guid), Some(rtype)) => {
                let emoji = flag_value(&args, "--emoji");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cmd_courier_react(&dir, &normalize_handle(uri), guid, rtype, emoji.as_deref(), wait_secs)
                    .map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg react <handle> <guid> <type> [--emoji E] [--wait N]".into(),
            )),
        },
        "receipt" => match (args.get(2), args.get(3), args.get(4)) {
            (Some(uri), Some(guid), Some(kind)) => {
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cmd_courier_receipt(&dir, &normalize_handle(uri), guid, kind, wait_secs).map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg receipt <handle> <guid> <delivered|read|played|saved> [--wait N]".into(),
            )),
        },
        "edit" => match (args.get(2), args.get(3), args.get(4)) {
            (Some(uri), Some(guid), Some(_)) => {
                let text = args[4..].join(" ");
                cmd_courier_edit(&dir, &normalize_handle(uri), guid, &text).map(|_| 0)
            }
            _ => Err(IMessageError::Protocol("usage: imsg edit <handle> <guid> <text>".into())),
        },
        "unsend" => match (args.get(2), args.get(3)) {
            (Some(uri), Some(guid)) => cmd_courier_unsend(&dir, &normalize_handle(uri), guid).map(|_| 0),
            _ => Err(IMessageError::Protocol("usage: imsg unsend <handle> <guid>".into())),
        },
        "typing" => match args.get(2) {
            Some(uri) => {
                let on = args.get(3).map(|s| s != "off").unwrap_or(true);
                cmd_courier_typing(&dir, &normalize_handle(uri), on).map(|_| 0)
            }
            None => Err(IMessageError::Protocol("usage: imsg typing <handle> [on|off]".into())),
        },
        "listen" => {
            let cfg = load_config(&dir);
            let opts = ListenOptions {
                poll_secs: flag_value(&args, "--interval")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10),
                duration_secs: flag_value(&args, "--duration").and_then(|s| s.parse().ok()),
                auto_renew: args.iter().any(|a| a == "--auto-renew"),
                baa_url: flag_value(&args, "--baa-url")
                    .or_else(|| std::env::var("IMSG_BAA_SIGNER_URL").ok())
                    .or_else(|| std::env::var("IMSG_BAA_URL").ok())
                    .or(cfg.baa_url),
                baa_token: flag_value(&args, "--baa-token")
                    .or_else(|| std::env::var("IMSG_BAA_SIGNER_TOKEN").ok())
                    .or_else(|| std::env::var("IMSG_BAA_TOKEN").ok()),
                baa_cmd: flag_value(&args, "--baa-cmd")
                    .or_else(|| std::env::var("IMSG_BAA_SIGNER_CMD").ok())
                    .or_else(|| std::env::var("IMSG_BAA_CMD").ok())
                    .or(cfg.baa_cmd),
                download_attachments_dir: flag_value(&args, "--download-attachments")
                    .map(PathBuf::from),
            };
            cmd_listen(&dir, &opts).map(|_| 0)
        }
        "photos" => {
            let deleted = args.iter().any(|a| a == "--deleted");
            cmd_photos(&dir, deleted).map(|_| 0)
        }
        "import" => {
            let attachments_dir = flag_value(&args, "--attachments-dir").map(PathBuf::from);
            let backup_password = flag_value(&args, "--backup-password");
            let copy_attachments = !args.iter().any(|a| a == "--no-attachments");
            let mut source_path: Option<PathBuf> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--attachments-dir" | "--backup-password" => {
                        i += 2;
                    }
                    "--no-attachments" => {
                        i += 1;
                    }
                    other => {
                        if source_path.is_none() {
                            source_path = Some(PathBuf::from(other));
                        }
                        i += 1;
                    }
                }
            }
            match source_path {
                Some(path) => cmd_import(
                    &dir,
                    &path,
                    attachments_dir,
                    backup_password,
                    copy_attachments,
                )
                .map(|_| 0),
                None => Err(IMessageError::Protocol(
                    "usage: imsg import <PATH> [--attachments-dir DIR] [--backup-password PASS] [--no-attachments]".into(),
                )),
            }
        }
        other => {
            eprintln!("unknown command: {other}");
            print_help(&dir);
            std::process::exit(64);
        }
    };

    match result {
        Ok(2) => std::process::exit(2),
        Ok(_) => {}
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(1);
        }
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_handle_adds_expected_prefixes() {
        assert_eq!(normalize_handle("alice@example.com"), "mailto:alice@example.com");
        assert_eq!(normalize_handle("mailto:alice@example.com"), "mailto:alice@example.com");
        assert_eq!(normalize_handle("+1 (555) 010-2000"), "tel:+15550102000");
        assert_eq!(normalize_handle("tel:+15550102000"), "tel:+15550102000");
    }

    #[test]
    fn cli_config_round_trip() {
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let tmp = std::env::temp_dir().join(format!("imsg-cfg-test-{}", hex::encode(suffix)));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg = CliConfig {
            apple_id_email: Some("alice@example.com".into()),
            default_handle: Some("mailto:alice@example.com".into()),
            baa_url: None,
            baa_cmd: Some("ssh mac-mini /usr/local/bin/identityservicesd".into()),
            service_certs: HashMap::new(),
        };
        save_config(&tmp, &cfg).unwrap();
        let loaded = load_config(&tmp);
        assert_eq!(loaded.apple_id_email.as_deref(), Some("alice@example.com"));
        assert_eq!(loaded.default_handle.as_deref(), Some("mailto:alice@example.com"));
        assert_eq!(
            loaded.baa_cmd.as_deref(),
            Some("ssh mac-mini /usr/local/bin/identityservicesd")
        );
        assert!(loaded.service_certs.is_empty());

        // Legacy config.json without `service_certs` loads cleanly.
        std::fs::write(
            tmp.join("config.json"),
            r#"{"apple_id_email":"legacy@example.com","default_handle":"tel:+14155550100"}"#,
        )
        .unwrap();
        let legacy = load_config(&tmp);
        assert_eq!(legacy.apple_id_email.as_deref(), Some("legacy@example.com"));
        assert!(legacy.service_certs.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn find_self_target_detects_published_vs_missing_token() {
        let id = IdsMessageIdentity::generate().unwrap();
        let pub_id = imsg::messages::IdsPublicIdentity::decode(&id.encode_public()).unwrap();
        let own_token = vec![0xAA; 32];
        let other_token = vec![0xBB; 32];
        let target_other = imsg::messages::DeviceTarget {
            participant: "mailto:alice@example.com".into(),
            push_token: other_token,
            session_token: vec![1, 2, 3],
            identity: pub_id.clone(),
            ngm: None,
            tetra: None,
            capabilities: Default::default(),
            linked_uris: vec![],
        };
        assert!(find_self_target(std::slice::from_ref(&target_other), &own_token).is_none());
        let target_self = imsg::messages::DeviceTarget {
            participant: "mailto:alice@example.com".into(),
            push_token: own_token.clone(),
            session_token: vec![4, 5, 6],
            identity: pub_id,
            ngm: None,
            tetra: None,
            capabilities: Default::default(),
            linked_uris: vec![],
        };
        assert!(find_self_target(&[target_other, target_self], &own_token).is_some());
    }

    #[test]
    fn downloaded_attachments_stay_inside_target_dir() {
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let root = std::env::temp_dir().join(format!("imsg-att-trav-{}", hex::encode(suffix)));
        let att_dir = root.join("nested").join("inbox");
        std::fs::create_dir_all(&att_dir).unwrap();
        let abs_escape = root.join("abs_escaped").to_string_lossy().into_owned();
        let long_id = "A".repeat(200);
        let long_name = format!("{}.plist", "B".repeat(200));

        let cases: Vec<(&str, &str)> = vec![
            ("../../rel_escaped", "payload.txt"),
            (&abs_escape, "agent.plist"),
            ("..\\..\\win_escaped", "..\\..\\evil.desktop"),
            ("..", ".."),
            (".", "."),
            ("", ""),
            ("///", "///"),
            (&long_id, &long_name),
        ];

        for (i, (raw_id, raw_name)) in cases.iter().enumerate() {
            let mut inner = plist::Dictionary::new();
            inner.insert("r".into(), plist::Value::String((*raw_id).into()));
            inner.insert("t".into(), plist::Value::String(String::new()));
            let msg = imsg::messages::IMMessage::from_inner_dict(
                &inner,
                "FALLBACK",
                "mailto:attacker@example.com",
            )
            .unwrap();

            let saved =
                save_downloaded_attachment(&att_dir, &msg.id, i, raw_name, b"payload").unwrap();
            assert_eq!(
                saved.parent(),
                Some(att_dir.as_path()),
                "attachment escaped att_dir for raw_id={raw_id:?}, raw_name={raw_name:?}: saved at {}",
                saved.display()
            );
            assert_eq!(
                saved.canonicalize().unwrap().parent(),
                Some(att_dir.canonicalize().unwrap().as_path())
            );
            assert_eq!(std::fs::read(&saved).unwrap(), b"payload");
        }

        // Verify nothing was written to root or root/nested outside inbox.
        assert!(!root.join("rel_escaped_0_payload.txt").exists());
        assert!(!root.join("abs_escaped_1_agent.plist").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn setup_mode_parses_ui_cli_and_default() {
        assert_eq!(
            parse_setup_mode(&["imsg".into(), "setup".into()]).unwrap(),
            SetupMode::Prompt
        );
        assert_eq!(
            parse_setup_mode(&["imsg".into(), "setup".into(), "--ui".into()]).unwrap(),
            SetupMode::Ui
        );
        assert_eq!(
            parse_setup_mode(&["imsg".into(), "setup".into(), "--gui".into()]).unwrap(),
            SetupMode::Ui
        );
        assert_eq!(
            parse_setup_mode(&["imsg".into(), "setup".into(), "--cli".into()]).unwrap(),
            SetupMode::Cli
        );
        assert!(parse_setup_mode(&[
            "imsg".into(),
            "setup".into(),
            "--ui".into(),
            "--cli".into()
        ])
        .is_err());
        assert!(parse_setup_mode(&["imsg".into(), "setup".into(), "--bogus".into()]).is_err());
    }

    #[test]
    fn find_enclave_messages_bin_prefers_override_then_enclave_then_legacy() {
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let root = std::env::temp_dir().join(format!("imsg-ui-find-{}", hex::encode(suffix)));
        let dir_a = root.join("a");
        let dir_b = root.join("b");
        let dir_legacy = root.join("legacy");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_legacy).unwrap();

        let bin_a = dir_a.join("enclave-messages");
        let bin_b = dir_b.join("enclave-messages");
        let bin_legacy = dir_legacy.join("aurora-messages");
        for p in [&bin_a, &bin_b, &bin_legacy] {
            std::fs::write(p, b"#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        // ENCLAVE_MESSAGES_BIN override wins over legacy override, sibling, and PATH.
        assert_eq!(
            find_enclave_messages_bin_in(
                Some(bin_a.clone()),
                Some(bin_legacy.clone()),
                Some(dir_b.clone()),
                Some(dir_b.as_os_str()),
                &[],
                None
            ),
            Some(bin_a.clone())
        );
        // Legacy AURORA_MESSAGES_BIN override works when ENCLAVE_MESSAGES_BIN is absent.
        assert_eq!(
            find_enclave_messages_bin_in(
                None,
                Some(bin_legacy.clone()),
                Some(dir_b.clone()),
                Some(dir_a.as_os_str()),
                &[],
                None
            ),
            Some(bin_legacy.clone())
        );
        // `enclave-messages` in PATH beats legacy `aurora-messages` in sibling dir.
        assert_eq!(
            find_enclave_messages_bin_in(
                None,
                None,
                Some(dir_legacy.clone()),
                Some(dir_a.as_os_str()),
                &[],
                None
            ),
            Some(bin_a.clone())
        );
        // Sibling `enclave-messages` wins over PATH `enclave-messages`.
        assert_eq!(
            find_enclave_messages_bin_in(
                None,
                None,
                Some(dir_b.clone()),
                Some(dir_a.as_os_str()),
                &[],
                None
            ),
            Some(bin_b)
        );
        // PATH lookup works when no override/sibling.
        assert_eq!(
            find_enclave_messages_bin_in(None, None, None, Some(dir_a.as_os_str()), &[], None),
            Some(bin_a)
        );
        // Fallback to legacy `aurora-messages` works when `enclave-messages` is absent.
        assert_eq!(
            find_enclave_messages_bin_in(None, None, Some(dir_legacy), None, &[], None),
            Some(bin_legacy)
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
