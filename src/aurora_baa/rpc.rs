//! Unix domain socket daemon & client (`aurora-baa-signer`) for sharing SEP BAA
//! certificates and ECDSA P-256 signing across unprivileged users.
//!
//! Protocol: newline-delimited JSON over a Unix stream socket (max 64 KiB line):
//! - `{"op":"certs","profile":"ids"|"apns"}` -> `{"ok":true,"certs":[leaf_b64,interm_b64],"not_after":u64}`
//! - `{"op":"sign","profile":"ids"|"apns","payload_b64":"..."}` -> `{"ok":true,"signature":der_b64}`
//! - `{"op":"status"}` -> `{"ok":true,"model":...,"chip_id":...,"board_id":...,"aon_security":...,"ids_ready":bool,"apns_ready":bool}`

use crate::aurora_baa::humbug::BaaProfile;
use crate::aurora_baa::store::BaaStore;
use crate::error::{IMessageError, Result};
use crate::ids::{BaaCertChain, BaaSigner};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_SOCKET_PATH: &str = "/run/aurora-baa-signer/sock";
pub const LEGACY_ALT_SOCKET_PATH: &str = "/run/aurora-baa/baa.sock";
pub const SOCKET_ENV_VAR: &str = "AURORA_BAA_SOCKET";
const SOCKET_ENV_VARS: &[&str] = &[
    "ENCLAVE_BAA_SOCK",
    "ENCLAVE_BAA_SOCKET",
    "IMSG_BAA_SOCK",
    "IMSG_BAA_SOCKET",
    SOCKET_ENV_VAR,
    "AURORA_BAA_SOCK",
];
pub const MAX_RPC_LINE_BYTES: usize = 64 * 1024;
const MAX_SIGN_PAYLOAD_BYTES: usize = 32 * 1024;

const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(45);

fn resolve_socket_path_with<F, E>(get_env: F, exists: E) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
    E: Fn(&Path) -> bool,
{
    for var in SOCKET_ENV_VARS {
        if let Some(val) = get_env(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    let primary = PathBuf::from(DEFAULT_SOCKET_PATH);
    if !exists(&primary) {
        let alt = PathBuf::from(LEGACY_ALT_SOCKET_PATH);
        if exists(&alt) {
            return alt;
        }
    }
    primary
}

/// Resolve the local hardware SEP BAA signer Unix socket path
/// (`ENCLAVE_BAA_SOCK`, `ENCLAVE_BAA_SOCKET`, `IMSG_BAA_SOCK`, `IMSG_BAA_SOCKET`,
/// `AURORA_BAA_SOCKET`, `AURORA_BAA_SOCK`, or default `/run/aurora-baa-signer/sock`).
pub fn resolve_socket_path() -> PathBuf {
    resolve_socket_path_with(|k| std::env::var(k).ok(), |p| p.exists())
}

/// Public daemon status returned by `{"op":"status"}` (no serial number or ECID).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub model: String,
    pub chip_id: u32,
    pub board_id: u32,
    pub aon_security: u32,
    pub ids_ready: bool,
    pub apns_ready: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum RpcRequest {
    Certs {
        #[serde(default = "default_profile")]
        profile: BaaProfile,
    },
    Sign {
        #[serde(default = "default_profile")]
        profile: BaaProfile,
        payload_b64: String,
    },
    Status,
}

fn default_profile() -> BaaProfile {
    BaaProfile::Ids
}

/// Client for the `aurora-baa-signer` Unix domain socket daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuroraBaaClient {
    socket_path: PathBuf,
}

impl AuroraBaaClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub fn default_socket() -> Self {
        Self::new(resolve_socket_path())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Return true if the Unix socket exists and accepts a connection right now.
    pub fn is_available(&self) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::net::UnixStream::connect(&self.socket_path).is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Fetch `(BaaCertChain, not_after_unix)` for `profile`.
    pub fn certs(&self, profile: BaaProfile) -> Result<(BaaCertChain, u64)> {
        let req = serde_json::json!({
            "op": "certs",
            "profile": profile.as_str(),
        });
        let resp = self.roundtrip(&req)?;
        let certs = resp
            .get("certs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| IMessageError::Ids("aurora-baa-signer certs missing certs array".into()))?;
        if certs.len() != 2 {
            return Err(IMessageError::Ids(format!(
                "aurora-baa-signer certs returned {} cert(s), expected 2",
                certs.len()
            )));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let leaf_b64 = certs[0]
            .as_str()
            .ok_or_else(|| IMessageError::Ids("aurora-baa-signer leaf cert not string".into()))?;
        let interm_b64 = certs[1]
            .as_str()
            .ok_or_else(|| IMessageError::Ids("aurora-baa-signer intermediate cert not string".into()))?;
        let leaf_der = b64
            .decode(leaf_b64.trim())
            .map_err(|e| IMessageError::Ids(format!("aurora-baa-signer leaf b64: {e}")))?;
        let intermediate_der = b64
            .decode(interm_b64.trim())
            .map_err(|e| IMessageError::Ids(format!("aurora-baa-signer intermediate b64: {e}")))?;
        let not_after = resp
            .get("not_after")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        Ok((
            BaaCertChain {
                leaf_der,
                intermediate_der,
            },
            not_after,
        ))
    }

    /// Sign `payload` (daemon computes `SHA-256(payload)` and runs SEP `IOC_SIGN`).
    pub fn sign_ecdsa_sha256(&self, profile: BaaProfile, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > MAX_SIGN_PAYLOAD_BYTES {
            return Err(IMessageError::Crypto(format!(
                "BAA sign payload {} bytes exceeds limit {MAX_SIGN_PAYLOAD_BYTES}",
                payload.len()
            )));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let req = serde_json::json!({
            "op": "sign",
            "profile": profile.as_str(),
            "payload_b64": b64.encode(payload),
        });
        let resp = self.roundtrip(&req)?;
        let sig_b64 = resp
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or_else(|| IMessageError::Ids("aurora-baa-signer sign missing signature".into()))?;
        b64.decode(sig_b64.trim())
            .map_err(|e| IMessageError::Ids(format!("aurora-baa-signer signature b64: {e}")))
    }

    /// Query daemon hardware summary and profile readiness.
    pub fn status(&self) -> Result<DaemonStatus> {
        let req = serde_json::json!({ "op": "status" });
        let resp = self.roundtrip(&req)?;
        Ok(DaemonStatus {
            model: resp
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("Apple Silicon")
                .to_owned(),
            chip_id: resp.get("chip_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            board_id: resp.get("board_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            aon_security: resp
                .get("aon_security")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
            ids_ready: resp
                .get("ids_ready")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            apns_ready: resp
                .get("apns_ready")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        })
    }

    #[cfg(unix)]
    fn roundtrip(&self, req: &serde_json::Value) -> Result<serde_json::Value> {
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            IMessageError::Ids(format!(
                "connect aurora-baa-signer socket {}: {e}",
                self.socket_path.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

        let mut line = serde_json::to_string(req)
            .map_err(|e| IMessageError::Ids(format!("encode RPC request: {e}")))?;
        line.push('\n');
        if line.len() > MAX_RPC_LINE_BYTES {
            return Err(IMessageError::Ids(
                "aurora-baa-signer RPC request exceeds 64 KiB limit".into(),
            ));
        }
        stream
            .write_all(line.as_bytes())
            .map_err(|e| IMessageError::Ids(format!("write RPC request: {e}")))?;
        stream
            .flush()
            .map_err(|e| IMessageError::Ids(format!("flush RPC request: {e}")))?;

        let raw = read_bounded_line(&mut stream, MAX_RPC_LINE_BYTES)?;
        let val: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| IMessageError::Ids(format!("parse RPC response JSON: {e}")))?;
        if val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let msg = val
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown daemon error");
            return Err(IMessageError::Ids(format!("aurora-baa-signer error: {msg}")));
        }
        Ok(val)
    }

    #[cfg(not(unix))]
    fn roundtrip(&self, _req: &serde_json::Value) -> Result<serde_json::Value> {
        Err(IMessageError::Ids(
            "aurora-baa-signer Unix socket RPC is only supported on Unix".into(),
        ))
    }
}

impl BaaSigner for AuroraBaaClient {
    fn baa_cert_chain(&self) -> Result<BaaCertChain> {
        let (chain, _not_after) = self.certs(BaaProfile::Ids)?;
        Ok(chain)
    }

    fn sign_ecdsa_sha256(&self, data: &[u8]) -> Result<Vec<u8>> {
        AuroraBaaClient::sign_ecdsa_sha256(self, BaaProfile::Ids, data)
    }
}

fn read_bounded_line<R: std::io::Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut limited = BufReader::new(reader.take((max_bytes as u64) + 1));
    let n = limited
        .read_until(b'\n', &mut buf)
        .map_err(|e| IMessageError::Ids(format!("RPC read: {e}")))?;
    if n == 0 {
        return Err(IMessageError::Ids("RPC connection closed cleanly".into()));
    }
    if buf.len() > max_bytes {
        return Err(IMessageError::Ids(format!(
            "RPC line exceeded maximum {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

#[cfg(unix)]
pub fn bind_socket(
    socket_path: &Path,
    group: Option<&str>,
) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
    use std::os::unix::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                IMessageError::Storage(format!("create socket dir {}: {e}", parent.display()))
            })?;
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if meta.file_type().is_socket() {
            std::fs::remove_file(socket_path).map_err(|e| {
                IMessageError::Storage(format!(
                    "remove stale socket {}: {e}",
                    socket_path.display()
                ))
            })?;
        } else {
            return Err(IMessageError::Storage(format!(
                "refusing to unlink non-socket path {}",
                socket_path.display()
            )));
        }
    }

    // Narrow umask around bind so the socket is never world-accessible even briefly.
    // SAFETY: `umask` is safe to call on single-threaded daemon startup.
    let old_umask = unsafe { libc::umask(0o117) };
    let bind_res = UnixListener::bind(socket_path);
    unsafe { libc::umask(old_umask) };
    let listener = bind_res.map_err(|e| {
        IMessageError::Storage(format!("bind socket {}: {e}", socket_path.display()))
    })?;

    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660)).map_err(|e| {
        IMessageError::Storage(format!("chmod 0660 {}: {e}", socket_path.display()))
    })?;

    if let Some(grp_name) = group {
        chown_socket_group(socket_path, grp_name)?;
    }

    Ok(listener)
}

#[cfg(unix)]
fn chown_socket_group(socket_path: &Path, group_name: &str) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    let c_group = CString::new(group_name)
        .map_err(|_| IMessageError::Storage(format!("invalid group name '{group_name}'")))?;
    let gid = lookup_gid(&c_group)?;

    let c_path = CString::new(socket_path.as_os_str().as_bytes())
        .map_err(|_| IMessageError::Storage("socket path contains NUL byte".into()))?;
    // SAFETY: `c_path` is a valid NUL-terminated path; uid = u32::MAX (-1) preserves owner uid.
    let rc = unsafe { libc::chown(c_path.as_ptr(), u32::MAX, gid) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(IMessageError::Storage(format!(
            "chown group '{group_name}' (gid={gid}) on {} failed: {err}",
            socket_path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn lookup_gid(c_group: &std::ffi::CStr) -> Result<libc::gid_t> {
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];
    loop {
        // SAFETY: `grp`, `buf`, and `result` are valid pointers for `getgrnam_r`.
        let rc = unsafe {
            libc::getgrnam_r(
                c_group.as_ptr(),
                &mut grp,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(IMessageError::Storage(format!(
                "getgrnam_r failed: {}",
                std::io::Error::from_raw_os_error(rc)
            )));
        }
        if result.is_null() {
            return Err(IMessageError::Storage(format!(
                "Unix group '{}' not found",
                c_group.to_string_lossy()
            )));
        }
        return Ok(grp.gr_gid);
    }
}

/// Maximum simultaneous client handler threads accepted by the daemon.
#[cfg(unix)]
const MAX_CONCURRENT_CLIENTS: usize = 32;

/// Serve newline-delimited JSON RPC connections on `listener` forever.
#[cfg(unix)]
pub fn serve_listener(
    listener: std::os::unix::net::UnixListener,
    store: Arc<BaaStore>,
) -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ActiveGuard(Arc<AtomicUsize>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let prev = active.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CLIENTS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(1)));
                    let _ = write_error(&mut stream, "server busy");
                    continue;
                }
                let st = Arc::clone(&store);
                let guard = ActiveGuard(Arc::clone(&active));
                if let Err(e) = std::thread::Builder::new()
                    .name("aurora-baa-rpc".into())
                    .spawn(move || {
                        let _guard = guard;
                        handle_connection(stream, &st);
                    })
                {
                    log::warn!("aurora-baa-signer failed to spawn handler thread: {e}");
                }
            }
            Err(e) => {
                log::warn!("aurora-baa-signer accept error: {e}");
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn handle_connection(mut stream: std::os::unix::net::UnixStream, store: &BaaStore) {
    let _ = stream.set_read_timeout(Some(SERVER_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SERVER_IO_TIMEOUT));

    let raw = match read_bounded_line(&mut stream, MAX_RPC_LINE_BYTES) {
        Ok(b) => b,
        Err(e) => {
            // Empty close (e.g. availability probe) should stay silent.
            if !e.to_string().contains("closed cleanly") {
                let _ = write_error(&mut stream, &e.to_string());
            }
            return;
        }
    };

    let req: RpcRequest = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_error(&mut stream, &format!("invalid request JSON: {e}"));
            return;
        }
    };

    let resp = match dispatch_request(req, store) {
        Ok(val) => val,
        Err(e) => serde_json::json!({
            "ok": false,
            "error": e.to_string(),
        }),
    };

    if let Ok(mut out) = serde_json::to_string(&resp) {
        out.push('\n');
        let _ = stream.write_all(out.as_bytes());
        let _ = stream.flush();
    }
}

#[cfg(unix)]
fn write_error<W: std::io::Write>(w: &mut W, msg: &str) -> std::io::Result<()> {
    let mut out = serde_json::json!({ "ok": false, "error": msg }).to_string();
    out.push('\n');
    w.write_all(out.as_bytes())?;
    w.flush()
}

fn dispatch_request(req: RpcRequest, store: &BaaStore) -> Result<serde_json::Value> {
    let b64 = base64::engine::general_purpose::STANDARD;
    match req {
        RpcRequest::Certs { profile } => {
            let (chain, not_after) = store.certs(profile)?;
            Ok(serde_json::json!({
                "ok": true,
                "certs": [
                    b64.encode(&chain.leaf_der),
                    b64.encode(&chain.intermediate_der),
                ],
                "not_after": not_after,
            }))
        }
        RpcRequest::Sign {
            profile,
            payload_b64,
        } => {
            let payload = b64
                .decode(payload_b64.trim())
                .map_err(|e| IMessageError::Protocol(format!("invalid payload_b64: {e}")))?;
            if payload.len() > MAX_SIGN_PAYLOAD_BYTES {
                return Err(IMessageError::Protocol(format!(
                    "sign payload {} bytes exceeds limit {MAX_SIGN_PAYLOAD_BYTES}",
                    payload.len()
                )));
            }
            let sig = store.sign(profile, &payload)?;
            Ok(serde_json::json!({
                "ok": true,
                "signature": b64.encode(&sig),
            }))
        }
        RpcRequest::Status => {
            let st = store.status()?;
            Ok(serde_json::json!({
                "ok": true,
                "model": st.model,
                "chip_id": st.chip_id,
                "board_id": st.board_id,
                "aon_security": st.aon_security,
                "ids_ready": st.ids_ready,
                "apns_ready": st.apns_ready,
            }))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::aurora_baa::store::test_support::make_mock_store;
    use rand::RngCore as _;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn unix_socket_rpc_roundtrip_certs_sign_and_status() {
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!("aurora-baa-rpc-{}", hex::encode(suffix)));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("sock");

        let mints = Arc::new(AtomicUsize::new(0));
        let store = Arc::new(make_mock_store(
            dir.join("state"),
            Arc::clone(&mints),
            90 * 86_400,
        ));
        let listener = bind_socket(&sock_path, None).unwrap();

        let srv_store = Arc::clone(&store);
        std::thread::spawn(move || {
            let _ = serve_listener(listener, srv_store);
        });

        let client = AuroraBaaClient::new(sock_path.clone());
        assert!(client.is_available());

        let st0 = client.status().unwrap();
        assert_eq!(st0.chip_id, 0x8103);
        assert_eq!(st0.board_id, 0x24);
        assert!(!st0.ids_ready);
        assert!(!st0.apns_ready);

        // Fetch IDS certs via BaaSigner trait and via client method
        let chain = client.baa_cert_chain().unwrap();
        assert!(!chain.leaf_der.is_empty());
        assert!(!chain.intermediate_der.is_empty());

        let (apns_chain, na) = client.certs(BaaProfile::Apns).unwrap();
        assert!(!apns_chain.leaf_der.is_empty());
        assert!(na > 0);

        let sig = client
            .sign_ecdsa_sha256(BaaProfile::Apns, b"test-apns-payload")
            .unwrap();
        assert!(!sig.is_empty());

        let st1 = client.status().unwrap();
        assert!(st1.ids_ready);
        assert!(st1.apns_ready);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_socket_path_prefers_new_aliases_and_preserves_legacy() {
        let p = resolve_socket_path_with(
            |k| match k {
                "ENCLAVE_BAA_SOCK" => Some("/tmp/enclave.sock".into()),
                "AURORA_BAA_SOCKET" => Some("/tmp/aurora.sock".into()),
                _ => None,
            },
            |_| false,
        );
        assert_eq!(p, PathBuf::from("/tmp/enclave.sock"));

        let p = resolve_socket_path_with(
            |k| match k {
                "IMSG_BAA_SOCK" => Some("/tmp/imsg.sock".into()),
                "AURORA_BAA_SOCKET" => Some("/tmp/aurora.sock".into()),
                _ => None,
            },
            |_| false,
        );
        assert_eq!(p, PathBuf::from("/tmp/imsg.sock"));

        let p = resolve_socket_path_with(
            |k| (k == "AURORA_BAA_SOCKET").then(|| "/tmp/aurora-socket.sock".into()),
            |_| false,
        );
        assert_eq!(p, PathBuf::from("/tmp/aurora-socket.sock"));

        let p = resolve_socket_path_with(
            |k| (k == "AURORA_BAA_SOCK").then(|| "/tmp/aurora-sock.sock".into()),
            |_| false,
        );
        assert_eq!(p, PathBuf::from("/tmp/aurora-sock.sock"));

        let p = resolve_socket_path_with(|_| None, |_| false);
        assert_eq!(p, PathBuf::from(DEFAULT_SOCKET_PATH));

        let p = resolve_socket_path_with(
            |_| None,
            |path| path == Path::new(LEGACY_ALT_SOCKET_PATH),
        );
        assert_eq!(p, PathBuf::from(LEGACY_ALT_SOCKET_PATH));
    }
}
