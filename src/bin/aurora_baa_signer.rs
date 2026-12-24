//! `aurora-baa-signer`: local Apple Silicon Linux hardware SEP BAA daemon & CLI.
//!
//! Usage:
//!   aurora-baa-signer daemon [--socket PATH] [--state-dir DIR] [--group GROUP]
//!   aurora-baa-signer [--profile ids|apns] [--socket PATH] certs
//!   aurora-baa-signer [--profile ids|apns] [--socket PATH] sign <payload_b64>
//!   aurora-baa-signer [--profile ids|apns] [--socket PATH] self-test
//!   aurora-baa-signer [--socket PATH] status

use base64::Engine as _;
use imsg::aurora_baa::humbug::{extract_x509_p256_pubkey, BaaProfile};
use imsg::aurora_baa::rpc::{resolve_socket_path, AuroraBaaClient, DaemonStatus};
use imsg::aurora_baa::store::{BaaStore, DEFAULT_STATE_DIR};
use imsg::error::{IMessageError, Result};
use imsg::ids::BaaCertChain;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use std::path::{Path, PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");

enum SignerSource {
    Socket(AuroraBaaClient),
    Direct(BaaStore),
}

impl SignerSource {
    fn open(socket_path: PathBuf, state_dir: PathBuf) -> Result<Self> {
        let client = AuroraBaaClient::new(socket_path.clone());
        if client.is_available() {
            return Ok(Self::Socket(client));
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(sep) = imsg::aurora_baa::sep::SepKeyDevice::open() {
                return Ok(Self::Direct(BaaStore::new(state_dir, Box::new(sep))));
            }
        }
        let _ = state_dir;
        Err(IMessageError::Ids(format!(
            "aurora-baa-signer socket {} is not available and /dev/sep-key could not be opened directly; start aurora-baa-signer.service or run as root",
            socket_path.display()
        )))
    }

    fn certs(&self, profile: BaaProfile) -> Result<(BaaCertChain, u64)> {
        match self {
            Self::Socket(c) => c.certs(profile),
            Self::Direct(s) => s.certs(profile),
        }
    }

    fn sign(&self, profile: BaaProfile, payload: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Socket(c) => c.sign_ecdsa_sha256(profile, payload),
            Self::Direct(s) => s.sign(profile, payload),
        }
    }

    fn status(&self) -> Result<DaemonStatus> {
        match self {
            Self::Socket(c) => c.status(),
            Self::Direct(s) => {
                let st = s.status()?;
                Ok(DaemonStatus {
                    model: st.model,
                    chip_id: st.chip_id,
                    board_id: st.board_id,
                    aon_security: st.aon_security,
                    ids_ready: st.ids_ready,
                    apns_ready: st.apns_ready,
                })
            }
        }
    }
}

struct ParsedArgs {
    command: String,
    positional: Vec<String>,
    profile: BaaProfile,
    socket: PathBuf,
    state_dir: PathBuf,
    group: Option<String>,
}

fn parse_args(args: &[String]) -> Result<ParsedArgs> {
    let mut profile = BaaProfile::Ids;
    let mut socket = resolve_socket_path();
    let mut state_dir = PathBuf::from(DEFAULT_STATE_DIR);
    let mut group: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--profile" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| IMessageError::Protocol("--profile requires a value".into()))?;
                profile = BaaProfile::parse(v)?;
            }
            "--socket" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| IMessageError::Protocol("--socket requires a path".into()))?;
                socket = PathBuf::from(v);
            }
            "--state-dir" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| IMessageError::Protocol("--state-dir requires a path".into()))?;
                state_dir = PathBuf::from(v);
            }
            "--group" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| IMessageError::Protocol("--group requires a group name".into()))?;
                group = Some(v.clone());
            }
            "-h" | "--help" | "help" => {
                return Ok(ParsedArgs {
                    command: "help".into(),
                    positional: Vec::new(),
                    profile,
                    socket,
                    state_dir,
                    group,
                });
            }
            "-V" | "--version" => {
                return Ok(ParsedArgs {
                    command: "version".into(),
                    positional: Vec::new(),
                    profile,
                    socket,
                    state_dir,
                    group,
                });
            }
            other if other.starts_with("--") => {
                return Err(IMessageError::Protocol(format!("unknown flag '{other}'")));
            }
            other => positionals.push(other.to_owned()),
        }
        i += 1;
    }

    let command = positionals
        .first()
        .cloned()
        .unwrap_or_else(|| "help".to_owned());
    let positional = if positionals.len() > 1 {
        positionals[1..].to_vec()
    } else {
        Vec::new()
    };

    Ok(ParsedArgs {
        command,
        positional,
        profile,
        socket,
        state_dir,
        group,
    })
}

fn print_help() {
    eprintln!("aurora-baa-signer {VERSION} - Apple Silicon Linux hardware SEP BAA signer");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  aurora-baa-signer daemon [--socket PATH] [--state-dir DIR] [--group GROUP]");
    eprintln!("  aurora-baa-signer [--profile ids|apns] [--socket PATH] certs");
    eprintln!("  aurora-baa-signer [--profile ids|apns] [--socket PATH] sign <payload_b64>");
    eprintln!("  aurora-baa-signer [--profile ids|apns] [--socket PATH] self-test");
    eprintln!("  aurora-baa-signer [--socket PATH] status");
}

fn cmd_certs(src: &SignerSource, profile: BaaProfile) -> Result<()> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let (chain, not_after) = src.certs(profile)?;
    let leaf_b64 = b64.encode(&chain.leaf_der);
    let interm_b64 = b64.encode(&chain.intermediate_der);
    let out = serde_json::json!({
        "certs": [&leaf_b64, &interm_b64],
        "leaf_der_b64": leaf_b64,
        "intermediate_der_b64": interm_b64,
        "not_after": not_after,
    });
    println!("{out}");
    Ok(())
}

fn cmd_sign(src: &SignerSource, profile: BaaProfile, payload_b64: &str) -> Result<()> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let payload = b64
        .decode(payload_b64.trim())
        .map_err(|e| IMessageError::Protocol(format!("decode payload_b64: {e}")))?;
    let sig = src.sign(profile, &payload)?;
    let sig_b64 = b64.encode(&sig);
    let out = serde_json::json!({
        "signature": &sig_b64,
        "sig_der_b64": sig_b64,
    });
    println!("{out}");
    Ok(())
}

fn cmd_self_test(src: &SignerSource, profile: BaaProfile) -> Result<()> {
    let (chain, _not_after) = src.certs(profile)?;
    let leaf_pub = extract_x509_p256_pubkey(&chain.leaf_der)?;
    let payload = b"aurora-baa-signer-self-test";
    let sig = src.sign(profile, payload)?;

    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &leaf_pub)
        .verify(payload, &sig)
        .map_err(|_| {
            IMessageError::Crypto(
                "SEP ECDSA-P256-SHA256 self-test signature failed verification against leaf certificate"
                    .into(),
            )
        })?;

    let out = serde_json::json!({
        "leaf_bytes": chain.leaf_der.len(),
        "intermediate_bytes": chain.intermediate_der.len(),
        "sig_bytes": sig.len(),
        "verified": true,
    });
    println!("{out}");
    Ok(())
}

fn cmd_status(src: &SignerSource) -> Result<()> {
    let st = src.status()?;
    let out = serde_json::json!({
        "ok": true,
        "model": st.model,
        "chip_id": st.chip_id,
        "board_id": st.board_id,
        "aon_security": st.aon_security,
        "ids_ready": st.ids_ready,
        "apns_ready": st.apns_ready,
    });
    println!("{out}");
    Ok(())
}

#[cfg(target_os = "linux")]
fn cmd_daemon(socket: &Path, state_dir: &Path, group: Option<&str>) -> Result<()> {
    use imsg::aurora_baa::rpc::{bind_socket, serve_listener};
    use imsg::aurora_baa::sep::SepKeyDevice;
    use std::sync::Arc;

    let sep = SepKeyDevice::open()?;
    let info = sep.info()?;
    let store = Arc::new(BaaStore::new(state_dir.to_path_buf(), Box::new(sep)));
    let listener = bind_socket(socket, group)?;
    eprintln!(
        "aurora-baa-signer {VERSION}: listening on {} (state_dir={}, sep-key v{}, features=0x{:x})",
        socket.display(),
        state_dir.display(),
        info.version,
        info.features
    );
    serve_listener(listener, store)
}

#[cfg(not(target_os = "linux"))]
fn cmd_daemon(_socket: &Path, _state_dir: &Path, _group: Option<&str>) -> Result<()> {
    Err(IMessageError::Crypto(
        "aurora-baa-signer daemon requires Apple Silicon Linux with /dev/sep-key".into(),
    ))
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let parsed = parse_args(&args)?;
    match parsed.command.as_str() {
        "help" => {
            print_help();
            Ok(())
        }
        "version" => {
            println!("aurora-baa-signer {VERSION}");
            Ok(())
        }
        "daemon" => cmd_daemon(&parsed.socket, &parsed.state_dir, parsed.group.as_deref()),
        "certs" => {
            let src = SignerSource::open(parsed.socket, parsed.state_dir)?;
            cmd_certs(&src, parsed.profile)
        }
        "sign" => {
            let payload_b64 = parsed.positional.first().ok_or_else(|| {
                IMessageError::Protocol("usage: aurora-baa-signer sign <payload_b64>".into())
            })?;
            let src = SignerSource::open(parsed.socket, parsed.state_dir)?;
            cmd_sign(&src, parsed.profile, payload_b64)
        }
        "self-test" => {
            let src = SignerSource::open(parsed.socket, parsed.state_dir)?;
            cmd_self_test(&src, parsed.profile)
        }
        "status" => {
            let src = SignerSource::open(parsed.socket, parsed.state_dir)?;
            cmd_status(&src)
        }
        other => Err(IMessageError::Protocol(format!(
            "unknown subcommand '{other}' (run with --help)"
        ))),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_vec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_args_supports_flags_before_and_after_subcommand() {
        let p1 = parse_args(&to_vec(&[
            "aurora-baa-signer",
            "--profile",
            "apns",
            "--socket",
            "/tmp/test.sock",
            "certs",
        ]))
        .unwrap();
        assert_eq!(p1.command, "certs");
        assert_eq!(p1.profile, BaaProfile::Apns);
        assert_eq!(p1.socket, PathBuf::from("/tmp/test.sock"));

        let p2 = parse_args(&to_vec(&[
            "aurora-baa-signer",
            "sign",
            "AQID",
            "--profile",
            "ids",
        ]))
        .unwrap();
        assert_eq!(p2.command, "sign");
        assert_eq!(p2.positional, vec!["AQID"]);
        assert_eq!(p2.profile, BaaProfile::Ids);

        let p3 = parse_args(&to_vec(&[
            "aurora-baa-signer",
            "daemon",
            "--group",
            "wheel",
            "--state-dir",
            "/var/lib/custom",
        ]))
        .unwrap();
        assert_eq!(p3.command, "daemon");
        assert_eq!(p3.group.as_deref(), Some("wheel"));
        assert_eq!(p3.state_dir, PathBuf::from("/var/lib/custom"));
    }
}
