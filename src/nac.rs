//! Network Access Credential (NAC / Absinthe) validation-data provider.
//!
//! Orchestrates Apple's `IMDAppleServices` / `AKAbsintheSigner` validation
//! handshake in pure Rust:
//! 1. `GET http://static.ess.apple.com/identity/validation/cert-1.0.plist`
//!    and verify the 2-cert RSA chain against the embedded Apple Root CA
//!    ([`crate::nac_direct::verify_cert_chain`]).
//! 2. Build the 338-byte `session-info-request` ([`crate::nac_direct::build_request`]).
//! 3. `POST https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/initializeValidation`
//!    pinned to Apple's Root CA with redirects disabled.
//! 4. Run [`crate::nac_direct::key_establishment`] on the 698-byte `session-info`.
//! 5. Assemble and sign either:
//!    - Version 5 validation data (517 bytes / 692 base64 chars) via
//!      [`crate::nac_sign_direct::mint`] for `id-register` and MME v1.
//!    - Version 7 validation data (597 bytes for 79-byte `X-MMe-Client-Info`)
//!      via [`crate::nac_sign_direct::mint_v7`] validated by
//!      [`crate::nac_v7::parse_validation_v7`] for MME v2.

use crate::error::{IMessageError, Result};
use crate::nac_direct::{
    build_request, key_establishment, verify_cert_chain, NacHardwareConfig, NacRequestSecrets,
};
use crate::nac_sign_direct::{mint, mint_v7};
use crate::nac_v7::parse_validation_v7;
use base64::Engine as _;
use rand::RngCore;
use std::io::Read;

/// Apple static endpoint serving the NAC validation certificate chain plist.
pub const NAC_CERT_URL: &str = "http://static.ess.apple.com/identity/validation/cert-1.0.plist";

/// Apple ESS endpoint exchanging a 338-byte request for a 698-byte `session-info`.
pub const NAC_INIT_VALIDATION_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/initializeValidation";

/// Maximum HTTP response size accepted for NAC cert and `initializeValidation`.
const MAX_NAC_HTTP_BYTES: usize = 1024 * 1024;

/// Pluggable provider of base64-encoded NAC validation data stamps.
pub trait NacProvider {
    /// Generate a base64-encoded version-5 NAC validation stamp (517 bytes).
    fn generate_validation_data(&mut self) -> Result<String>;

    /// Generate a base64-encoded version-7 NAC validation stamp binding the
    /// exact `X-MMe-Client-Info` string for MME v2 (`signin/v2/login`).
    fn generate_validation_data_v7(&mut self, _client_info: &str) -> Result<String> {
        Err(IMessageError::Nac(
            "NAC provider does not support v7 validation data".into(),
        ))
    }
}

/// Pure-Rust NAC provider backed by [`crate::nac_direct`],
/// [`crate::nac_sign_direct`], and [`crate::nac_v7`].
pub struct PureRustNacProvider {
    agent: ureq::Agent,
    cert_url: String,
    init_url: String,
    cached_cert: Option<Vec<u8>>,
    hardware: Option<NacHardwareConfig>,
}

impl PureRustNacProvider {
    /// Create a provider targeting Apple's production ESS endpoints with TLS
    /// pinned to the embedded Apple Root CA and redirects disabled.
    pub fn new() -> Self {
        Self {
            agent: crate::tls::apple_root_only_agent(),
            cert_url: NAC_CERT_URL.to_string(),
            init_url: NAC_INIT_VALIDATION_URL.to_string(),
            cached_cert: None,
            hardware: None,
        }
    }

    /// Supply explicit [`NacHardwareConfig`] properties instead of the default
    /// development fixture properties.
    pub fn with_hardware(mut self, hardware: NacHardwareConfig) -> Self {
        self.hardware = Some(hardware);
        self
    }

    /// Supply explicit [`crate::nacclean::DeviceProperties`] and OS build.
    pub fn with_device_properties(
        mut self,
        device: &crate::nacclean::DeviceProperties,
        os_build: &[u8],
    ) -> Result<Self> {
        self.hardware = Some(NacHardwareConfig::from_device(device, os_build)?);
        Ok(self)
    }

    /// Pre-populate the verified validation certificate blob (skips fetching
    /// `cert-1.0.plist` over plaintext HTTP).
    pub fn with_cert_blob(mut self, cert_blob: Vec<u8>) -> Result<Self> {
        verify_cert_chain(&cert_blob)?;
        self.cached_cert = Some(cert_blob);
        Ok(self)
    }

    /// Fetch (and cache) the validation certificate chain from `cert-1.0.plist`,
    /// verifying its X.509 signature path against Apple's Root CA.
    pub fn fetch_validation_cert(&mut self) -> Result<&[u8]> {
        if self.cached_cert.is_none() {
            let resp = self
                .agent
                .get(&self.cert_url)
                .set("User-Agent", "com.apple.identityservicesd/1.0")
                .call()
                .map_err(|e| {
                    IMessageError::Nac(format!("GET {} failed: {e}", self.cert_url))
                })?;
            let bytes = read_bounded(resp, MAX_NAC_HTTP_BYTES)?;
            let val: plist::Value = plist::from_bytes(&bytes)
                .map_err(|e| IMessageError::Nac(format!("parse cert-1.0.plist: {e}")))?;
            let cert = val
                .as_dictionary()
                .and_then(|d| d.get("cert"))
                .and_then(|v| v.as_data())
                .ok_or_else(|| {
                    IMessageError::Nac("cert-1.0.plist missing 'cert' data entry".into())
                })?
                .to_vec();
            verify_cert_chain(&cert)?;
            self.cached_cert = Some(cert);
        }
        Ok(self.cached_cert.as_deref().expect("cached cert present"))
    }

    fn resolve_hardware_signing_material(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (session, mut pad) = match &self.hardware {
            Some(hw) => hw.signing_material()?,
            None => {
                let props = crate::nacclean::golden_device_properties();
                let (_, _, build) = crate::ids::device_hw_ver_build();
                let hw = NacHardwareConfig::from_device(&props, build.as_bytes())?;
                hw.signing_material()?
            }
        };
        rand::rngs::OsRng.fill_bytes(&mut pad);
        Ok((session, pad))
    }

    fn exchange_session_info(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "session-info-request".to_string(),
            plist::Value::Data(request.to_vec()),
        );
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &plist::Value::Dictionary(dict))
            .map_err(|e| IMessageError::Nac(format!("encode initializeValidation plist: {e}")))?;

        let resp = self
            .agent
            .post(&self.init_url)
            .set("Content-Type", "application/x-apple-plist")
            .set("User-Agent", "com.apple.identityservicesd/1.0")
            .send_bytes(&body)
            .map_err(|e| {
                IMessageError::Nac(format!("POST {} failed: {e}", self.init_url))
            })?;
        let resp_bytes = read_bounded(resp, MAX_NAC_HTTP_BYTES)?;
        let val: plist::Value = plist::from_bytes(&resp_bytes)
            .map_err(|e| IMessageError::Nac(format!("parse initializeValidation response: {e}")))?;
        let resp_dict = val.as_dictionary().ok_or_else(|| {
            IMessageError::Nac("initializeValidation response is not a plist dict".into())
        })?;
        if let Some(status) = resp_dict.get("status").and_then(|v| v.as_signed_integer()) {
            if status != 0 {
                return Err(IMessageError::Nac(format!(
                    "initializeValidation rejected with status={status}"
                )));
            }
        }
        resp_dict
            .get("session-info")
            .and_then(|v| v.as_data())
            .map(|b| b.to_vec())
            .ok_or_else(|| {
                IMessageError::Nac("initializeValidation response missing 'session-info'".into())
            })
    }

    /// Mint raw 517-byte v5 validation data from an already-fetched `session-info`
    /// and the [`NacRequestSecrets`] used to request it.
    pub fn mint_v5_from_session(
        &self,
        session_info: &[u8],
        secrets: &NacRequestSecrets,
    ) -> Result<[u8; 517]> {
        let established = key_establishment(session_info, &secrets.inner_key)?;
        let (body576, cert79, _) = split_established(&established)?;
        let (session, pad) = self.resolve_hardware_signing_material()?;
        let mut rand16 = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut rand16);
        mint(cert79, &session, &pad, &rand16, body576)
    }

    /// Mint raw v7 validation data (597 bytes for 79-byte `client_info`) from
    /// an already-fetched `session-info` and [`NacRequestSecrets`].
    pub fn mint_v7_from_session(
        &self,
        session_info: &[u8],
        secrets: &NacRequestSecrets,
        client_info: &str,
    ) -> Result<Vec<u8>> {
        let established = key_establishment(session_info, &secrets.inner_key)?;
        let (body576, _, attestation78) = split_established(&established)?;
        let (session, pad) = self.resolve_hardware_signing_material()?;
        let mut rand16 = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut rand16);
        let vd = mint_v7(
            attestation78,
            client_info.as_bytes(),
            &session,
            &pad,
            &rand16,
            body576,
        )?;
        // Structural self-check against the strict v7 container parser.
        parse_validation_v7(&vd)?;
        Ok(vd)
    }
}

impl Default for PureRustNacProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl NacProvider for PureRustNacProvider {
    fn generate_validation_data(&mut self) -> Result<String> {
        let cert_blob = self.fetch_validation_cert()?.to_vec();
        let secrets = NacRequestSecrets::random();
        let request = build_request(&cert_blob, &secrets)?;
        let session_info = self.exchange_session_info(&request)?;
        let vd = self.mint_v5_from_session(&session_info, &secrets)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(vd))
    }

    fn generate_validation_data_v7(&mut self, client_info: &str) -> Result<String> {
        let cert_blob = self.fetch_validation_cert()?.to_vec();
        let secrets = NacRequestSecrets::random();
        let request = build_request(&cert_blob, &secrets)?;
        let session_info = self.exchange_session_info(&request)?;
        let vd = self.mint_v7_from_session(&session_info, &secrets, client_info)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(vd))
    }
}

/// Extract `(body576, cert79, attestation78)` from a decrypted
/// [`crate::nac_direct::NacEstablished`] session payload and trailing bytes.
fn split_established(
    established: &crate::nac_direct::NacEstablished,
) -> Result<(&[u8], &[u8; 79], &[u8])> {
    if established.payload.len() < 578 {
        return Err(IMessageError::Nac(format!(
            "established payload too short: {} bytes (need >= 578)",
            established.payload.len()
        )));
    }
    if established.trailing.len() < 79 {
        return Err(IMessageError::Nac(format!(
            "established session-info tail too short: {} bytes (need >= 79)",
            established.trailing.len()
        )));
    }
    let body576 = &established.payload[2..578];
    let cert79: &[u8; 79] = established.trailing[..79]
        .try_into()
        .expect("79-byte server cert/attestation tail");
    let attestation78 = &established.trailing[1..79];
    Ok((body576, cert79, attestation78))
}

/// External subprocess NAC provider (for delegating to a native macOS
/// `IMDAppleServices` / `AKAbsintheSigner` helper).
#[derive(Debug, Clone)]
pub struct SubprocessNacProvider {
    program: String,
    args: Vec<String>,
}

impl SubprocessNacProvider {
    /// Construct a subprocess NAC provider from program and arguments.
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
        }
    }

    /// Construct a subprocess NAC provider from a whitespace-delimited command line.
    pub fn from_command_line(cmdline: &str) -> Result<Self> {
        let mut parts = cmdline.split_whitespace();
        let program = parts
            .next()
            .ok_or_else(|| IMessageError::Nac("empty NAC helper command line".into()))?
            .to_string();
        let args = parts.map(str::to_string).collect();
        Ok(Self { program, args })
    }

    fn run_helper(&self, extra_args: &[&str]) -> Result<String> {
        let output = std::process::Command::new(&self.program)
            .args(&self.args)
            .args(extra_args)
            .output()
            .map_err(|e| {
                IMessageError::Nac(format!("spawn NAC helper {}: {e}", self.program))
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(IMessageError::Nac(format!(
                "NAC helper exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        let b64 = String::from_utf8(output.stdout)
            .map_err(|e| IMessageError::Nac(format!("NAC helper output not UTF-8: {e}")))?
            .trim()
            .to_string();
        if b64.is_empty() {
            return Err(IMessageError::Nac("NAC helper returned empty output".into()));
        }
        base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| IMessageError::Nac(format!("NAC helper returned invalid base64: {e}")))?;
        Ok(b64)
    }
}

impl NacProvider for SubprocessNacProvider {
    fn generate_validation_data(&mut self) -> Result<String> {
        self.run_helper(&[])
    }

    fn generate_validation_data_v7(&mut self, client_info: &str) -> Result<String> {
        let b64 = self.run_helper(&["--v7", client_info])?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| IMessageError::Nac(format!("decode v7 NAC base64: {e}")))?;
        parse_validation_v7(&raw)?;
        Ok(b64)
    }
}

fn read_bounded(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    resp.into_reader()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|e| IMessageError::Nac(format!("read HTTP body: {e}")))?;
    if out.len() > max_bytes {
        return Err(IMessageError::Nac(format!(
            "HTTP response exceeded {max_bytes}-byte limit"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_hardware() -> NacHardwareConfig {
        NacHardwareConfig {
            product_name: b"Mac16,9".to_vec(),
            mac_address: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            platform_serial: b"C02TEST12345".to_vec(),
            platform_uuid: b"11111111-2222-4333-8444-555555555555".to_vec(),
            root_disk_uuid: b"AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE".to_vec(),
            board_id: b"Mac-TESTBOARD01".to_vec(),
            os_build: b"25F84".to_vec(),
            rom: vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            mlb: b"C02123456789ABCDE".to_vec(),
            serial_enc: vec![1, 2, 3, 4],
            platform_uuid_enc: vec![5, 6, 7, 8],
            root_disk_uuid_enc: vec![9, 10, 11, 12],
            rom_enc: vec![13, 14, 15, 16],
            mlb_enc: vec![17, 18, 19, 20],
        }
    }

    #[test]
    fn split_established_and_mint_v5_and_v7_offline() {
        let mut payload = vec![0u8; 592];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let mut trailing = vec![0x01u8];
        trailing.extend(0x10..0x24); // 20-byte attestation id
        trailing.extend_from_slice(&54u32.to_be_bytes());
        trailing.extend((0..54).map(|i| (0x40 + i % 64) as u8));
        trailing.extend_from_slice(&[0x57, 0x00, 0x4c, 0x00, 0x38, 0x00]);
        assert_eq!(trailing.len(), 85);

        let est = crate::nac_direct::NacEstablished { payload, trailing };
        let (body576, cert79, att78) = split_established(&est).unwrap();
        assert_eq!(body576.len(), 576);
        assert_eq!(cert79.len(), 79);
        assert_eq!(att78.len(), 78);

        let hw = test_hardware();
        let (session, pad) = hw.signing_material().unwrap();
        let rand16 = [0x33u8; 16];

        let vd5 = mint(cert79, &session, &pad, &rand16, body576).unwrap();
        assert_eq!(vd5.len(), 517);
        assert_eq!(vd5[0], 0x02);

        let client_info =
            "<Mac16,9> <macOS;26.5.2;25F84> <com.apple.AOSKit/282 (com.apple.accountsd/113)>";
        let vd7 = mint_v7(
            att78,
            client_info.as_bytes(),
            &session,
            &pad,
            &rand16,
            body576,
        )
        .unwrap();
        assert_eq!(vd7.len(), 597);
        let parsed = parse_validation_v7(&vd7).unwrap();
        assert_eq!(parsed.client_info, client_info);
        assert_eq!(parsed.random, &rand16);
        assert_eq!(parsed.attestation.identifier, &att78[..20]);
        assert_eq!(parsed.attestation.signature, &att78[24..]);
    }

    #[test]
    fn subprocess_provider_rejects_empty_command() {
        assert!(SubprocessNacProvider::from_command_line("   ").is_err());
        let p = SubprocessNacProvider::from_command_line("/usr/bin/true --flag").unwrap();
        assert_eq!(p.program, "/usr/bin/true");
        assert_eq!(p.args, vec!["--flag"]);
    }
}
