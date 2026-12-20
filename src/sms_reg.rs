//! Phone Number (`tel:`) Silent-SMS Registration Codec & State Machine
//! (`src/sms_reg.rs`).
//!
//! # Purpose
//!
//! Implements Apple's silent-SMS phone-number verification protocol
//! (`REG-REQ` / `REG-RESP`, `IDSPhoneNumberCredential`, `ids-sms-registration`)
//! behind a pluggable [`SmsGateway`] trait.
//!
//! # Hardware Boundary
//!
//! Live `tel:` registration requires a real cellular SIM card and baseband/modem
//! (or carrier SMS gateway bridge) able to send an outbound SMS to Apple's
//! carrier-specific short code and receive Apple's silent `REG-RESP` SMS back.
//! This module provides the complete pure-Rust wire codec, nonce correlation,
//! and credential assembly so any caller with a modem/SIM adapter can plug into
//! [`SmsGateway`].

use crate::error::{IMessageError, Result};
use rand::RngCore;
use std::time::Duration;

/// Pluggable cellular SMS transport (real SIM/modem or test mock).
pub trait SmsGateway {
    /// Send a silent verification SMS (`REG-REQ?...`) to Apple's gateway short code.
    fn send_sms(&mut self, destination_number: &str, body: &str) -> Result<()>;
    /// Wait up to `timeout` for the next incoming SMS (`REG-RESP?...`).
    fn recv_sms(&mut self, timeout: Duration) -> Result<Option<String>>;
}

/// Outbound silent-SMS registration request (`REG-REQ?v=3;t=...;r=...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegReqMessage {
    /// Protocol version (Apple uses `3`).
    pub version: u32,
    /// Raw 32-byte APNs push token.
    pub push_token: Vec<u8>,
    /// Random correlation nonce (8-16 bytes) echoed in `REG-RESP`.
    pub reg_nonce: Vec<u8>,
    /// Optional carrier MCC/MNC hint.
    pub plmn: Option<String>,
}

impl RegReqMessage {
    /// Generate a fresh `REG-REQ` v3 message with a random 8-byte nonce.
    pub fn new(push_token: Vec<u8>, plmn: Option<String>) -> Self {
        let mut nonce = vec![0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Self {
            version: 3,
            push_token,
            reg_nonce: nonce,
            plmn,
        }
    }

    /// Format as Apple's exact `REG-REQ?v=3;t=<HEX>;r=<HEX>` SMS body.
    pub fn format_sms(&self) -> String {
        let mut s = format!(
            "REG-REQ?v={};t={};r={}",
            self.version,
            hex::encode_upper(&self.push_token),
            hex::encode_upper(&self.reg_nonce),
        );
        if let Some(plmn) = &self.plmn {
            s.push_str(";p=");
            s.push_str(plmn);
        }
        s
    }

    /// Parse a `REG-REQ?...` SMS string back into its fields.
    pub fn parse_sms(body: &str) -> Result<Self> {
        let rest = body
            .trim()
            .strip_prefix("REG-REQ?")
            .ok_or_else(|| IMessageError::Protocol("SMS does not start with REG-REQ?".into()))?;
        let mut version = None;
        let mut token = None;
        let mut nonce = None;
        let mut plmn = None;
        for part in rest.split(';') {
            let Some((k, v)) = part.split_once('=') else { continue };
            match k.trim() {
                "v" => version = v.trim().parse::<u32>().ok(),
                "t" => {
                    token = Some(
                        hex::decode(v.trim())
                            .map_err(|e| IMessageError::Protocol(format!("REG-REQ t hex: {e}")))?,
                    );
                }
                "r" => {
                    nonce = Some(
                        hex::decode(v.trim())
                            .map_err(|e| IMessageError::Protocol(format!("REG-REQ r hex: {e}")))?,
                    );
                }
                "p" => plmn = Some(v.trim().to_owned()),
                _ => {}
            }
        }
        Ok(Self {
            version: version.ok_or_else(|| IMessageError::Protocol("REG-REQ missing v".into()))?,
            push_token: token.ok_or_else(|| IMessageError::Protocol("REG-REQ missing t".into()))?,
            reg_nonce: nonce.ok_or_else(|| IMessageError::Protocol("REG-REQ missing r".into()))?,
            plmn,
        })
    }
}

/// Inbound silent-SMS registration response (`REG-RESP?v=3;r=...;n=...;s=...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegRespMessage {
    pub version: u32,
    /// Echoed correlation nonce (`r`).
    pub reg_nonce: Vec<u8>,
    /// Verified E.164 phone number (`n`, e.g. `+14085551234`).
    pub phone_number: String,
    /// Apple SMS gateway signature / token (`s`).
    pub signature: Vec<u8>,
    /// Optional status code (`e`, 0 = OK).
    pub status: Option<i32>,
}

impl RegRespMessage {
    /// Format as a `REG-RESP?v=3;r=<HEX>;n=<E164>;s=<HEX>` SMS body.
    pub fn format_sms(&self) -> String {
        let mut out = format!(
            "REG-RESP?v={};r={};n={};s={}",
            self.version,
            hex::encode_upper(&self.reg_nonce),
            self.phone_number,
            hex::encode_upper(&self.signature),
        );
        if let Some(st) = self.status {
            out.push_str(&format!(";e={st}"));
        }
        out
    }

    /// Parse an incoming `REG-RESP?...` SMS body.
    pub fn parse_sms(body: &str) -> Result<Self> {
        let rest = body
            .trim()
            .strip_prefix("REG-RESP?")
            .ok_or_else(|| IMessageError::Protocol("SMS does not start with REG-RESP?".into()))?;
        let mut version = None;
        let mut nonce = None;
        let mut number = None;
        let mut sig = None;
        let mut status = None;
        for part in rest.split(';') {
            let Some((k, v)) = part.split_once('=') else { continue };
            match k.trim() {
                "v" => version = v.trim().parse::<u32>().ok(),
                "r" => {
                    nonce = Some(
                        hex::decode(v.trim())
                            .map_err(|e| IMessageError::Protocol(format!("REG-RESP r hex: {e}")))?,
                    );
                }
                "n" => number = Some(v.trim().to_owned()),
                "s" => {
                    let raw = v.trim();
                    sig = Some(
                        hex::decode(raw)
                            .or_else(|_| {
                                base64::Engine::decode(
                                    &base64::engine::general_purpose::STANDARD,
                                    raw,
                                )
                            })
                            .map_err(|e| IMessageError::Protocol(format!("REG-RESP s: {e}")))?,
                    );
                }
                "e" => status = v.trim().parse::<i32>().ok(),
                _ => {}
            }
        }
        Ok(Self {
            version: version.ok_or_else(|| IMessageError::Protocol("REG-RESP missing v".into()))?,
            reg_nonce: nonce.ok_or_else(|| IMessageError::Protocol("REG-RESP missing r".into()))?,
            phone_number: number
                .ok_or_else(|| IMessageError::Protocol("REG-RESP missing n".into()))?,
            signature: sig.ok_or_else(|| IMessageError::Protocol("REG-RESP missing s".into()))?,
            status,
        })
    }

    /// Normalized `tel:+...` IDS URI.
    pub fn tel_uri(&self) -> String {
        if self.phone_number.starts_with("tel:") {
            self.phone_number.clone()
        } else if self.phone_number.starts_with('+') {
            format!("tel:{}", self.phone_number)
        } else {
            format!("tel:+{}", self.phone_number)
        }
    }
}

/// Verified phone-number credential matching Apple's `IDSPhoneNumberCredential`
/// (`telURI`, `credential`, `credentialType`) ready for IDS `id-register`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneNumberCredential {
    pub tel_uri: String,
    /// Gateway signature bytes from `REG-RESP` (`s`).
    pub credential: Vec<u8>,
    /// Credential type (`0` = SMS gateway signature).
    pub credential_type: u32,
}

impl PhoneNumberCredential {
    /// Build the IDS `authentication-data` plist dict for phone-number registration.
    pub fn to_ids_auth_dict(&self) -> plist::Dictionary {
        let mut d = plist::Dictionary::new();
        d.insert("phone-number".into(), plist::Value::String(self.tel_uri.clone()));
        d.insert("sig".into(), plist::Value::Data(self.credential.clone()));
        d.insert(
            "credential-type".into(),
            plist::Value::Integer((self.credential_type as u64).into()),
        );
        d
    }
}

/// Execute the full silent-SMS phone-number challenge-response registration flow
/// against a pluggable [`SmsGateway`].
pub fn run_sms_registration(
    gateway: &mut dyn SmsGateway,
    gateway_short_code: &str,
    push_token: Vec<u8>,
    plmn: Option<String>,
    timeout: Duration,
) -> Result<PhoneNumberCredential> {
    let req = RegReqMessage::new(push_token, plmn);
    gateway.send_sms(gateway_short_code, &req.format_sms())?;

    let deadline = std::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            return Err(IMessageError::Network(
                "timed out waiting for Apple REG-RESP silent SMS".into(),
            ));
        }
        let Some(sms) = gateway.recv_sms(rem)? else {
            return Err(IMessageError::Network(
                "no REG-RESP silent SMS received before timeout".into(),
            ));
        };
        if !sms.trim_start().starts_with("REG-RESP?") {
            continue;
        }
        let resp = RegRespMessage::parse_sms(&sms)?;
        if let Some(st) = resp.status {
            if st != 0 {
                return Err(IMessageError::Ids(format!(
                    "Apple REG-RESP rejected with status {st}"
                )));
            }
        }
        if !crate::messages::ct_eq(&resp.reg_nonce, &req.reg_nonce) {
            return Err(IMessageError::Protocol(
                "REG-RESP nonce does not match REG-REQ".into(),
            ));
        }
        return Ok(PhoneNumberCredential {
            tel_uri: resp.tel_uri(),
            credential: resp.signature,
            credential_type: 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSimGateway {
        sent: Vec<(String, String)>,
        reply_number: String,
        reply_sig: Vec<u8>,
        corrupt_nonce: bool,
    }

    impl SmsGateway for MockSimGateway {
        fn send_sms(&mut self, dest: &str, body: &str) -> Result<()> {
            self.sent.push((dest.to_owned(), body.to_owned()));
            Ok(())
        }

        fn recv_sms(&mut self, _timeout: Duration) -> Result<Option<String>> {
            let (_, body) = self.sent.last().unwrap();
            let req = RegReqMessage::parse_sms(body)?;
            let mut nonce = req.reg_nonce;
            if self.corrupt_nonce {
                nonce[0] ^= 0xff;
            }
            let resp = RegRespMessage {
                version: 3,
                reg_nonce: nonce,
                phone_number: self.reply_number.clone(),
                signature: self.reply_sig.clone(),
                status: Some(0),
            };
            Ok(Some(resp.format_sms()))
        }
    }

    #[test]
    fn sms_reg_req_resp_and_state_machine_roundtrip() {
        let token = vec![0xAB; 32];
        let mut gw = MockSimGateway {
            sent: Vec::new(),
            reply_number: "+14085550199".into(),
            reply_sig: vec![0xDE, 0xAD, 0xBE, 0xEF],
            corrupt_nonce: false,
        };
        let cred = run_sms_registration(
            &mut gw,
            "447786205094",
            token.clone(),
            Some("310410".into()),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(cred.tel_uri, "tel:+14085550199");
        assert_eq!(cred.credential, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let dict = cred.to_ids_auth_dict();
        assert_eq!(
            dict.get("phone-number").and_then(plist::Value::as_string),
            Some("tel:+14085550199")
        );

        // Mismatched nonce must be rejected.
        let mut bad_gw = MockSimGateway {
            sent: Vec::new(),
            reply_number: "+14085550199".into(),
            reply_sig: vec![1, 2, 3],
            corrupt_nonce: true,
        };
        assert!(run_sms_registration(
            &mut bad_gw,
            "447786205094",
            token,
            None,
            Duration::from_secs(5),
        )
        .is_err());
    }
}
