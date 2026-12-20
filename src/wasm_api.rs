//! wasm-bindgen API for the direct ClearADI path (feature `adi-wasm`).
//!
//! The worker JS owns all HTTP (url bag, start/finishMachineProvisioning,
//! anisette headers); this module owns only the crypto execution:
//!
//!   let s = AdiSession::new(time_secs);
//!   let cpim = s.provisioning_start(spim);        // POST cpim to Apple
//!   let packed = s.provisioning_end(0, ptm, tk);  // persist packed state
//!   let o = OtpSession::new(packed, time_secs);
//!   let (otp, mid) = o.otp_request();             // anisette headers
//!
//! Sessions are transient: nothing is written anywhere; state lives only in
//! the wasm instance's linear memory between calls.
//!
//! # Apple original
//!
//! Direct reimplementation of `libCoreADI`'s provisioning and OTP crypto
//! (`adi_provision_direct` / `adi_otp_direct`). Pure Rust with no native Apple
//! library dependency. Randomness comes from the platform CSPRNG (`getrandom`).
//!
//! # Protocol facts
//!
//! - spim/cpim and ptm/tk are the opaque blobs of Apple's
//!   start/finishMachineProvisioning round trip; the packed state from
//!   provisioning_end is `meta_len u16 LE || metadata || client_secret(32)
//!   || mid(60)`; otp/mid become the X-Apple-I-MD / X-Apple-I-MD-M
//!   anisette headers.
//! - time_secs must track real time within Apple's tolerance.
//!
//! # Validation
//!
//! The native side of the same code is covered by the `adi_otp_direct` /
//! `adi_provision_direct` fixtures (live Apple provisioning vectors).

use wasm_bindgen::prelude::*;

use crate::adi_provision_direct::{
    self, CpimRandom, ProvisionedData,
};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn log(s: &str);
}

/// Stateful ADI provisioning session; one per provisioning run.
#[wasm_bindgen]
pub struct AdiSession {
    ctx: Vec<u8>,
    random: CpimRandom,
    spim_trailing: Vec<u8>,
    now_seconds: i64,
}

impl Drop for AdiSession {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ctx.zeroize();
        self.random.zeroize();
        self.spim_trailing.zeroize();
    }
}

#[wasm_bindgen]
impl AdiSession {
    /// `time_secs`: current unix time (Apple tolerates small skew).
    #[wasm_bindgen(constructor)]
    pub fn new(time_secs: u64) -> Result<AdiSession, JsError> {
        Ok(AdiSession {
            ctx: Vec::new(),
            random: CpimRandom::random(),
            spim_trailing: Vec::new(),
            now_seconds: time_secs as i64,
        })
    }

    /// spim (from Apple's startMachineProvisioning response) -> cpim to
    /// POST back in finishMachineProvisioning.
    /// Returns [0 u32 LE || cpim] (the u32 is kept for ABI compatibility).
    pub fn provisioning_start(&mut self, spim: &[u8]) -> Result<Vec<u8>, JsError> {
        let parts = adi_provision_direct::parse_spim(spim)
            .ok_or_else(|| JsError::new("invalid spim framing"))?;
        self.ctx = adi_provision_direct::init_session(parts.payload).to_vec();
        self.spim_trailing = parts.trailing.to_vec();
        let cpim = adi_provision_direct::build_cpim(
            &self.ctx,
            parts.payload,
            &self.spim_trailing,
            -2,
            self.now_seconds,
            &self.random,
        )
        .map_err(|e| JsError::new(&e.to_string()))?;
        let mut out = 0u32.to_le_bytes().to_vec();
        out.extend_from_slice(&cpim);
        Ok(out)
    }

    /// finishMachineProvisioning: ptm/tk (from Apple's response) ->
    /// packed state `meta_len u16 LE || metadata || client_secret(32) ||
    /// mid(60)` to persist (replaces adi.pb).
    pub fn provisioning_end(
        &mut self,
        _session: u32,
        ptm: &[u8],
        tk: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let parts = adi_provision_direct::parse_ptm(ptm)
            .ok_or_else(|| JsError::new("invalid ptm framing"))?;
        let tk16: &[u8; 16] = tk
            .try_into()
            .map_err(|_| JsError::new("tk must be 16 bytes"))?;
        let key = adi_provision_direct::encrypt(&self.ctx, None, tk16);
        let key16: &[u8; 16] = key
            .as_slice()
            .try_into()
            .map_err(|_| JsError::new("derived key must be 16 bytes"))?;
        let decrypted = adi_provision_direct::decrypt_ptm(key16, parts.payload, parts.seed)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let pd = ProvisionedData::from_decrypt(
            &decrypted,
            &self.random.draw1,
            &self.random.draw2,
            &self.random.draw3,
        )
        .ok_or_else(|| JsError::new("PTM gate validation failed"))?;
        let mut out = (pd.metadata.len() as u16).to_le_bytes().to_vec();
        out.extend_from_slice(&pd.metadata);
        out.extend_from_slice(&pd.client_secret);
        out.extend_from_slice(&pd.mid);
        Ok(out)
    }
}

/// Stateful OTP (anisette) session bound to a packed provisioned state.
#[wasm_bindgen]
pub struct OtpSession {
    metadata: Vec<u8>,
    client_secret: [u8; 32],
    mid: [u8; 60],
    time_secs: i64,
}

impl Drop for OtpSession {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.metadata.zeroize();
        self.client_secret.zeroize();
        self.mid.zeroize();
    }
}

#[wasm_bindgen]
impl OtpSession {
    /// `packed`: the bytes returned by AdiSession::provisioning_end.
    #[wasm_bindgen(constructor)]
    pub fn new(packed: &[u8], time_secs: u64) -> Result<OtpSession, JsError> {
        if packed.len() < 2 {
            return Err(JsError::new("packed state too short"));
        }
        let meta_len = u16::from_le_bytes([packed[0], packed[1]]) as usize;
        if packed.len() != 2 + meta_len + 32 + 60 {
            return Err(JsError::new("packed state length mismatch"));
        }
        let metadata = packed[2..2 + meta_len].to_vec();
        let client_secret: [u8; 32] = packed[2 + meta_len..2 + meta_len + 32]
            .try_into()
            .map_err(|_| JsError::new("client_secret must be 32 bytes"))?;
        let mid: [u8; 60] = packed[2 + meta_len + 32..]
            .try_into()
            .map_err(|_| JsError::new("mid must be 60 bytes"))?;
        Ok(OtpSession {
            metadata,
            client_secret,
            mid,
            time_secs: time_secs as i64,
        })
    }

    /// ADIOTPRequest -> [otp_len u16 LE || otp || mid_len u16 LE || mid].
    pub fn otp_request(&mut self) -> Result<Vec<u8>, JsError> {
        let otp = crate::adi_otp_direct::anisette_otp(
            1,
            &self.metadata,
            &self.client_secret,
            self.time_secs,
        );
        let mut out = (otp.len() as u16).to_le_bytes().to_vec();
        out.extend_from_slice(&otp);
        out.extend_from_slice(&(self.mid.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.mid);
        Ok(out)
    }
}
