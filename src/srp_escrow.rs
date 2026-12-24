//! RFC 5054 SRP-6a for Apple SecureBackup Escrow recovery.
//!
//! Apple's live iCloud Keychain Escrow Proxy (`SRP_INIT` / `RECOVER`) uses the
//! **RFC 5054 2048-bit safe prime (`g = 2`, SHA-256)** group (`EscrowSrp2048Client`),
//! with minimal big-endian (`trim`) wire encoding for `A`, `B`, and `S`,
//! 256-byte padded `N` and `g` in `k` and `H(N) XOR H(g)`, username equal to
//! the DSID returned by `SRP_INIT`, and the raw passcode/secret UTF-8 bytes as
//! password (PBKDF2 stretching is applied later on the inner decrypted record).
//!
//! Also retains the 4096-bit (`g = 5`) helpers used by legacy enrollment tests.

use crate::error::{IMessageError, Result};
use crate::keychain::constant_time_eq;
use num_bigint::BigUint;
use num_traits::Zero;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Byte width of the RFC 5054 2048-bit prime modulus `N` used by Apple EscrowProxy.
pub const SRP2048_MODULUS_LEN: usize = 256;

/// RFC 5054 Appendix A 2048-bit safe prime `N` (hex) used by Apple EscrowProxy.
const RFC5054_2048_N_HEX: &str = concat!(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050",
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50",
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8",
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B",
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748",
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6",
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6",
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73"
);

/// RFC 5054 2048-bit generator `g = 2` used by Apple EscrowProxy.
pub const RFC5054_2048_G: u32 = 2;

/// Byte width of the RFC 5054 4096-bit prime modulus `N`.
pub const SRP4096_MODULUS_LEN: usize = 512;

/// RFC 5054 Appendix A 4096-bit safe prime `N` (hex).
const RFC5054_4096_N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8",
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
);

/// RFC 5054 4096-bit generator `g = 5`.
pub const RFC5054_4096_G: u32 = 5;

/// Return the RFC 5054 4096-bit modulus `N`.
pub fn modulus_n() -> BigUint {
    BigUint::parse_bytes(RFC5054_4096_N_HEX.as_bytes(), 16)
        .expect("RFC 5054 4096-bit N hex is valid")
}

/// Return the RFC 5054 4096-bit generator `g = 5`.
pub fn generator_g() -> BigUint {
    BigUint::from(RFC5054_4096_G)
}

/// Big-endian left-zero-padded encoding to 512 bytes (`PAD(x)` in RFC 5054).
pub fn pad_512(value: &BigUint) -> [u8; SRP4096_MODULUS_LEN] {
    let raw = value.to_bytes_be();
    let mut out = [0u8; SRP4096_MODULUS_LEN];
    if raw.len() >= SRP4096_MODULUS_LEN {
        out.copy_from_slice(&raw[raw.len() - SRP4096_MODULUS_LEN..]);
    } else {
        out[SRP4096_MODULUS_LEN - raw.len()..].copy_from_slice(&raw);
    }
    out
}

/// Stretch a user passcode or recovery key with PBKDF2-HMAC-SHA256.
pub fn derive_passcode_key(
    passcode: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Result<Vec<u8>> {
    if iterations == 0 {
        return Err(IMessageError::Srp(
            "PBKDF2 iteration count must be non-zero".into(),
        ));
    }
    if out_len == 0 {
        return Err(IMessageError::Srp(
            "PBKDF2 output length must be non-zero".into(),
        ));
    }
    let mut out = vec![0u8; out_len];
    pbkdf2_hmac::<Sha256>(passcode, salt, iterations, &mut out);
    Ok(out)
}

/// Compute RFC 5054 multiplier `k = SHA256(N || PAD(g))`.
pub fn compute_multiplier_k() -> BigUint {
    let n_bytes = pad_512(&modulus_n());
    let g_bytes = pad_512(&generator_g());
    let mut h = Sha256::new();
    h.update(n_bytes);
    h.update(g_bytes);
    BigUint::from_bytes_be(&h.finalize())
}

/// Compute SRP private scalar `x = SHA256(salt || SHA256(username || ":" || secret))`.
pub fn compute_private_x(username: &[u8], secret: &[u8], salt: &[u8]) -> BigUint {
    let mut inner = Sha256::new();
    inner.update(username);
    inner.update(b":");
    inner.update(secret);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(salt);
    outer.update(inner_hash);
    BigUint::from_bytes_be(&outer.finalize())
}

/// Compute the 512-byte big-endian SRP-6a password verifier `v = g^x mod N`.
pub fn compute_verifier(username: &[u8], secret: &[u8], salt: &[u8]) -> [u8; SRP4096_MODULUS_LEN] {
    let n = modulus_n();
    let g = generator_g();
    let x = compute_private_x(username, secret, salt);
    let v = g.modpow(&x, &n);
    pad_512(&v)
}

fn compute_u(a_pad: &[u8; SRP4096_MODULUS_LEN], b_pad: &[u8; SRP4096_MODULUS_LEN]) -> BigUint {
    let mut h = Sha256::new();
    h.update(a_pad);
    h.update(b_pad);
    BigUint::from_bytes_be(&h.finalize())
}

fn compute_m1(
    username: &[u8],
    salt: &[u8],
    a_pad: &[u8; SRP4096_MODULUS_LEN],
    b_pad: &[u8; SRP4096_MODULUS_LEN],
    session_key: &[u8; 32],
) -> [u8; 32] {
    let h_n = Sha256::digest(pad_512(&modulus_n()));
    let h_g = Sha256::digest(pad_512(&generator_g()));
    let mut h_n_xor_g = [0u8; 32];
    for i in 0..32 {
        h_n_xor_g[i] = h_n[i] ^ h_g[i];
    }
    let h_i = Sha256::digest(username);

    let mut m1 = Sha256::new();
    m1.update(h_n_xor_g);
    m1.update(h_i);
    m1.update(salt);
    m1.update(a_pad);
    m1.update(b_pad);
    m1.update(session_key);
    m1.finalize().into()
}

fn compute_m2(
    a_pad: &[u8; SRP4096_MODULUS_LEN],
    m1: &[u8; 32],
    session_key: &[u8; 32],
) -> [u8; 32] {
    let mut m2 = Sha256::new();
    m2.update(a_pad);
    m2.update(m1);
    m2.update(session_key);
    m2.finalize().into()
}

/// Proof bundle returned by [`EscrowSrpClient::process_challenge`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EscrowSrpProof {
    /// Client evidence `M1` (32 bytes) sent in `RECOVER`.
    pub client_m1: [u8; 32],
    /// Expected server evidence `M2` (32 bytes) verified on `RECOVER` response.
    pub expected_server_m2: [u8; 32],
    /// Shared 32-byte SRP session key `K = SHA256(PAD(S))`.
    pub session_key: [u8; 32],
}

impl fmt::Debug for EscrowSrpProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscrowSrpProof")
            .field("client_m1", &hex::encode(self.client_m1))
            .field("expected_server_m2", &"<redacted>")
            .field("session_key", &"<redacted>")
            .finish()
    }
}

/// Client state for an Apple SecureBackup Escrow SRP-6a (4096-bit, SHA-256)
/// exchange.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EscrowSrpClient {
    username: Vec<u8>,
    secret: Vec<u8>,
    private_a_bytes: Vec<u8>,
    #[zeroize(skip)]
    public_a_padded: [u8; SRP4096_MODULUS_LEN],
    session_key: Option<[u8; 32]>,
    expected_m2: Option<[u8; 32]>,
}

impl fmt::Debug for EscrowSrpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscrowSrpClient")
            .field("public_a_len", &self.public_a_padded.len())
            .field("has_session_key", &self.session_key.is_some())
            .finish()
    }
}

impl EscrowSrpClient {
    /// Start a new 4096-bit Escrow SRP-6a exchange with a fresh 32-byte random
    /// ephemeral private exponent `a`.
    pub fn new(username: impl Into<Vec<u8>>, secret: Vec<u8>) -> Result<Self> {
        let mut a_bytes = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut a_bytes);
        Self::with_ephemeral(username.into(), secret, &a_bytes)
    }

    /// Deterministic constructor accepting explicit ephemeral exponent bytes `a`
    /// (for protocol test vectors).
    pub fn with_ephemeral(
        username: Vec<u8>,
        secret: Vec<u8>,
        a_bytes: &[u8],
    ) -> Result<Self> {
        let n = modulus_n();
        let g = generator_g();
        let a = BigUint::from_bytes_be(a_bytes);
        if a.is_zero() {
            return Err(IMessageError::Srp("ephemeral scalar a must be non-zero".into()));
        }
        let pub_a = g.modpow(&a, &n);
        if (&pub_a % &n).is_zero() {
            return Err(IMessageError::Srp("public A mod N == 0".into()));
        }
        Ok(Self {
            username,
            secret,
            private_a_bytes: a_bytes.to_vec(),
            public_a_padded: pad_512(&pub_a),
            session_key: None,
            expected_m2: None,
        })
    }

    /// The client's 512-byte big-endian ephemeral public value `A = g^a mod N`.
    pub fn public_a(&self) -> &[u8; SRP4096_MODULUS_LEN] {
        &self.public_a_padded
    }

    /// Replace the PBKDF2-derived secret before [`Self::process_challenge`],
    /// preserving the exact ephemeral `(a, A)` already sent in `STARTRECOVERY`.
    ///
    /// Zeroizes the previous secret bytes in place.
    pub fn set_secret(&mut self, secret: Vec<u8>) {
        self.secret.zeroize();
        self.secret = secret;
    }

    /// Process the server's `(salt, B)` challenge from `STARTRECOVERY`,
    /// computing `(M1, expected_M2, K)`.
    ///
    /// Strictly rejects `B mod N == 0` and `u == 0` per RFC 5054 Section 2.5.4.
    pub fn process_challenge(&mut self, salt: &[u8], server_b: &[u8]) -> Result<EscrowSrpProof> {
        if server_b.is_empty() || server_b.len() > SRP4096_MODULUS_LEN {
            return Err(IMessageError::Srp(format!(
                "invalid server B length: {} bytes",
                server_b.len()
            )));
        }
        let n = modulus_n();
        let g = generator_g();
        let b_val = BigUint::from_bytes_be(server_b);
        if (&b_val % &n).is_zero() {
            return Err(IMessageError::Srp(
                "server public B mod N == 0 (RFC 5054 abort)".into(),
            ));
        }
        let b_pad = pad_512(&b_val);

        let u = compute_u(&self.public_a_padded, &b_pad);
        if u.is_zero() {
            return Err(IMessageError::Srp("scrambling parameter u == 0".into()));
        }

        let k = compute_multiplier_k();
        let x = compute_private_x(&self.username, &self.secret, salt);
        let a = BigUint::from_bytes_be(&self.private_a_bytes);

        let gx = g.modpow(&x, &n);
        let kgx = (&k * &gx) % &n;
        let base = if b_val >= kgx {
            (&b_val - &kgx) % &n
        } else {
            (&b_val + &n - &kgx) % &n
        };
        let exp = &a + (&u * &x);
        let s = base.modpow(&exp, &n);
        let mut s_pad = pad_512(&s);
        let session_key: [u8; 32] = Sha256::digest(s_pad).into();
        s_pad.zeroize();

        let client_m1 = compute_m1(
            &self.username,
            salt,
            &self.public_a_padded,
            &b_pad,
            &session_key,
        );
        let expected_server_m2 = compute_m2(&self.public_a_padded, &client_m1, &session_key);

        self.session_key = Some(session_key);
        self.expected_m2 = Some(expected_server_m2);

        Ok(EscrowSrpProof {
            client_m1,
            expected_server_m2,
            session_key,
        })
    }

    /// Constant-time verification of the server's `M2` proof returned by `RECOVER`.
    pub fn verify_server_m2(&self, server_m2: &[u8]) -> Result<()> {
        let expected = self.expected_m2.as_ref().ok_or_else(|| {
            IMessageError::Srp("process_challenge must be called before verify_server_m2".into())
        })?;
        if !constant_time_eq(expected, server_m2) {
            return Err(IMessageError::Srp(
                "server M2 verification failed (possible wrong secret or MITM)".into(),
            ));
        }
        Ok(())
    }

    /// Return the negotiated 32-byte SRP session key `K`.
    pub fn session_key(&self) -> Result<&[u8; 32]> {
        self.session_key.as_ref().ok_or_else(|| {
            IMessageError::Srp("SRP session key not yet established".into())
        })
    }
}

// ---------------------------------------------------------------------------
// Apple EscrowProxy RFC 5054 2048-bit (g = 2, SHA-256) SRP-6a client
// ---------------------------------------------------------------------------

/// Return the RFC 5054 2048-bit safe prime modulus `N` used by Apple EscrowProxy.
pub fn modulus_n_2048() -> BigUint {
    BigUint::parse_bytes(RFC5054_2048_N_HEX.as_bytes(), 16)
        .expect("RFC 5054 2048-bit N hex is valid")
}

/// Return the RFC 5054 2048-bit generator `g = 2` used by Apple EscrowProxy.
pub fn generator_g_2048() -> BigUint {
    BigUint::from(RFC5054_2048_G)
}

/// Left-zero-pad `value` to 256 bytes (`PAD(x)` for the 2048-bit RFC 5054 group).
pub fn pad_256(value: &BigUint) -> [u8; SRP2048_MODULUS_LEN] {
    let raw = value.to_bytes_be();
    let mut out = [0u8; SRP2048_MODULUS_LEN];
    if raw.len() >= SRP2048_MODULUS_LEN {
        out.copy_from_slice(&raw[raw.len() - SRP2048_MODULUS_LEN..]);
    } else {
        out[SRP2048_MODULUS_LEN - raw.len()..].copy_from_slice(&raw);
    }
    out
}

/// Minimal non-empty big-endian representation (no leading zero bytes).
pub fn trim_be(value: &BigUint) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    if bytes.is_empty() {
        vec![0]
    } else {
        bytes
    }
}

/// Compute RFC 5054 2048-bit multiplier `k = SHA256(PAD_256(N) || PAD_256(g))`.
pub fn compute_multiplier_k_2048() -> BigUint {
    let n_bytes = pad_256(&modulus_n_2048());
    let g_bytes = pad_256(&generator_g_2048());
    let mut h = Sha256::new();
    h.update(n_bytes);
    h.update(g_bytes);
    BigUint::from_bytes_be(&h.finalize())
}

/// Compute the 2048-bit SRP-6a password verifier `v = g^x mod N` (minimal BE).
pub fn compute_verifier_2048(username: &[u8], secret: &[u8], salt: &[u8]) -> Vec<u8> {
    let n = modulus_n_2048();
    let g = generator_g_2048();
    let x = compute_private_x(username, secret, salt);
    trim_be(&g.modpow(&x, &n))
}

fn compute_m1_2048(
    username: &[u8],
    salt: &[u8],
    a_wire: &[u8],
    b_wire: &[u8],
    session_key: &[u8; 32],
) -> [u8; 32] {
    let h_n = Sha256::digest(pad_256(&modulus_n_2048()));
    let h_g = Sha256::digest(pad_256(&generator_g_2048()));
    let mut h_n_xor_g = [0u8; 32];
    for i in 0..32 {
        h_n_xor_g[i] = h_n[i] ^ h_g[i];
    }
    let h_i = Sha256::digest(username);

    let mut m1 = Sha256::new();
    m1.update(h_n_xor_g);
    m1.update(h_i);
    m1.update(salt);
    m1.update(a_wire);
    m1.update(b_wire);
    m1.update(session_key);
    m1.finalize().into()
}

fn compute_m2_2048(a_wire: &[u8], m1: &[u8; 32], session_key: &[u8; 32]) -> [u8; 32] {
    let mut m2 = Sha256::new();
    m2.update(a_wire);
    m2.update(m1);
    m2.update(session_key);
    m2.finalize().into()
}

/// Client state for Apple's live EscrowProxy SRP-6a exchange
/// (RFC 5054 2048-bit safe prime, `g = 2`, SHA-256).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EscrowSrp2048Client {
    private_a_bytes: Vec<u8>,
    #[zeroize(skip)]
    public_a_trimmed: Vec<u8>,
    session_key: Option<[u8; 32]>,
    expected_m2: Option<[u8; 32]>,
}

impl fmt::Debug for EscrowSrp2048Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscrowSrp2048Client")
            .field("public_a_len", &self.public_a_trimmed.len())
            .field("has_session_key", &self.session_key.is_some())
            .finish()
    }
}

impl EscrowSrp2048Client {
    /// Start a new 2048-bit EscrowProxy SRP-6a exchange with a fresh 32-byte
    /// ephemeral private exponent `a`.
    ///
    /// Samples `a` until `A = g^a mod N` has full 256-byte width (top byte
    /// non-zero, probability 255/256 per draw), guaranteeing `trim(A) == pad(A)`
    /// across both legacy and club HSMs.
    pub fn new() -> Result<Self> {
        let mut a_bytes = [0u8; 32];
        for _ in 0..64 {
            rand::rngs::OsRng.fill_bytes(&mut a_bytes);
            if a_bytes.iter().all(|&b| b == 0) {
                continue;
            }
            let client = Self::with_ephemeral(&a_bytes)?;
            if client.public_a_trimmed.len() == SRP2048_MODULUS_LEN {
                a_bytes.zeroize();
                return Ok(client);
            }
        }
        a_bytes.zeroize();
        Err(IMessageError::Srp(
            "failed to sample full-width 2048-bit SRP ephemeral key".into(),
        ))
    }

    /// Deterministic constructor accepting explicit ephemeral exponent bytes `a`
    /// (for protocol test vectors).
    pub fn with_ephemeral(a_bytes: &[u8]) -> Result<Self> {
        let n = modulus_n_2048();
        let g = generator_g_2048();
        let a = BigUint::from_bytes_be(a_bytes);
        if a.is_zero() {
            return Err(IMessageError::Srp(
                "ephemeral scalar a must be non-zero".into(),
            ));
        }
        let pub_a = g.modpow(&a, &n);
        if (&pub_a % &n).is_zero() {
            return Err(IMessageError::Srp("public A mod N == 0".into()));
        }
        Ok(Self {
            private_a_bytes: a_bytes.to_vec(),
            public_a_trimmed: trim_be(&pub_a),
            session_key: None,
            expected_m2: None,
        })
    }

    /// The client's minimal big-endian ephemeral public value `A = g^a mod N`
    /// sent as the base64 `blob` in `POST /escrowproxy/api/srp_init`.
    pub fn public_a(&self) -> &[u8] {
        &self.public_a_trimmed
    }

    /// Process the server's `(salt, B)` challenge from `SRP_INIT`, computing
    /// `(M1, expected_M2, K)` using Apple's CloudServices / CKVR convention.
    ///
    /// Strictly rejects `B == 0`, `B mod N == 0`, `B >= N`, and `u == 0`.
    pub fn process_challenge(
        &mut self,
        username: &[u8],
        secret: &[u8],
        salt: &[u8],
        server_b: &[u8],
    ) -> Result<EscrowSrpProof> {
        if server_b.is_empty() || server_b.len() > SRP2048_MODULUS_LEN {
            return Err(IMessageError::Srp(format!(
                "invalid 2048-bit server B length: {} bytes",
                server_b.len()
            )));
        }
        let n = modulus_n_2048();
        let g = generator_g_2048();
        let b_val = BigUint::from_bytes_be(server_b);
        if b_val.is_zero() || b_val >= n || (&b_val % &n).is_zero() {
            return Err(IMessageError::Srp(
                "server public B invalid or mod N == 0 (RFC 5054 abort)".into(),
            ));
        }
        let b_trim = trim_be(&b_val);

        let mut u_hasher = Sha256::new();
        u_hasher.update(&self.public_a_trimmed);
        u_hasher.update(&b_trim);
        let u = BigUint::from_bytes_be(&u_hasher.finalize());
        if u.is_zero() {
            return Err(IMessageError::Srp("scrambling parameter u == 0".into()));
        }

        let k = compute_multiplier_k_2048();
        let x = compute_private_x(username, secret, salt);
        let a = BigUint::from_bytes_be(&self.private_a_bytes);

        let gx = g.modpow(&x, &n);
        let kgx = (&k * &gx) % &n;
        let base = (&b_val + &n - &kgx) % &n;
        let exp = &a + (&u * &x);
        let s = base.modpow(&exp, &n);
        let mut s_trim = trim_be(&s);
        let session_key: [u8; 32] = Sha256::digest(&s_trim).into();
        s_trim.zeroize();

        let client_m1 = compute_m1_2048(
            username,
            salt,
            &self.public_a_trimmed,
            &b_trim,
            &session_key,
        );
        let expected_server_m2 = compute_m2_2048(&self.public_a_trimmed, &client_m1, &session_key);

        self.session_key = Some(session_key);
        self.expected_m2 = Some(expected_server_m2);

        Ok(EscrowSrpProof {
            client_m1,
            expected_server_m2,
            session_key,
        })
    }

    /// Constant-time verification of the server's `M2` proof returned by `RECOVER`.
    pub fn verify_server_m2(&self, server_m2: &[u8]) -> Result<()> {
        let expected = self.expected_m2.as_ref().ok_or_else(|| {
            IMessageError::Srp("process_challenge must be called before verify_server_m2".into())
        })?;
        if !constant_time_eq(expected, server_m2) {
            return Err(IMessageError::Srp(
                "server M2 verification failed (possible wrong passcode or MITM)".into(),
            ));
        }
        Ok(())
    }

    /// Return the negotiated 32-byte SRP session key `K`.
    pub fn session_key(&self) -> Result<&[u8; 32]> {
        self.session_key.as_ref().ok_or_else(|| {
            IMessageError::Srp("SRP session key not yet established".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal RFC 5054 4096-bit SRP-6a server verifier for full handshake testing.
    fn server_step(
        username: &[u8],
        salt: &[u8],
        verifier_bytes: &[u8; SRP4096_MODULUS_LEN],
        client_a: &[u8; SRP4096_MODULUS_LEN],
        b_priv_bytes: &[u8],
    ) -> ([u8; SRP4096_MODULUS_LEN], [u8; 32], [u8; 32], [u8; 32]) {
        let n = modulus_n();
        let g = generator_g();
        let k = compute_multiplier_k();
        let v = BigUint::from_bytes_be(verifier_bytes);
        let b = BigUint::from_bytes_be(b_priv_bytes);
        let a_val = BigUint::from_bytes_be(client_a);

        // B = (k*v + g^b) mod N
        let pub_b = ((&k * &v) + g.modpow(&b, &n)) % &n;
        let b_pad = pad_512(&pub_b);
        let u = compute_u(client_a, &b_pad);

        // S = (A * v^u)^b mod N
        let vu = v.modpow(&u, &n);
        let base = (&a_val * &vu) % &n;
        let s = base.modpow(&b, &n);
        let s_pad = pad_512(&s);
        let session_key: [u8; 32] = Sha256::digest(s_pad).into();

        let expected_m1 = compute_m1(username, salt, client_a, &b_pad, &session_key);
        let m2 = compute_m2(client_a, &expected_m1, &session_key);
        (b_pad, expected_m1, m2, session_key)
    }

    #[test]
    fn full_4096_bit_srp_handshake_succeeds_and_rejects_bad_secret() {
        let username = b"1234567890";
        let salt = [0x3Cu8; 32];
        let derived = derive_passcode_key(b"246810", &salt, 1_000, 32).unwrap();
        let verifier = compute_verifier(username, &derived, &salt);

        let mut client =
            EscrowSrpClient::with_ephemeral(username.to_vec(), derived.clone(), &[0x17u8; 32])
                .unwrap();
        let (server_b, server_expected_m1, server_m2, server_k) =
            server_step(username, &salt, &verifier, client.public_a(), &[0x29u8; 32]);

        let proof = client.process_challenge(&salt, &server_b).unwrap();
        assert_eq!(proof.client_m1, server_expected_m1);
        assert_eq!(proof.session_key, server_k);
        client.verify_server_m2(&server_m2).unwrap();

        // Tampered M2 must fail.
        let mut bad_m2 = server_m2;
        bad_m2[0] ^= 0xFF;
        assert!(client.verify_server_m2(&bad_m2).is_err());

        // Wrong passcode must yield mismatching M1 and session key.
        let wrong_derived = derive_passcode_key(b"000000", &salt, 1_000, 32).unwrap();
        let mut bad_client =
            EscrowSrpClient::with_ephemeral(username.to_vec(), wrong_derived, &[0x17u8; 32])
                .unwrap();
        let bad_proof = bad_client.process_challenge(&salt, &server_b).unwrap();
        assert_ne!(bad_proof.client_m1, server_expected_m1);
        assert_ne!(bad_proof.session_key, server_k);
    }

    #[test]
    fn rejects_zero_b_mod_n() {
        let mut client =
            EscrowSrpClient::with_ephemeral(b"u".to_vec(), b"s".to_vec(), &[0x11u8; 32]).unwrap();
        let zero_b = [0u8; 512];
        assert!(client.process_challenge(&[1u8; 16], &zero_b).is_err());

        let n_bytes = pad_512(&modulus_n());
        assert!(client.process_challenge(&[1u8; 16], &n_bytes).is_err());
    }

    fn server_step_2048(
        username: &[u8],
        salt: &[u8],
        verifier_bytes: &[u8],
        client_a: &[u8],
        b_priv_bytes: &[u8],
    ) -> (Vec<u8>, [u8; 32], [u8; 32], [u8; 32]) {
        let n = modulus_n_2048();
        let g = generator_g_2048();
        let k = compute_multiplier_k_2048();
        let v = BigUint::from_bytes_be(verifier_bytes);
        let b = BigUint::from_bytes_be(b_priv_bytes);
        let a_val = BigUint::from_bytes_be(client_a);

        let pub_b = ((&k * &v) + g.modpow(&b, &n)) % &n;
        let b_trim = trim_be(&pub_b);
        let a_trim = trim_be(&a_val);
        let mut u_h = Sha256::new();
        u_h.update(&a_trim);
        u_h.update(&b_trim);
        let u = BigUint::from_bytes_be(&u_h.finalize());

        let s = ((&a_val * v.modpow(&u, &n)) % &n).modpow(&b, &n);
        let session_key: [u8; 32] = Sha256::digest(trim_be(&s)).into();
        let expected_m1 = compute_m1_2048(username, salt, &a_trim, &b_trim, &session_key);
        let m2 = compute_m2_2048(&a_trim, &expected_m1, &session_key);
        (b_trim, expected_m1, m2, session_key)
    }

    #[test]
    fn full_2048_bit_escrow_srp_handshake_succeeds_and_rejects_bad_secret() {
        let dsid = b"1234567890";
        let salt = [0x5Au8; 16];
        let passcode = b"246810";
        let verifier = compute_verifier_2048(dsid, passcode, &salt);

        let mut client = EscrowSrp2048Client::with_ephemeral(&[0x17u8; 32]).unwrap();
        let (server_b, server_m1, server_m2, server_k) =
            server_step_2048(dsid, &salt, &verifier, client.public_a(), &[0x29u8; 32]);

        let proof = client
            .process_challenge(dsid, passcode, &salt, &server_b)
            .unwrap();
        assert_eq!(proof.client_m1, server_m1);
        assert_eq!(proof.session_key, server_k);
        client.verify_server_m2(&server_m2).unwrap();

        // Tampered M2 must fail.
        let mut bad_m2 = server_m2;
        bad_m2[0] ^= 0xFF;
        assert!(client.verify_server_m2(&bad_m2).is_err());

        // Wrong passcode must yield mismatching M1 and session key.
        let mut bad_client = EscrowSrp2048Client::with_ephemeral(&[0x17u8; 32]).unwrap();
        let bad_proof = bad_client
            .process_challenge(dsid, b"000000", &salt, &server_b)
            .unwrap();
        assert_ne!(bad_proof.client_m1, server_m1);
        assert_ne!(bad_proof.session_key, server_k);

        // Zero or >= N server B must fail.
        assert!(bad_client
            .process_challenge(dsid, passcode, &salt, &[0u8; 256])
            .is_err());
        let n_bytes = pad_256(&modulus_n_2048());
        assert!(bad_client
            .process_challenge(dsid, passcode, &salt, &n_bytes)
            .is_err());
    }

    #[test]
    fn new_2048_client_produces_full_width_public_a() {
        let client = EscrowSrp2048Client::new().unwrap();
        assert_eq!(client.public_a().len(), SRP2048_MODULUS_LEN);
        assert_ne!(client.public_a()[0], 0);
    }
}
