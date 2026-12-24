//! RFC 5054 4096-bit SRP-6a (`g = 5`) for Apple SecureBackup Escrow recovery.
//!
//! Apple's iCloud Keychain Escrow service authenticates passcode and recovery-key
//! challenges using 4096-bit SRP-6a (`N` from RFC 5054 Appendix A, `g = 5`,
//! SHA-256) with PBKDF2-HMAC-SHA256 key stretching of the user secret.

use crate::error::{IMessageError, Result};
use crate::keychain::constant_time_eq;
use num_bigint::BigUint;
use num_traits::Zero;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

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
}
