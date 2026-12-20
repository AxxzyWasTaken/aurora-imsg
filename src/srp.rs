//! RFC 5054 2048-bit SRP-6a client for Apple GrandSlam (`AppleIDAuthSupport`).
//!
//! Matches Apple's `AppleIDAuthSupport` / CoreCrypto `ccsrp` configuration:
//! - Safe prime `N`: RFC 5054 Appendix A 2048-bit group, generator `g = 2`
//! - Digest: SHA-256 (`ccsha256_di`)
//! - Password KDF: PBKDF2-HMAC-SHA256 over `SHA256(password)` (`s2k`) or
//!   lowercase hex ASCII of `SHA256(password)` (`s2k_fo`), capped at
//!   [`MAX_SRP_ITERATIONS`] to prevent CPU exhaustion
//! - `noUsernameInX`: `x = SHA256(salt || SHA256(":" || p))` while `M1` still
//!   binds `SHA256(username)`

use crate::error::{IMessageError, Result};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::Zero;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// RFC 5054 Appendix A 2048-bit safe prime `N` (big-endian hex, 256 bytes).
pub const N_HEX: &str = concat!(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050",
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50",
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8",
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B",
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748",
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6",
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6",
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73",
);

/// RFC 5054 2048-bit modulus byte length.
pub const SRP_GROUP_BYTES: usize = 256;

/// Upper bound on server-supplied PBKDF2 iteration counts to prevent DoS.
pub const MAX_SRP_ITERATIONS: u32 = 1_000_000;

/// Compute `HMAC-SHA256(key, data)`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time equality comparison for authentication tags and proofs.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn rfc5054_n() -> BigUint {
    let bytes = hex::decode(N_HEX).expect("valid RFC 5054 N_HEX");
    debug_assert_eq!(bytes.len(), SRP_GROUP_BYTES);
    BigUint::from_bytes_be(&bytes)
}

fn rfc5054_g() -> BigUint {
    BigUint::from(2u32)
}

fn pad256(n: &BigUint) -> [u8; SRP_GROUP_BYTES] {
    let raw = n.to_bytes_be();
    let mut out = [0u8; SRP_GROUP_BYTES];
    if raw.len() >= SRP_GROUP_BYTES {
        out.copy_from_slice(&raw[raw.len() - SRP_GROUP_BYTES..]);
    } else {
        out[SRP_GROUP_BYTES - raw.len()..].copy_from_slice(&raw);
    }
    out
}

fn minimal_be(n: &BigUint) -> Vec<u8> {
    if n.is_zero() {
        Vec::new()
    } else {
        n.to_bytes_be()
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let idx = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[idx..]
}

/// Derive the 32-byte SRP password secret `p` per `AppleIDAuthSupport`:
/// - `s2k`: `PBKDF2-HMAC-SHA256(SHA256(password), salt, iterations, 32)`
/// - `s2k_fo`: `PBKDF2-HMAC-SHA256(hex_lower(SHA256(password)), salt, iterations, 32)`
pub fn derive_password_secret(
    password: &str,
    salt: &[u8],
    iterations: u32,
    protocol: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    if iterations == 0 || iterations > MAX_SRP_ITERATIONS {
        return Err(IMessageError::Srp(format!(
            "invalid SRP iteration count {iterations} (allowed 1..={MAX_SRP_ITERATIONS})"
        )));
    }
    let mut pw_digest: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    let mut out = Zeroizing::new([0u8; 32]);
    match protocol {
        "s2k" => {
            pbkdf2_hmac::<Sha256>(&pw_digest, salt, iterations, &mut *out);
        }
        "s2k_fo" => {
            let mut hex_pw = Zeroizing::new(hex::encode(pw_digest));
            pbkdf2_hmac::<Sha256>(hex_pw.as_bytes(), salt, iterations, &mut *out);
            hex_pw.zeroize();
        }
        other => {
            pw_digest.zeroize();
            return Err(IMessageError::Srp(format!(
                "unsupported SRP password protocol: {other}"
            )));
        }
    }
    pw_digest.zeroize();
    Ok(out)
}

/// Output of [`SrpClient::process_challenge`]: client proof `M1` to send to GSA,
/// expected server proof `M2`, and the 32-byte shared session key `K`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SrpProof {
    pub m1: [u8; 32],
    pub expected_m2: [u8; 32],
    pub session_key: [u8; 32],
}

impl std::fmt::Debug for SrpProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrpProof")
            .field("m1", &"<redacted>")
            .field("expected_m2", &"<redacted>")
            .field("session_key", &"<redacted>")
            .finish()
    }
}

/// Stateful RFC 5054 2048-bit SRP-6a client matching Apple's `AppleIDAuthSupport`.
pub struct SrpClient {
    n: BigUint,
    g: BigUint,
    a_bytes: Zeroizing<[u8; SRP_GROUP_BYTES]>,
    pub_a: [u8; SRP_GROUP_BYTES],
    session_key: Option<Zeroizing<[u8; 32]>>,
    expected_m2: Option<Zeroizing<[u8; 32]>>,
}

impl SrpClient {
    /// Generate a fresh 2048-bit random ephemeral private key `a` and public
    /// key `A = g^a mod N`.
    pub fn new() -> Self {
        let mut a_bytes = Zeroizing::new([0u8; SRP_GROUP_BYTES]);
        loop {
            rand::rngs::OsRng.fill_bytes(&mut *a_bytes);
            let a = BigUint::from_bytes_be(&*a_bytes);
            if !a.is_zero() {
                return Self::from_ephemeral_bytes(*a_bytes);
            }
        }
    }

    /// Construct an [`SrpClient`] from an explicit 256-byte big-endian private
    /// ephemeral `a` (useful for deterministic test vectors).
    pub fn from_ephemeral_bytes(a_raw: [u8; SRP_GROUP_BYTES]) -> Self {
        let n = rfc5054_n();
        let g = rfc5054_g();
        let a = BigUint::from_bytes_be(&a_raw);
        let pub_a_big = g.modpow(&a, &n);
        let pub_a = pad256(&pub_a_big);
        Self {
            n,
            g,
            a_bytes: Zeroizing::new(a_raw),
            pub_a,
            session_key: None,
            expected_m2: None,
        }
    }

    /// Big-endian client ephemeral public value `A` (`A2k` in GSA `init`, minimal bytes without leading zeros).
    pub fn public_key_bytes(&self) -> &[u8] {
        strip_leading_zeros(&self.pub_a)
    }

    /// Process the server's `init` challenge (`salt`, `iterations`, `B`, `sp`)
    /// and derive `M1`, `expected_m2`, and shared key `K`.
    pub fn process_challenge(
        &mut self,
        username: &str,
        password: &str,
        salt: &[u8],
        iterations: u32,
        server_b: &[u8],
        protocol: &str,
    ) -> Result<SrpProof> {
        if salt.is_empty() {
            return Err(IMessageError::Srp("empty SRP salt".into()));
        }
        if server_b.is_empty() || server_b.len() > SRP_GROUP_BYTES {
            return Err(IMessageError::Srp(format!(
                "invalid server public value B length: {}",
                server_b.len()
            )));
        }

        let b_big = BigUint::from_bytes_be(server_b);
        if (&b_big % &self.n).is_zero() {
            return Err(IMessageError::Srp(
                "server public value B is congruent to 0 mod N".into(),
            ));
        }

        let b_padded = pad256(&b_big);
        let p = derive_password_secret(password, salt, iterations, protocol)?;

        // noUsernameInX: x = SHA256(salt || SHA256(":" || p))
        let mut inner = Sha256::new();
        inner.update(b":");
        inner.update(*p);
        let mut inner_hash: [u8; 32] = inner.finalize().into();

        let mut x_hasher = Sha256::new();
        x_hasher.update(salt);
        x_hasher.update(inner_hash);
        inner_hash.zeroize();
        let mut x_bytes: [u8; 32] = x_hasher.finalize().into();
        let x = BigUint::from_bytes_be(&x_bytes);
        x_bytes.zeroize();

        // k = SHA256(pad256(N) || pad256(g))
        let n_padded = pad256(&self.n);
        let g_padded = pad256(&self.g);
        let mut k_hasher = Sha256::new();
        k_hasher.update(n_padded);
        k_hasher.update(g_padded);
        let k_bytes: [u8; 32] = k_hasher.finalize().into();
        let k = BigUint::from_bytes_be(&k_bytes);

        // u = SHA256(pad256(A) || pad256(B))
        let mut u_hasher = Sha256::new();
        u_hasher.update(self.pub_a);
        u_hasher.update(b_padded);
        let u_bytes: [u8; 32] = u_hasher.finalize().into();
        let u = BigUint::from_bytes_be(&u_bytes);
        if u.is_zero() {
            return Err(IMessageError::Srp("SRP scrambling parameter u is zero".into()));
        }

        // S = (B - k * g^x mod N)^(a + u * x) mod N
        let a = BigUint::from_bytes_be(&*self.a_bytes);
        let gx = self.g.modpow(&x, &self.n);
        let kgx = (&k * &gx) % &self.n;
        let b_mod_n = &b_big % &self.n;
        let base = if b_mod_n >= kgx {
            &b_mod_n - &kgx
        } else {
            &b_mod_n + &self.n - &kgx
        };
        let exp = &a + &u * &x;
        let s = base.modpow(&exp, &self.n);
        let mut s_min = minimal_be(&s);

        // K = SHA256(minimal_bytes(S)) per CoreCrypto ccsrp / AppleIDAuthSupport
        let session_key: [u8; 32] = Sha256::digest(&s_min).into();
        s_min.zeroize();

        // M1 = SHA256((SHA256(N) XOR SHA256(pad256(g))) || SHA256(username) || salt || min(A) || min(B) || K)
        let h_n: [u8; 32] = Sha256::digest(n_padded).into();
        let h_g: [u8; 32] = Sha256::digest(g_padded).into();
        let mut h_ng = [0u8; 32];
        for i in 0..32 {
            h_ng[i] = h_n[i] ^ h_g[i];
        }
        let h_user: [u8; 32] = Sha256::digest(username.as_bytes()).into();
        let a_min = strip_leading_zeros(&self.pub_a);
        let b_min = minimal_be(&b_big);

        let mut m1_hasher = Sha256::new();
        m1_hasher.update(h_ng);
        m1_hasher.update(h_user);
        m1_hasher.update(salt);
        m1_hasher.update(a_min);
        m1_hasher.update(&b_min);
        m1_hasher.update(session_key);
        let m1: [u8; 32] = m1_hasher.finalize().into();

        // M2 = SHA256(min(A) || M1 || K)
        let mut m2_hasher = Sha256::new();
        m2_hasher.update(a_min);
        m2_hasher.update(m1);
        m2_hasher.update(session_key);
        let expected_m2: [u8; 32] = m2_hasher.finalize().into();

        self.session_key = Some(Zeroizing::new(session_key));
        self.expected_m2 = Some(Zeroizing::new(expected_m2));

        Ok(SrpProof {
            m1,
            expected_m2,
            session_key,
        })
    }

    /// Constant-time verification of the server's `M2` proof against the
    /// expected value computed during [`Self::process_challenge`].
    pub fn verify_server_proof(&self, server_m2: &[u8]) -> Result<()> {
        let expected = self.expected_m2.as_ref().ok_or_else(|| {
            IMessageError::Srp("verify_server_proof called before process_challenge".into())
        })?;
        if !ct_eq(server_m2, expected.as_slice()) {
            return Err(IMessageError::Srp(
                "server SRP proof M2 mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Shared 32-byte SRP session key `K`, available after
    /// [`Self::process_challenge`].
    pub fn session_key(&self) -> Option<&[u8; 32]> {
        self.session_key.as_deref()
    }
}

impl Default for SrpClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent mock SRP-6a server implementing Apple's `noUsernameInX`
    /// verifier math so we can test both `s2k` and `s2k_fo` end-to-end.
    fn mock_server_exchange(
        username: &str,
        password: &str,
        salt: &[u8],
        iterations: u32,
        protocol: &str,
        client_a: &[u8],
        server_b_priv: &[u8; 256],
    ) -> ([u8; 256], [u8; 32], [u8; 32], [u8; 32]) {
        let n = rfc5054_n();
        let g = rfc5054_g();
        let p = derive_password_secret(password, salt, iterations, protocol).unwrap();

        let inner: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b":");
            h.update(&*p);
            h.finalize().into()
        };
        let x_bytes: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(salt);
            h.update(inner);
            h.finalize().into()
        };
        let x = BigUint::from_bytes_be(&x_bytes);
        let v = g.modpow(&x, &n);

        let k_bytes: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(pad256(&n));
            h.update(pad256(&g));
            h.finalize().into()
        };
        let k = BigUint::from_bytes_be(&k_bytes);

        let b_priv = BigUint::from_bytes_be(server_b_priv);
        let b_pub = (&k * &v + g.modpow(&b_priv, &n)) % &n;
        let b_padded = pad256(&b_pub);
        let a_pub = BigUint::from_bytes_be(client_a);
        let a_padded = pad256(&a_pub);

        let u_bytes: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(a_padded);
            h.update(b_padded);
            h.finalize().into()
        };
        let u = BigUint::from_bytes_be(&u_bytes);

        let s = ((&a_pub * v.modpow(&u, &n)) % &n).modpow(&b_priv, &n);
        let key: [u8; 32] = Sha256::digest(minimal_be(&s)).into();

        let h_n: [u8; 32] = Sha256::digest(pad256(&n)).into();
        let h_g: [u8; 32] = Sha256::digest(pad256(&g)).into();
        let mut h_ng = [0u8; 32];
        for i in 0..32 {
            h_ng[i] = h_n[i] ^ h_g[i];
        }
        let h_user: [u8; 32] = Sha256::digest(username.as_bytes()).into();
        let a_min = minimal_be(&a_pub);
        let b_min = minimal_be(&b_pub);
        let m1: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(h_ng);
            h.update(h_user);
            h.update(salt);
            h.update(&a_min);
            h.update(&b_min);
            h.update(key);
            h.finalize().into()
        };
        let m2: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(&a_min);
            h.update(m1);
            h.update(key);
            h.finalize().into()
        };
        (b_padded, key, m1, m2)
    }

    #[test]
    fn rfc5054_group_size_and_endpoints() {
        let n_bytes = hex::decode(N_HEX).unwrap();
        assert_eq!(n_bytes.len(), 256);
        assert_eq!(&n_bytes[..4], &[0xAC, 0x6B, 0xDB, 0x41]);
        assert_eq!(&n_bytes[252..], &[0x9E, 0x4A, 0xFF, 0x73]);
    }

    #[test]
    fn srp_roundtrip_s2k_and_s2k_fo() {
        let mut a_priv = [0u8; 256];
        a_priv[255] = 0x42;
        a_priv[0] = 0x11;
        let mut b_priv = [0u8; 256];
        b_priv[255] = 0x99;
        b_priv[0] = 0x23;
        let salt = b"0123456789abcdef";

        for proto in ["s2k", "s2k_fo"] {
            let mut client = SrpClient::from_ephemeral_bytes(a_priv);
            let (server_b, srv_k, srv_m1, srv_m2) = mock_server_exchange(
                "alice@icloud.com",
                "correct-horse-battery",
                salt,
                2048,
                proto,
                client.public_key_bytes(),
                &b_priv,
            );
            let proof = client
                .process_challenge(
                    "alice@icloud.com",
                    "correct-horse-battery",
                    salt,
                    2048,
                    &server_b,
                    proto,
                )
                .unwrap();
            assert_eq!(proof.session_key, srv_k, "shared key K mismatch ({proto})");
            assert_eq!(proof.m1, srv_m1, "client proof M1 mismatch ({proto})");
            assert_eq!(proof.expected_m2, srv_m2, "server proof M2 mismatch ({proto})");
            client.verify_server_proof(&srv_m2).unwrap();

            let mut bad_m2 = srv_m2;
            bad_m2[0] ^= 1;
            assert!(client.verify_server_proof(&bad_m2).is_err());
        }
    }

    #[test]
    fn rejects_invalid_server_b_and_excessive_iterations() {
        let mut client = SrpClient::new();
        let zero_b = [0u8; 256];
        assert!(client
            .process_challenge("u", "p", b"salt", 1000, &zero_b, "s2k")
            .is_err());

        let n_b = hex::decode(N_HEX).unwrap();
        assert!(client
            .process_challenge("u", "p", b"salt", 1000, &n_b, "s2k")
            .is_err());

        let valid_b = [1u8; 256];
        assert!(client
            .process_challenge("u", "p", b"salt", 0, &valid_b, "s2k")
            .is_err());
        assert!(client
            .process_challenge(
                "u",
                "p",
                b"salt",
                MAX_SRP_ITERATIONS + 1,
                &valid_b,
                "s2k"
            )
            .is_err());
        assert!(client
            .process_challenge("u", "p", b"salt", 1000, &valid_b, "unknown")
            .is_err());
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
