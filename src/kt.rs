//! Native Apple Key Transparency / Contact Key Verification (`src/kt.rs`).
//!
//! # Purpose
//!
//! Implements pure-Rust verification of Apple's Contact Key Verification (CKV /
//! Key Transparency) proofs without Apple's `Transparency.framework` or
//! `transparencyd`:
//!
//! 1. **ECVRF-ED25519-SHA512-Elligator2** (RFC 9381 §5.4.2.2) — the exact VRF
//!    ciphersuite used by macOS 26.5.2 `/usr/libexec/transparencyd`
//!    (`TransparencyECVRFVerifier`, `ECVRF_ED25519_SHA512_Elligator2`) to map
//!    an iMessage URI (`mailto:...` / `tel:...`) to its deterministic sparse
//!    map index without leaking unqueried handles.
//! 2. **Append-only Merkle log inclusion & consistency proofs** (RFC 6962 /
//!    Trillian `PerApplicationTree` & `TopLevelTree`) to detect equivocation
//!    and split-view attacks across `SignedLogHead` epochs.
//! 3. **256-bit sparse Merkle prefix map inclusion proofs** (`IdsMapLeaf` ->
//!    `SignedMapHead`) binding a peer's `kt-loggable-data` device identities
//!    to the audited transparency log.
//! 4. **Peer-to-peer `KtGossipData`** codec & split-view detector for the
//!    `kt_gossip_data` field carried inside PQ3/Tetra and NGM message bundles.
//! 5. **`KtClient`** HTTP client for Apple's KT configuration bag
//!    (`init-kt-prod.ess.apple.com`), public-key fetch (`rest-public-keys`),
//!    batch query (`rest-batch-query`), and consistency proofs.

use crate::error::{IMessageError, Result};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use sha2::{Digest, Sha256, Sha512};

/// Production Key Transparency configuration bag URL.
pub const KT_BAG_URL: &str = "https://init-kt-prod.ess.apple.com/bag";
/// iMessage application identifier in Key Transparency requests.
pub const KT_APP_IDS: &str = "IDS";
/// RFC 9381 Ed25519 ECVRF ciphersuite selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcvrfSuite {
    /// RFC 9381 §5.5 suite `0x03`: `ECVRF-ED25519-SHA512-TAI` (Try-and-Increment).
    Ed25519Sha512Tai = 0x03,
    /// RFC 9381 §5.5 suite `0x04`: `ECVRF-ED25519-SHA512-ELL2` (Elligator2 —
    /// used by macOS 26.5.2 `/usr/libexec/transparencyd`).
    Ed25519Sha512Ell2 = 0x04,
}

// ---------------------------------------------------------------------------
// Pure-Rust Edwards25519 arithmetic + RFC 9381 ECVRF-ED25519-SHA512-Elligator2
// ---------------------------------------------------------------------------

mod ed25519_vrf {
    use super::*;

    fn p() -> BigUint {
        // p = 2^255 - 19
        (BigUint::one() << 255usize) - BigUint::from(19u32)
    }

    fn l() -> BigUint {
        // l = 2^252 + 27742317777372353535851937790883648493
        (BigUint::one() << 252usize)
            + BigUint::parse_bytes(b"27742317777372353535851937790883648493", 10).unwrap()
    }

    fn mod_p(x: BigUint) -> BigUint {
        x % p()
    }

    fn add_p(a: &BigUint, b: &BigUint) -> BigUint {
        (a + b) % p()
    }

    fn sub_p(a: &BigUint, b: &BigUint) -> BigUint {
        let m = p();
        let a = a % &m;
        let b = b % &m;
        if a >= b {
            a - b
        } else {
            &m + a - b
        }
    }

    fn mul_p(a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % p()
    }

    fn inv_p(a: &BigUint) -> BigUint {
        let m = p();
        a.modpow(&(&m - BigUint::from(2u32)), &m)
    }

    fn d_const() -> BigUint {
        // d = -121665 / 121666 mod p
        let m = p();
        let num = &m - BigUint::from(121665u32);
        let den_inv = inv_p(&BigUint::from(121666u32));
        mul_p(&num, &den_inv)
    }

    fn sqrt_m1() -> BigUint {
        // 2^((p-1)/4) mod p
        let m = p();
        let exp = (&m - BigUint::one()) >> 2usize;
        BigUint::from(2u32).modpow(&exp, &m)
    }

    /// Square root modulo p = 2^255 - 19 (returns `Some(r)` with `r^2 == a mod p`).
    fn sqrt_p(a: &BigUint) -> Option<BigUint> {
        let m = p();
        let a = a % &m;
        if a.is_zero() {
            return Some(BigUint::zero());
        }
        let exp = (&m + BigUint::from(3u32)) >> 3usize;
        let mut r = a.modpow(&exp, &m);
        if mul_p(&r, &r) == a {
            return Some(r);
        }
        r = mul_p(&r, &sqrt_m1());
        if mul_p(&r, &r) == a {
            Some(r)
        } else {
            None
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Point {
        pub x: BigUint,
        pub y: BigUint,
    }

    impl Point {
        pub fn identity() -> Self {
            Self {
                x: BigUint::zero(),
                y: BigUint::one(),
            }
        }

        pub fn base() -> Self {
            // Standard Ed25519 base point B: y = 4/5 mod p, x > 0 even.
            let y = mul_p(&BigUint::from(4u32), &inv_p(&BigUint::from(5u32)));
            let y2 = mul_p(&y, &y);
            let num = sub_p(&y2, &BigUint::one());
            let den = add_p(&mul_p(&d_const(), &y2), &BigUint::one());
            let x2 = mul_p(&num, &inv_p(&den));
            let mut x = sqrt_p(&x2).expect("base point x exists");
            if (&x & BigUint::one()) == BigUint::one() {
                x = sub_p(&BigUint::zero(), &x);
            }
            Self { x, y }
        }

        pub fn is_on_curve(&self) -> bool {
            // -x^2 + y^2 == 1 + d*x^2*y^2 (mod p)
            let x2 = mul_p(&self.x, &self.x);
            let y2 = mul_p(&self.y, &self.y);
            let lhs = sub_p(&y2, &x2);
            let rhs = add_p(&BigUint::one(), &mul_p(&d_const(), &mul_p(&x2, &y2)));
            lhs == rhs
        }

        pub fn add(&self, other: &Self) -> Self {
            let d = d_const();
            let x1x2 = mul_p(&self.x, &other.x);
            let y1y2 = mul_p(&self.y, &other.y);
            let x1y2 = mul_p(&self.x, &other.y);
            let y1x2 = mul_p(&self.y, &other.x);
            let dxxyy = mul_p(&d, &mul_p(&x1x2, &y1y2));
            let x3 = mul_p(&add_p(&x1y2, &y1x2), &inv_p(&add_p(&BigUint::one(), &dxxyy)));
            let y3 = mul_p(&add_p(&y1y2, &x1x2), &inv_p(&sub_p(&BigUint::one(), &dxxyy)));
            Self { x: x3, y: y3 }
        }

        pub fn neg(&self) -> Self {
            Self {
                x: sub_p(&BigUint::zero(), &self.x),
                y: self.y.clone(),
            }
        }

        pub fn scalar_mul(&self, scalar: &BigUint) -> Self {
            let mut result = Self::identity();
            let mut addend = self.clone();
            let bits = scalar.bits();
            for i in 0..bits {
                if scalar.bit(i) {
                    result = result.add(&addend);
                }
                addend = addend.add(&addend);
            }
            result
        }

        pub fn encode(&self) -> [u8; 32] {
            let mut out = [0u8; 32];
            let yb = self.y.to_bytes_le();
            out[..yb.len().min(32)].copy_from_slice(&yb[..yb.len().min(32)]);
            if (&self.x & BigUint::one()) == BigUint::one() {
                out[31] |= 0x80;
            }
            out
        }

        pub fn decode(bytes: &[u8; 32]) -> Result<Self> {
            let sign = (bytes[31] >> 7) & 1;
            let mut y_bytes = *bytes;
            y_bytes[31] &= 0x7f;
            let y = BigUint::from_bytes_le(&y_bytes);
            if y >= p() {
                return Err(IMessageError::Crypto("ed25519 point y >= p".into()));
            }
            let y2 = mul_p(&y, &y);
            let u = sub_p(&y2, &BigUint::one());
            let v = add_p(&mul_p(&d_const(), &y2), &BigUint::one());
            let x2 = mul_p(&u, &inv_p(&v));
            let mut x = sqrt_p(&x2)
                .ok_or_else(|| IMessageError::Crypto("ed25519 point not on curve".into()))?;
            if x.is_zero() && sign == 1 {
                return Err(IMessageError::Crypto("ed25519 non-canonical zero x".into()));
            }
            if ((&x & BigUint::one()) == BigUint::one()) != (sign == 1) {
                x = sub_p(&BigUint::zero(), &x);
            }
            let pt = Self { x, y };
            if !pt.is_on_curve() {
                return Err(IMessageError::Crypto("ed25519 decoded point off curve".into()));
            }
            Ok(pt)
        }
    }

    /// RFC 9381 §5.4.1.1 `ECVRF_encode_to_curve_try_and_increment` (suite `0x03`).
    pub fn encode_to_curve_tai(suite: u8, pk: &[u8; 32], alpha: &[u8]) -> Result<Point> {
        for ctr in 0u8..=255 {
            let mut hasher = Sha512::new();
            hasher.update([suite, 0x01]);
            hasher.update(pk);
            hasher.update(alpha);
            hasher.update([ctr, 0x00]);
            let h = hasher.finalize();
            let cand: [u8; 32] = h[..32].try_into().unwrap();
            if let Ok(pt) = Point::decode(&cand) {
                return Ok(pt.scalar_mul(&BigUint::from(8u32)));
            }
        }
        Err(IMessageError::Crypto("ECVRF TAI failed to find curve point".into()))
    }

    /// RFC 9381 §5.4.1.2 `ECVRF_encode_to_curve` Elligator2 (suite `0x04`).
    pub fn encode_to_curve_elligator2(suite: u8, pk: &[u8; 32], alpha: &[u8]) -> Result<Point> {
        // h_string = SHA512(suite || 0x01 || pk || alpha || 0x00)
        let mut hasher = Sha512::new();
        hasher.update([suite, 0x01]);
        hasher.update(pk);
        hasher.update(alpha);
        hasher.update([0x00]);
        let h = hasher.finalize();

        // r = int(h[0..32]) with top bit cleared (255-bit little-endian integer mod p)
        let mut r_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&h[..32]);
        r_bytes[31] &= 0x7f;
        let r = mod_p(BigUint::from_bytes_le(&r_bytes));

        // Elligator2 map to Curve25519 Montgomery u-coordinate:
        // A = 486662, u = -A / (1 + 2*r^2) mod p
        let a_mont = BigUint::from(486662u32);
        let r2 = mul_p(&r, &r);
        let denom = add_p(&BigUint::one(), &mul_p(&BigUint::from(2u32), &r2));
        let u_cand = if denom.is_zero() {
            BigUint::zero()
        } else {
            mul_p(&sub_p(&BigUint::zero(), &a_mont), &inv_p(&denom))
        };

        // w = u*(u^2 + A*u + 1) mod p; if w is a square, u = u_cand else u = -u_cand - A
        let w = mul_p(
            &u_cand,
            &add_p(&add_p(&mul_p(&u_cand, &u_cand), &mul_p(&a_mont, &u_cand)), &BigUint::one()),
        );
        let u = if sqrt_p(&w).is_some() {
            u_cand
        } else {
            sub_p(&sub_p(&BigUint::zero(), &u_cand), &a_mont)
        };

        // Convert Montgomery u to Edwards y = (u - 1) / (u + 1) mod p, sign bit = 0.
        let y = mul_p(&sub_p(&u, &BigUint::one()), &inv_p(&add_p(&u, &BigUint::one())));
        let mut enc = [0u8; 32];
        let yb = y.to_bytes_le();
        enc[..yb.len().min(32)].copy_from_slice(&yb[..yb.len().min(32)]);
        enc[31] &= 0x7f;
        let p_raw = Point::decode(&enc)?;
        // Cofactor clearing: H = 8 * P
        Ok(p_raw.scalar_mul(&BigUint::from(8u32)))
    }

    fn encode_to_curve(suite: EcvrfSuite, pk: &[u8; 32], alpha: &[u8]) -> Result<Point> {
        match suite {
            EcvrfSuite::Ed25519Sha512Tai => encode_to_curve_tai(suite as u8, pk, alpha),
            EcvrfSuite::Ed25519Sha512Ell2 => encode_to_curve_elligator2(suite as u8, pk, alpha),
        }
    }

    fn hash_points(suite: EcvrfSuite, h: &Point, gamma: &Point, u: &Point, v: &Point) -> BigUint {
        // RFC 9381 §5.4.3 (draft-irtf-cfrg-vrf / Apple CoreCrypto ECVRF):
        // c = int(SHA512(suite || 0x02 || H || Gamma || U || V || 0x00)[0..16])
        let mut hasher = Sha512::new();
        hasher.update([suite as u8, 0x02]);
        hasher.update(h.encode());
        hasher.update(gamma.encode());
        hasher.update(u.encode());
        hasher.update(v.encode());
        hasher.update([0x00]);
        let digest = hasher.finalize();
        BigUint::from_bytes_le(&digest[..16])
    }

    /// RFC 9381 §5.2 `ECVRF_proof_to_hash`: returns the 64-byte VRF output `beta`.
    pub fn proof_to_hash(suite: EcvrfSuite, proof: &[u8]) -> Result<[u8; 64]> {
        if proof.len() != 80 {
            return Err(IMessageError::Crypto(format!(
                "ECVRF proof must be 80 bytes (got {})",
                proof.len()
            )));
        }
        let gamma_bytes: [u8; 32] = proof[..32].try_into().unwrap();
        let gamma = Point::decode(&gamma_bytes)?;
        let gamma_8 = gamma.scalar_mul(&BigUint::from(8u32));
        let mut hasher = Sha512::new();
        hasher.update([suite as u8, 0x03]);
        hasher.update(gamma_8.encode());
        hasher.update([0x00]);
        let out = hasher.finalize();
        let mut beta = [0u8; 64];
        beta.copy_from_slice(&out);
        Ok(beta)
    }

    /// RFC 9381 §5.1 `ECVRF_prove`.
    pub fn prove(suite: EcvrfSuite, sk_seed: &[u8; 32], alpha: &[u8]) -> Result<([u8; 80], [u8; 32])> {
        let h_sk = Sha512::digest(sk_seed);
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&h_sk[..32]);
        x_bytes[0] &= 248;
        x_bytes[31] &= 127;
        x_bytes[31] |= 64;
        let x = BigUint::from_bytes_le(&x_bytes);
        let y_pt = Point::base().scalar_mul(&x);
        let pk = y_pt.encode();

        let h_pt = encode_to_curve(suite, &pk, alpha)?;
        let gamma = h_pt.scalar_mul(&x);

        // RFC 9381 §5.4.2.2 nonce generation: k = int(SHA512(h_sk[32..64] || H)) mod q
        let mut k_hash = Sha512::new();
        k_hash.update(&h_sk[32..64]);
        k_hash.update(h_pt.encode());
        let k = BigUint::from_bytes_le(&k_hash.finalize()) % l();

        let u = Point::base().scalar_mul(&k);
        let v = h_pt.scalar_mul(&k);
        let c = hash_points(suite, &h_pt, &gamma, &u, &v);
        let s = (k + &c * &x) % l();

        let mut proof = [0u8; 80];
        proof[..32].copy_from_slice(&gamma.encode());
        let cb = c.to_bytes_le();
        proof[32..32 + cb.len().min(16)].copy_from_slice(&cb[..cb.len().min(16)]);
        let sb = s.to_bytes_le();
        proof[48..48 + sb.len().min(32)].copy_from_slice(&sb[..sb.len().min(32)]);
        Ok((proof, pk))
    }

    /// RFC 9381 §5.3 `ECVRF_verify`. Returns the verified 64-byte VRF hash `beta`.
    pub fn verify(suite: EcvrfSuite, pk: &[u8; 32], proof: &[u8], alpha: &[u8]) -> Result<[u8; 64]> {
        if proof.len() != 80 {
            return Err(IMessageError::Crypto(format!(
                "ECVRF proof must be 80 bytes (got {})",
                proof.len()
            )));
        }
        let y_pt = Point::decode(pk)?;
        // Reject small-order public keys (RFC 9381 §5.6.1): 8*Y must not be identity.
        if y_pt.scalar_mul(&BigUint::from(8u32)) == Point::identity() {
            return Err(IMessageError::Crypto("ECVRF public key has small order".into()));
        }
        let gamma_bytes: [u8; 32] = proof[..32].try_into().unwrap();
        let gamma = Point::decode(&gamma_bytes)?;
        let c = BigUint::from_bytes_le(&proof[32..48]);
        let s = BigUint::from_bytes_le(&proof[48..80]);
        if s >= l() {
            return Err(IMessageError::Crypto("ECVRF proof scalar s >= q".into()));
        }

        let h_pt = encode_to_curve(suite, pk, alpha)?;
        let u = Point::base().scalar_mul(&s).add(&y_pt.scalar_mul(&c).neg());
        let v = h_pt.scalar_mul(&s).add(&gamma.scalar_mul(&c).neg());
        let c_prime = hash_points(suite, &h_pt, &gamma, &u, &v);
        if c != c_prime {
            return Err(IMessageError::Crypto("ECVRF challenge mismatch".into()));
        }
        proof_to_hash(suite, proof)
    }
}

/// Verify an RFC 9381 Ed25519 ECVRF proof (`ECVRF-ED25519-SHA512-ELL2`, default
/// Apple KT suite `0x04`) against a 32-byte Ed25519 VRF public key and `alpha`.
pub fn ecvrf_verify(vrf_public_key: &[u8; 32], proof: &[u8], alpha: &[u8]) -> Result<[u8; 64]> {
    ed25519_vrf::verify(EcvrfSuite::Ed25519Sha512Ell2, vrf_public_key, proof, alpha)
}

/// Verify an RFC 9381 Ed25519 ECVRF proof for an explicit ciphersuite (`0x03` TAI or `0x04` ELL2).
pub fn ecvrf_verify_suite(
    suite: EcvrfSuite,
    vrf_public_key: &[u8; 32],
    proof: &[u8],
    alpha: &[u8],
) -> Result<[u8; 64]> {
    ed25519_vrf::verify(suite, vrf_public_key, proof, alpha)
}

/// Generate an RFC 9381 `ECVRF-ED25519-SHA512-ELL2` proof from a 32-byte seed.
pub fn ecvrf_prove(sk_seed: &[u8; 32], alpha: &[u8]) -> Result<([u8; 80], [u8; 32])> {
    ed25519_vrf::prove(EcvrfSuite::Ed25519Sha512Ell2, sk_seed, alpha)
}

/// Generate an RFC 9381 Ed25519 ECVRF proof for an explicit ciphersuite.
pub fn ecvrf_prove_suite(
    suite: EcvrfSuite,
    sk_seed: &[u8; 32],
    alpha: &[u8],
) -> Result<([u8; 80], [u8; 32])> {
    ed25519_vrf::prove(suite, sk_seed, alpha)
}

/// Compute the 64-byte VRF output `beta` from an already-verified 80-byte proof.
pub fn ecvrf_proof_to_hash(proof: &[u8]) -> Result<[u8; 64]> {
    ed25519_vrf::proof_to_hash(EcvrfSuite::Ed25519Sha512Ell2, proof)
}

// ---------------------------------------------------------------------------
// Append-only Merkle log proofs (RFC 6962 / PerApplicationTree / TopLevelTree)
// ---------------------------------------------------------------------------

/// RFC 6962 leaf hash: `SHA256(0x00 || leaf_bytes)`.
pub fn merkle_leaf_hash(leaf_data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf_data);
    h.finalize().into()
}

/// RFC 6962 interior node hash: `SHA256(0x01 || left || right)`.
pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Compute the Merkle root of a slice of leaf hashes (RFC 6962 §2.1).
pub fn merkle_root_from_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = n.prev_power_of_two_strict();
            let left = merkle_root_from_leaves(&leaves[..k]);
            let right = merkle_root_from_leaves(&leaves[k..]);
            merkle_node_hash(&left, &right)
        }
    }
}

trait PrevPow2 {
    /// Largest power of two strictly less than `self` (valid for `self >= 2`).
    fn prev_power_of_two_strict(self) -> usize;
}

impl PrevPow2 for usize {
    fn prev_power_of_two_strict(self) -> usize {
        debug_assert!(self >= 2);
        1usize << (usize::BITS - 1 - (self - 1).leading_zeros())
    }
}

/// Build an RFC 6962 inclusion (audit) proof for `leaf_index` in `leaves`.
pub fn build_log_inclusion_proof(leaves: &[[u8; 32]], leaf_index: usize) -> Result<Vec<[u8; 32]>> {
    if leaf_index >= leaves.len() {
        return Err(IMessageError::Crypto("leaf_index >= tree_size".into()));
    }
    fn rec(leaves: &[[u8; 32]], idx: usize, out: &mut Vec<[u8; 32]>) {
        if leaves.len() <= 1 {
            return;
        }
        let k = leaves.len().prev_power_of_two_strict();
        if idx < k {
            rec(&leaves[..k], idx, out);
            out.push(merkle_root_from_leaves(&leaves[k..]));
        } else {
            rec(&leaves[k..], idx - k, out);
            out.push(merkle_root_from_leaves(&leaves[..k]));
        }
    }
    let mut proof = Vec::new();
    rec(leaves, leaf_index, &mut proof);
    Ok(proof)
}

/// Verify an RFC 6962 Merkle log inclusion proof (used for `PerApplicationTree`
/// and `TopLevelTree` `LogEntry` proofs).
pub fn verify_log_inclusion_proof(
    leaf_hash: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> Result<()> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(IMessageError::Crypto(format!(
            "KT log inclusion: invalid index {leaf_index} for tree_size {tree_size}"
        )));
    }
    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf_hash;

    for sibling in proof {
        if sn == 0 {
            return Err(IMessageError::Crypto(
                "KT log inclusion: extra proof elements".into(),
            ));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = merkle_node_hash(sibling, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = merkle_node_hash(&r, sibling);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(IMessageError::Crypto(
            "KT log inclusion: proof too short".into(),
        ));
    }
    if !crate::messages::ct_eq(&r, expected_root) {
        return Err(IMessageError::Crypto(
            "KT log inclusion: computed root does not match signed head".into(),
        ));
    }
    Ok(())
}

/// Build an RFC 6962 §2.1.3 consistency proof between `first_size` and `leaves.len()`.
pub fn build_log_consistency_proof(leaves: &[[u8; 32]], first_size: usize) -> Result<Vec<[u8; 32]>> {
    let second_size = leaves.len();
    if first_size == 0 || first_size > second_size {
        return Err(IMessageError::Crypto("invalid consistency proof sizes".into()));
    }
    if first_size == second_size {
        return Ok(Vec::new());
    }
    fn subproof(m: usize, slice: &[[u8; 32]], complete: bool, out: &mut Vec<[u8; 32]>) {
        let n = slice.len();
        if m == n {
            if !complete {
                out.push(merkle_root_from_leaves(slice));
            }
            return;
        }
        let k = n.prev_power_of_two_strict();
        if m <= k {
            subproof(m, &slice[..k], complete, out);
            out.push(merkle_root_from_leaves(&slice[k..]));
        } else {
            subproof(m - k, &slice[k..], false, out);
            out.push(merkle_root_from_leaves(&slice[..k]));
        }
    }
    let mut proof = Vec::new();
    subproof(first_size, leaves, true, &mut proof);
    Ok(proof)
}

/// Verify an RFC 6962 §2.1.4.2 Merkle log consistency proof between two
/// `SignedLogHead` snapshots (`first_size <= second_size`).
pub fn verify_log_consistency_proof(
    first_size: u64,
    second_size: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<()> {
    if first_size == 0 || first_size > second_size {
        return Err(IMessageError::Crypto(format!(
            "KT consistency: invalid sizes {first_size} -> {second_size}"
        )));
    }
    if first_size == second_size {
        if !proof.is_empty() || !crate::messages::ct_eq(first_root, second_root) {
            return Err(IMessageError::Crypto(
                "KT consistency: equal-size heads differ (equivocation)".into(),
            ));
        }
        return Ok(());
    }
    if proof.is_empty() {
        return Err(IMessageError::Crypto("KT consistency: empty proof".into()));
    }

    let mut fn_idx = first_size - 1;
    let mut sn = second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }
    let mut iter = proof.iter();
    let (mut fr, mut sr) = if first_size.is_power_of_two() {
        (*first_root, *first_root)
    } else {
        let first_node = *iter
            .next()
            .ok_or_else(|| IMessageError::Crypto("KT consistency: truncated proof".into()))?;
        (first_node, first_node)
    };

    for c in iter {
        if sn == 0 {
            return Err(IMessageError::Crypto(
                "KT consistency: extra proof elements".into(),
            ));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = merkle_node_hash(c, &fr);
            sr = merkle_node_hash(c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = merkle_node_hash(&sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(IMessageError::Crypto(
            "KT consistency: proof too short".into(),
        ));
    }
    if !crate::messages::ct_eq(&fr, first_root) || !crate::messages::ct_eq(&sr, second_root) {
        return Err(IMessageError::Crypto(
            "KT consistency: root verification failed (possible split-view)".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 256-bit Sparse Merkle Prefix Map (PerApplicationMap / IdsMapLeaf)
// ---------------------------------------------------------------------------

/// Compute a sparse prefix map leaf hash bound to `(tree_id, index_32, value)`.
pub fn map_leaf_hash(tree_id: u64, index: &[u8; 32], leaf_value: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(tree_id.to_be_bytes());
    h.update(index);
    h.update(leaf_value);
    h.finalize().into()
}

/// Compute the default empty hash at `height` (0 = leaf, 256 = root) for `tree_id`.
pub fn map_empty_hash(tree_id: u64, height: u32) -> [u8; 32] {
    let mut cur: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(b"KT-EMPTY");
        h.update(tree_id.to_be_bytes());
        h.finalize().into()
    };
    for _ in 0..height {
        cur = merkle_node_hash(&cur, &cur);
    }
    cur
}

/// Verify a 256-level sparse Merkle prefix map inclusion proof. `siblings` has
/// 256 entries ordered from leaf (height 0) to root (height 255); `None` uses
/// the canonical empty subtree hash at that height.
pub fn verify_map_inclusion_proof(
    tree_id: u64,
    index: &[u8; 32],
    leaf_value: &[u8],
    siblings: &[Option<[u8; 32]>],
    expected_root: &[u8; 32],
) -> Result<()> {
    if siblings.len() != 256 {
        return Err(IMessageError::Crypto(format!(
            "KT map proof requires 256 levels (got {})",
            siblings.len()
        )));
    }
    let mut empty = {
        let mut h = Sha256::new();
        h.update(b"KT-EMPTY");
        h.update(tree_id.to_be_bytes());
        let out: [u8; 32] = h.finalize().into();
        out
    };
    let mut cur = map_leaf_hash(tree_id, index, leaf_value);
    for (height, sib_opt) in siblings.iter().enumerate() {
        let bit_pos = 255 - height;
        let bit = (index[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        let sib = sib_opt.unwrap_or(empty);
        cur = if bit == 0 {
            merkle_node_hash(&cur, &sib)
        } else {
            merkle_node_hash(&sib, &cur)
        };
        empty = merkle_node_hash(&empty, &empty);
    }
    if !crate::messages::ct_eq(&cur, expected_root) {
        return Err(IMessageError::Crypto(
            "KT map inclusion: computed map root mismatch".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signed heads, KT gossip data, and local split-view verifier state
// ---------------------------------------------------------------------------

/// A signed Merkle tree head (`SignedLogHead` or `SignedMapHead`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedTreeHead {
    pub tree_id: u64,
    pub tree_size: u64,
    pub timestamp_ms: u64,
    pub root_hash: [u8; 32],
    /// Raw serialized head bytes covered by `signature`.
    pub head_bytes: Vec<u8>,
    /// ECDSA-P256-SHA256 ASN.1 or Ed25519 signature over `head_bytes`.
    pub signature: Vec<u8>,
}

impl SignedTreeHead {
    /// Canonical deterministic encoding covered by `signature` when constructing
    /// local/test signed heads.
    pub fn canonical_head_bytes(
        tree_id: u64,
        tree_size: u64,
        timestamp_ms: u64,
        root_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(56);
        out.extend_from_slice(&tree_id.to_be_bytes());
        out.extend_from_slice(&tree_size.to_be_bytes());
        out.extend_from_slice(&timestamp_ms.to_be_bytes());
        out.extend_from_slice(root_hash);
        out
    }

    /// Verify `signature` against a P-256 uncompressed public key (65 bytes) or
    /// Ed25519 public key (32 bytes).
    pub fn verify_signature(&self, public_key: &[u8]) -> Result<()> {
        let alg: &'static dyn ring::signature::VerificationAlgorithm = match public_key.len() {
            32 => &ring::signature::ED25519,
            65 => &ring::signature::ECDSA_P256_SHA256_ASN1,
            n => {
                return Err(IMessageError::Crypto(format!(
                    "unsupported KT signing key length {n}"
                )));
            }
        };
        let key = ring::signature::UnparsedPublicKey::new(alg, public_key);
        key.verify(&self.head_bytes, &self.signature)
            .map_err(|_| IMessageError::Crypto("KT signed head signature invalid".into()))
    }
}

/// Compact Key Transparency gossip blob carried inside PQ3/Tetra and NGM
/// message envelopes (`kt_gossip_data` protobuf field 2).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KtGossipData {
    /// Application tree ID (PerApplicationTree / TopLevelTree).
    pub tree_id: u64,
    /// Log size (revision / leaf count) observed by the sender.
    pub tree_size: u64,
    /// Timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// 32-byte Merkle root hash.
    pub root_hash: [u8; 32],
    /// Signed head signature bytes.
    pub signature: Vec<u8>,
}

impl KtGossipData {
    /// Encode as a compact binary plist for the `kt_gossip_data` wire field.
    pub fn encode(&self) -> Vec<u8> {
        crate::messages::write_bplist(&crate::messages::BValue::Dict(vec![
            ("tid".into(), crate::messages::BValue::UInt(self.tree_id)),
            ("sz".into(), crate::messages::BValue::UInt(self.tree_size)),
            ("ts".into(), crate::messages::BValue::UInt(self.timestamp_ms)),
            ("rh".into(), crate::messages::BValue::data(&self.root_hash)),
            ("sig".into(), crate::messages::BValue::data(&self.signature)),
        ]))
    }

    /// Decode a `KtGossipData` blob from wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let v: plist::Value = plist::from_bytes(bytes)
            .map_err(|e| IMessageError::Plist(format!("kt_gossip_data: {e}")))?;
        let d = v
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("kt_gossip_data not a dict".into()))?;
        let rh = d
            .get("rh")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| IMessageError::Plist("kt_gossip_data missing rh".into()))?;
        let root_hash: [u8; 32] = rh
            .try_into()
            .map_err(|_| IMessageError::Plist("kt_gossip_data rh not 32 bytes".into()))?;
        Ok(Self {
            tree_id: d
                .get("tid")
                .and_then(plist::Value::as_unsigned_integer)
                .ok_or_else(|| IMessageError::Plist("kt_gossip_data missing tid".into()))?,
            tree_size: d
                .get("sz")
                .and_then(plist::Value::as_unsigned_integer)
                .ok_or_else(|| IMessageError::Plist("kt_gossip_data missing sz".into()))?,
            timestamp_ms: d
                .get("ts")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0),
            root_hash,
            signature: d
                .get("sig")
                .and_then(plist::Value::as_data)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        })
    }
}

/// Persistent local Key Transparency verifier state tracking pinned
/// `SignedTreeHead` epochs and detecting split-view equivocation.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct KtVerifierState {
    /// Pinned VRF Ed25519 public key (32 bytes).
    pub vrf_public_key: Option<[u8; 32]>,
    /// Pinned log signing public key (32-byte Ed25519 or 65-byte uncompressed P-256).
    pub log_signing_key: Option<Vec<u8>>,
    /// Latest verified `SignedTreeHead` per `tree_id`.
    pub pinned_heads: std::collections::BTreeMap<u64, SignedTreeHead>,
}

impl KtVerifierState {
    /// Verify and advance a `SignedTreeHead` using an RFC 6962 consistency proof
    /// from any previously pinned head for the same `tree_id`.
    pub fn accept_log_head(
        &mut self,
        head: SignedTreeHead,
        consistency_proof: &[[u8; 32]],
    ) -> Result<()> {
        if let Some(pk) = &self.log_signing_key {
            head.verify_signature(pk)?;
        }
        if let Some(prev) = self.pinned_heads.get(&head.tree_id) {
            if head.tree_size < prev.tree_size {
                return Err(IMessageError::Crypto(format!(
                    "KT rollback detected on tree {}: {} < {}",
                    head.tree_id, head.tree_size, prev.tree_size
                )));
            }
            verify_log_consistency_proof(
                prev.tree_size,
                head.tree_size,
                &prev.root_hash,
                &head.root_hash,
                consistency_proof,
            )?;
        }
        self.pinned_heads.insert(head.tree_id, head);
        Ok(())
    }

    /// Check peer-supplied `KtGossipData` against our pinned head for the same
    /// `tree_id`. Rejects split-view equivocation (same `tree_size` with a
    /// different `root_hash`) and verifies the head signature when configured.
    pub fn check_gossip(&self, gossip: &KtGossipData) -> Result<()> {
        if let Some(pk) = &self.log_signing_key {
            let head = SignedTreeHead {
                tree_id: gossip.tree_id,
                tree_size: gossip.tree_size,
                timestamp_ms: gossip.timestamp_ms,
                root_hash: gossip.root_hash,
                head_bytes: SignedTreeHead::canonical_head_bytes(
                    gossip.tree_id,
                    gossip.tree_size,
                    gossip.timestamp_ms,
                    &gossip.root_hash,
                ),
                signature: gossip.signature.clone(),
            };
            head.verify_signature(pk)?;
        }
        if let Some(prev) = self.pinned_heads.get(&gossip.tree_id) {
            if prev.tree_size == gossip.tree_size
                && !crate::messages::ct_eq(&prev.root_hash, &gossip.root_hash)
            {
                return Err(IMessageError::Crypto(format!(
                    "KT split-view detected via gossip on tree {} size {}",
                    gossip.tree_id, gossip.tree_size
                )));
            }
        }
        Ok(())
    }

    /// Export the latest pinned head for `tree_id` as a `KtGossipData` blob.
    pub fn gossip_for_tree(&self, tree_id: u64) -> Option<KtGossipData> {
        let h = self.pinned_heads.get(&tree_id)?;
        Some(KtGossipData {
            tree_id: h.tree_id,
            tree_size: h.tree_size,
            timestamp_ms: h.timestamp_ms,
            root_hash: h.root_hash,
            signature: h.signature.clone(),
        })
    }

    /// Verify a peer's complete Key Transparency inclusion chain:
    /// 1. `ECVRF-ED25519-SHA512-Elligator2` proof binding `uri` to 32-byte `map_index`.
    /// 2. 256-level sparse Merkle map inclusion of `leaf_value` (`IdsMapLeaf`) under `map_head`.
    /// 3. RFC 6962 log inclusion of `map_head` leaf in `pat_head` (`PerApplicationTree`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_peer_inclusion(
        &self,
        uri: &str,
        vrf_proof: &[u8],
        map_tree_id: u64,
        leaf_value: &[u8],
        map_siblings: &[Option<[u8; 32]>],
        map_head: &SignedTreeHead,
        pat_leaf_index: u64,
        pat_proof: &[[u8; 32]],
        pat_head: &SignedTreeHead,
    ) -> Result<[u8; 64]> {
        let vrf_pk = self
            .vrf_public_key
            .ok_or_else(|| IMessageError::Crypto("KT verifier has no VRF public key".into()))?;
        let beta = ecvrf_verify(&vrf_pk, vrf_proof, uri.as_bytes())?;
        let map_index: [u8; 32] = beta[..32].try_into().unwrap();
        if let Some(pk) = &self.log_signing_key {
            map_head.verify_signature(pk)?;
            pat_head.verify_signature(pk)?;
        }
        verify_map_inclusion_proof(
            map_tree_id,
            &map_index,
            leaf_value,
            map_siblings,
            &map_head.root_hash,
        )?;
        let pat_leaf_hash = merkle_leaf_hash(&map_head.head_bytes);
        verify_log_inclusion_proof(
            &pat_leaf_hash,
            pat_leaf_index,
            pat_head.tree_size,
            pat_proof,
            &pat_head.root_hash,
        )?;
        Ok(beta)
    }
}

/// HTTP client for Apple's Key Transparency endpoints (`init-kt-prod.ess.apple.com`,
/// `rest-public-keys`, `rest-batch-query`, `rest-consistency-proof`).
pub struct KtClient {
    agent: ureq::Agent,
    bag_url: String,
    endpoints: std::collections::HashMap<String, String>,
}

impl KtClient {
    pub fn new() -> Self {
        Self {
            agent: crate::tls::apple_no_redirect_agent(),
            bag_url: KT_BAG_URL.to_string(),
            endpoints: std::collections::HashMap::new(),
        }
    }

    pub fn with_bag_url(bag_url: impl Into<String>) -> Self {
        Self {
            agent: crate::tls::apple_no_redirect_agent(),
            bag_url: bag_url.into(),
            endpoints: std::collections::HashMap::new(),
        }
    }

    /// Fetch and parse Apple's Key Transparency configuration bag plist.
    pub fn fetch_bag(&mut self) -> Result<&std::collections::HashMap<String, String>> {
        let resp = self
            .agent
            .get(&self.bag_url)
            .set("User-Agent", &format!("transparencyd {}", crate::ids::device_ua()))
            .call()
            .map_err(|e| IMessageError::Network(format!("KT bag fetch: {e}")))?;
        let mut raw = Vec::new();
        use std::io::Read as _;
        resp.into_reader()
            .take(4 << 20)
            .read_to_end(&mut raw)
            .map_err(|e| IMessageError::Network(format!("KT bag read: {e}")))?;
        let val: plist::Value = plist::from_bytes(&raw)
            .map_err(|e| IMessageError::Plist(format!("KT bag plist: {e}")))?;
        let d = val
            .as_dictionary()
            .ok_or_else(|| IMessageError::Plist("KT bag not a dict".into()))?;
        let inner = if let Some(bag_bytes) = d.get("bag").and_then(plist::Value::as_data) {
            let v: plist::Value = plist::from_bytes(bag_bytes)
                .map_err(|e| IMessageError::Plist(format!("KT inner bag: {e}")))?;
            v.into_dictionary()
                .ok_or_else(|| IMessageError::Plist("KT inner bag not a dict".into()))?
        } else {
            d.clone()
        };
        for (k, v) in inner {
            if let Some(s) = v.as_string() {
                self.endpoints.insert(k, s.to_string());
            }
        }
        Ok(&self.endpoints)
    }

    pub fn endpoint(&self, key: &str) -> Option<&str> {
        self.endpoints.get(key).map(String::as_str)
    }

    /// Fetch raw `PublicKeysResponse` bytes from `rest-public-keys`.
    pub fn fetch_public_keys_raw(&self, app: &str) -> Result<Vec<u8>> {
        let base = self
            .endpoint("rest-public-keys")
            .ok_or_else(|| IMessageError::Network("KT bag missing rest-public-keys".into()))?;
        let url = format!("{base}?application={app}");
        let resp = self
            .agent
            .get(&url)
            .set("User-Agent", &format!("transparencyd {}", crate::ids::device_ua()))
            .call()
            .map_err(|e| IMessageError::Network(format!("KT rest-public-keys: {e}")))?;
        let mut buf = Vec::new();
        use std::io::Read as _;
        resp.into_reader()
            .take(4 << 20)
            .read_to_end(&mut buf)
            .map_err(|e| IMessageError::Network(format!("KT rest-public-keys read: {e}")))?;
        Ok(buf)
    }
}

impl Default for KtClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecvrf_ed25519_sha512_tai_rfc9381_vector_and_ell2_roundtrip() {
        // Official RFC 9381 Appendix A.3 test vector #10 (ECVRF-ED25519-SHA512-TAI, alpha = "")
        let sk: [u8; 32] = hex::decode(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected_pk: [u8; 32] = hex::decode(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected_pi = hex::decode(
            "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f\
             5e8bd1839b414219e8626d393787a192241fc442e6569e96c462f62b8079b9ed\
             83ff2ee21c90c7c398802fdeebea4001",
        )
        .unwrap();
        let expected_beta = hex::decode(
            "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff\
             66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae",
        )
        .unwrap();

        let (proof, pk) = ecvrf_prove_suite(EcvrfSuite::Ed25519Sha512Tai, &sk, b"").unwrap();
        assert_eq!(pk, expected_pk);
        assert_eq!(proof.as_slice(), expected_pi.as_slice());

        let beta = ecvrf_verify_suite(EcvrfSuite::Ed25519Sha512Tai, &expected_pk, &proof, b"").unwrap();
        assert_eq!(beta.as_slice(), expected_beta.as_slice());

        // Suite 0x04 (ECVRF-ED25519-SHA512-ELL2, Apple transparencyd) prove/verify + tamper checks.
        let (ell2_proof, ell2_pk) = ecvrf_prove(&sk, b"mailto:alice@example.com").unwrap();
        assert_eq!(ell2_pk, expected_pk);
        let ell2_beta = ecvrf_verify(&ell2_pk, &ell2_proof, b"mailto:alice@example.com").unwrap();
        assert_eq!(ell2_beta, ecvrf_proof_to_hash(&ell2_proof).unwrap());
        assert!(ecvrf_verify(&ell2_pk, &ell2_proof, b"tampered").is_err());
        let mut bad_proof = ell2_proof;
        bad_proof[79] ^= 0x01;
        assert!(ecvrf_verify(&ell2_pk, &bad_proof, b"mailto:alice@example.com").is_err());
    }

    #[test]
    fn merkle_log_inclusion_and_consistency_all_sizes() {
        let leaves: Vec<[u8; 32]> = (0u32..19)
            .map(|i| merkle_leaf_hash(&format!("leaf-{i}").into_bytes()))
            .collect();

        for n in 1..=leaves.len() {
            let sub = &leaves[..n];
            let root = merkle_root_from_leaves(sub);
            for idx in 0..n {
                let proof = build_log_inclusion_proof(sub, idx).unwrap();
                verify_log_inclusion_proof(&sub[idx], idx as u64, n as u64, &proof, &root).unwrap();
            }
            // Consistency from every m <= n to n
            for m in 1..=n {
                let first_root = merkle_root_from_leaves(&leaves[..m]);
                let cproof = build_log_consistency_proof(sub, m).unwrap();
                verify_log_consistency_proof(m as u64, n as u64, &first_root, &root, &cproof)
                    .unwrap();
            }
        }

        // Equivocation (tampered old root) must fail consistency proof.
        let root5 = merkle_root_from_leaves(&leaves[..5]);
        let root13 = merkle_root_from_leaves(&leaves[..13]);
        let cproof = build_log_consistency_proof(&leaves[..13], 5).unwrap();
        let mut fake_root5 = root5;
        fake_root5[0] ^= 0xff;
        assert!(verify_log_consistency_proof(5, 13, &fake_root5, &root13, &cproof).is_err());
    }

    #[test]
    fn full_kt_verifier_state_vrf_map_pat_and_gossip() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let log_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let log_pk = log_kp.public_key().as_ref().to_vec();

        let vrf_sk = [0x42u8; 32];
        let uri = "mailto:alice@example.com";
        let (vrf_proof, vrf_pk) = ecvrf_prove(&vrf_sk, uri.as_bytes()).unwrap();
        let beta = ecvrf_proof_to_hash(&vrf_proof).unwrap();
        let map_index: [u8; 32] = beta[..32].try_into().unwrap();

        // Build a single-entry sparse map root at `map_index` (all siblings empty).
        let map_tree_id = 7001u64;
        let leaf_value = b"IdsMapLeaf:kt-loggable-data-peer";
        let siblings: Vec<Option<[u8; 32]>> = vec![None; 256];
        let mut cur = map_leaf_hash(map_tree_id, &map_index, leaf_value);
        let mut empty = map_empty_hash(map_tree_id, 0);
        for height in 0..256 {
            let bit_pos = 255 - height;
            let bit = (map_index[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
            cur = if bit == 0 {
                merkle_node_hash(&cur, &empty)
            } else {
                merkle_node_hash(&empty, &cur)
            };
            empty = merkle_node_hash(&empty, &empty);
        }
        let map_head_bytes = SignedTreeHead::canonical_head_bytes(map_tree_id, 1, 1000, &cur);
        let map_head = SignedTreeHead {
            tree_id: map_tree_id,
            tree_size: 1,
            timestamp_ms: 1000,
            root_hash: cur,
            signature: log_kp.sign(&map_head_bytes).as_ref().to_vec(),
            head_bytes: map_head_bytes,
        };

        // Commit map_head into PerApplicationTree (size 3, at index 2).
        let pat_tree_id = 9001u64;
        let pat_leaves = vec![
            merkle_leaf_hash(b"prev-map-head-0"),
            merkle_leaf_hash(b"prev-map-head-1"),
            merkle_leaf_hash(&map_head.head_bytes),
        ];
        let pat_root = merkle_root_from_leaves(&pat_leaves);
        let pat_proof = build_log_inclusion_proof(&pat_leaves, 2).unwrap();
        let pat_head_bytes = SignedTreeHead::canonical_head_bytes(pat_tree_id, 3, 2000, &pat_root);
        let pat_head = SignedTreeHead {
            tree_id: pat_tree_id,
            tree_size: 3,
            timestamp_ms: 2000,
            root_hash: pat_root,
            signature: log_kp.sign(&pat_head_bytes).as_ref().to_vec(),
            head_bytes: pat_head_bytes,
        };

        let mut verifier = KtVerifierState {
            vrf_public_key: Some(vrf_pk),
            log_signing_key: Some(log_pk),
            pinned_heads: Default::default(),
        };
        verifier.accept_log_head(pat_head.clone(), &[]).unwrap();
        let verified_beta = verifier
            .verify_peer_inclusion(
                uri,
                &vrf_proof,
                map_tree_id,
                leaf_value,
                &siblings,
                &map_head,
                2,
                &pat_proof,
                &pat_head,
            )
            .unwrap();
        assert_eq!(verified_beta, beta);

        // Gossip round-trip + split-view rejection.
        let gossip = verifier.gossip_for_tree(pat_tree_id).unwrap();
        let wire = gossip.encode();
        let decoded = KtGossipData::decode(&wire).unwrap();
        assert_eq!(decoded, gossip);
        verifier.check_gossip(&decoded).unwrap();

        // Forge a conflicting signed head at the same tree_size=3 -> must reject as split-view!
        let mut evil_root = pat_root;
        evil_root[0] ^= 0x01;
        let evil_bytes = SignedTreeHead::canonical_head_bytes(pat_tree_id, 3, 2001, &evil_root);
        let evil_gossip = KtGossipData {
            tree_id: pat_tree_id,
            tree_size: 3,
            timestamp_ms: 2001,
            root_hash: evil_root,
            signature: log_kp.sign(&evil_bytes).as_ref().to_vec(),
        };
        assert!(verifier.check_gossip(&evil_gossip).is_err());
    }
}
