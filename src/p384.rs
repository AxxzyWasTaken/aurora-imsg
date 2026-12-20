//! Minimal P-384 (secp384r1) ECDH for the iCloud Keychain recovery paths.
//!
//! # Purpose
//!
//! Point arithmetic for the iCloud Keychain IES ciphertext decrypt and for
//! escrow-enrollment key checks. Affine coordinates over num-bigint (no
//! new dependency), same construction as p256.rs. Only what the consumers
//! need: scalar multiplication, the ECDH shared x-coordinate, and the
//! Apple X9.63 EC key-blob unwrapping in [`priv_scalar_from_apple`].
//!
//! # Apple original
//!
//! Apple stores these EC private keys as X9.63 blobs
//! (0x04 || x(48) || y(48) || private scalar(48) = 145 bytes); the scalar
//! sits in the trailing 48 bytes. Consumers: [`crate::keychain_recovery`]
//! (signing/encryption keys of the recovered keychain),
//! [`crate::escrow_enroll`], [`crate::nsarchive`], and
//! [`crate::octagon_join`].
//!
//! # Validation
//!
//! Inline unit tests only: G on-curve, scalar 1 yields G, ECDH symmetry,
//! and reference vectors computed with the Python `cryptography` package
//! (SECP384R1 public point and shared secret).

use crate::error::{IMessageError, Result};
use num_bigint::BigUint;

/// p = 2^384 - 2^128 - 2^96 + 2^32 - 1
fn p() -> BigUint {
    BigUint::parse_bytes(
        b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        16,
    )
    .unwrap()
}

/// a = -3 (mod p)
fn a_coeff() -> BigUint {
    p() - BigUint::from(3u32)
}

/// b coefficient.
fn b_coeff() -> BigUint {
    BigUint::parse_bytes(
        b"b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        16,
    )
    .unwrap()
}

/// A curve point; None = the point at infinity.
type Point = Option<(BigUint, BigUint)>;

fn fe_mod(x: &BigUint) -> BigUint {
    x % p()
}

fn fe_inv(x: &BigUint) -> BigUint {
    // inverse via Fermat: x^(p-2) mod p
    let pm2 = p() - BigUint::from(2u32);
    x.modpow(&pm2, &p())
}

fn fe_sub(a: &BigUint, b: &BigUint) -> BigUint {
    let p = p();
    (a + &p - (b % &p)) % &p
}

fn point_double(pt: &Point) -> Point {
    let (x, y) = pt.clone()?;
    if y == BigUint::from(0u32) {
        return None;
    }
    let p = p();
    // lambda = (3x^2 + a) / (2y)
    let three = BigUint::from(3u32);
    let num = fe_mod(&(three * fe_mod(&(&x * &x)) + a_coeff()));
    let den = fe_inv(&fe_mod(&(BigUint::from(2u32) * &y)));
    let lambda = fe_mod(&(num * den));
    let x3 = fe_sub(&fe_mod(&(&lambda * &lambda)), &fe_mod(&(BigUint::from(2u32) * &x)));
    let y3 = fe_sub(&fe_mod(&(&lambda * &fe_sub(&x, &x3))), &y);
    let _ = p;
    Some((x3, y3))
}

fn point_add(p1: &Point, p2: &Point) -> Point {
    let (x1, y1) = match p1 {
        Some(v) => v.clone(),
        None => return p2.clone(),
    };
    let (x2, y2) = match p2 {
        Some(v) => v.clone(),
        None => return p1.clone(),
    };
    if x1 == x2 {
        if fe_mod(&(&y1 + &y2)) == BigUint::from(0u32) {
            return None; // P + (-P) = infinity
        }
        return point_double(p1);
    }
    // lambda = (y2 - y1) / (x2 - x1)
    let num = fe_sub(&y2, &y1);
    let den = fe_inv(&fe_sub(&x2, &x1));
    let lambda = fe_mod(&(num * den));
    let x3 = fe_sub(&fe_sub(&fe_mod(&(&lambda * &lambda)), &x1), &x2);
    let y3 = fe_sub(&fe_mod(&(&lambda * &fe_sub(&x1, &x3))), &y1);
    Some((x3, y3))
}

/// Scalar multiplication k * point (double-and-add, MSB first).
fn scalar_mult(k: &BigUint, pt: &Point) -> Point {
    let mut result: Point = None;
    let addend = pt.clone();
    let bits = k.to_bytes_be();
    for byte in bits {
        for i in (0..8).rev() {
            result = point_double(&result);
            if (byte >> i) & 1 == 1 {
                result = point_add(&result, &addend);
            }
        }
    }
    result
}

/// The P-384 base point G.
pub fn base_point() -> (Vec<u8>, Vec<u8>) {
    let gx = BigUint::parse_bytes(
        b"aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        16,
    )
    .unwrap();
    let gy = BigUint::parse_bytes(
        b"3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        16,
    )
    .unwrap();
    (to48(&gx), to48(&gy))
}

fn to48(x: &BigUint) -> Vec<u8> {
    let b = x.to_bytes_be();
    let mut out = vec![0u8; 48];
    out[48 - b.len().min(48)..].copy_from_slice(&b[b.len().saturating_sub(48)..]);
    out
}

/// Multiply the base point by a scalar; returns the uncompressed public point
/// (0x04 || x || y, 97 bytes). Used to sanity-check derived escrow keys.
pub fn public_from_scalar(scalar: &[u8]) -> Vec<u8> {
    let (gx, gy) = base_point();
    let pt = Some((BigUint::from_bytes_be(&gx), BigUint::from_bytes_be(&gy)));
    let k = BigUint::from_bytes_be(scalar);
    match scalar_mult(&k, &pt) {
        Some((x, y)) => {
            let mut out = vec![0x04u8];
            out.extend_from_slice(&to48(&x));
            out.extend_from_slice(&to48(&y));
            out
        }
        None => vec![],
    }
}

/// Extract the raw 48-byte private scalar from an Apple X9.63 EC key blob
/// (0x04 || x(48) || y(48) || priv(48) = 145 bytes). Pass-through if already
/// 48 bytes.
pub fn priv_scalar_from_apple(key_data: &[u8]) -> Result<Vec<u8>> {
    if key_data.len() == 48 {
        return Ok(key_data.to_vec());
    }
    if key_data.len() == 145 && key_data[0] == 0x04 {
        return Ok(key_data[97..145].to_vec());
    }
    Err(IMessageError::CloudKit(format!(
        "unexpected EC key_data length {}",
        key_data.len()
    )))
}

/// Validate a peer point: coordinates in [0, p) and on the curve
/// y^2 = x^3 - 3x + b (mod p). Unvalidated peer points enable
/// invalid-curve attacks on ECDH.
pub fn is_on_curve(x: &[u8], y: &[u8]) -> bool {
    let px = BigUint::from_bytes_be(x);
    let py = BigUint::from_bytes_be(y);
    let p = p();
    if px >= p || py >= p {
        return false;
    }
    let lhs = fe_mod(&(&py * &py));
    let rhs = fe_mod(&(fe_mod(&(&px * &px * &px)) + a_coeff() * &px + b_coeff()));
    lhs == rhs
}

/// P-384 ECDH: shared = (private_scalar * peer_public).x, as 48 bytes.
/// `peer_public` is the uncompressed point (0x04 || x || y, 97 bytes).
pub fn ecdh(private_scalar: &[u8], peer_public: &[u8]) -> Result<Vec<u8>> {
    if peer_public.len() != 97 || peer_public[0] != 0x04 {
        return Err(IMessageError::CloudKit("P-384 peer public not uncompressed".into()));
    }
    let x = BigUint::from_bytes_be(&peer_public[1..49]);
    let y = BigUint::from_bytes_be(&peer_public[49..97]);
    if !is_on_curve(&peer_public[1..49], &peer_public[49..97]) {
        return Err(IMessageError::CloudKit("P-384 peer public not on curve".into()));
    }
    let k = BigUint::from_bytes_be(private_scalar);
    match scalar_mult(&k, &Some((x, y))) {
        Some((sx, _)) => Ok(to48(&sx)),
        None => Err(IMessageError::CloudKit("P-384 ECDH produced infinity".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_point_on_curve() {
        // Verify G is on the curve: y^2 == x^3 - 3x + b (mod p)
        let (gx, gy) = base_point();
        let x = BigUint::from_bytes_be(&gx);
        let y = BigUint::from_bytes_be(&gy);
        let b = BigUint::parse_bytes(
            b"b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            16,
        )
        .unwrap();
        let lhs = fe_mod(&(&y * &y));
        let rhs = fe_mod(&(fe_mod(&(&x * &x * &x)) + &a_coeff() * &x + &b));
        assert_eq!(lhs, rhs);
    }

    #[test]
    fn scalar_one_is_base_point() {
        let pub1 = public_from_scalar(&[1u8]);
        let (gx, gy) = base_point();
        let mut expected = vec![0x04u8];
        expected.extend_from_slice(&gx);
        expected.extend_from_slice(&gy);
        assert_eq!(pub1, expected);
    }

    #[test]
    fn ecdh_is_symmetric() {
        // ECDH(a, b*G) == ECDH(b, a*G)
        let a = [0x11u8; 48];
        let b = [0x22u8; 48];
        let a_pub = public_from_scalar(&a);
        let b_pub = public_from_scalar(&b);
        let s1 = ecdh(&a, &b_pub).unwrap();
        let s2 = ecdh(&b, &a_pub).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 48);
    }

    #[test]
    fn p384_matches_reference() {
        // Reference values from Python cryptography (SECP384R1).
        let a = [0x11u8; 48];
        let b = [0x22u8; 48];
        let a_pub = public_from_scalar(&a);
        assert_eq!(
            hex::encode(&a_pub),
            "04386e767ea5cb716c9cd620ff7342129c892a6fccefe612140c80bff59e943468019dda16e5079b0c1d9001d23a624b6dd088d0c3826394194787403e8a7d07e5e22f7e9c0b8e80fa1faff5d28b4bb597b267f0b87023ca61fc8454bddefd2e0e"
        );
        let b_pub = public_from_scalar(&b);
        let shared = ecdh(&a, &b_pub).unwrap();
        assert_eq!(
            hex::encode(&shared),
            "2ac3da23c114b5b1f3aa200cf3c57bebd1b3b880a0e68066ab5d00dda50dcfe6cd03410292346187a84b1f12d53569c0"
        );
    }
}
