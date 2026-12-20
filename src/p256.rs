//! Minimal P-256 (secp256r1) ECDH for the CloudKit/PCS side of the crate.
//!
//! # Purpose
//!
//! Point arithmetic for the RFC 6637 style wrapped zone/record keys that
//! [`crate::pcs_zone`] unwraps, and for the escrow-enrollment public key
//! checks in [`crate::escrow_enroll`]. Affine coordinates over num-bigint
//! (no new dependency). Only what the consumers need: scalar
//! multiplication, x-only point recovery (p % 4 == 3, so a square root is
//! a single modpow), and the ECDH shared x-coordinate.
//!
//! # Relationship to the other P-256 code
//!
//! The messaging layer carries its own P-256 helpers as
//! `crate::messages::p256` (an inline module in `src/messages.rs`) for the
//! NGM identity/encryption paths in `src/ngm.rs` and `src/ngm_ec.rs`.
//! This module is the CloudKit/PCS/escrow implementation; the two are
//! independent by construction.
//!
//! # Validation
//!
//! Inline unit tests only: base-point sanity (scalar 1 yields G), a
//! public-key reference vector computed with the Python `cryptography`
//! package (SECP256R1), and ECDH symmetry across both y parities. No
//! integration fixture; the consumers are exercised through their own
//! paths (`pcs_zone` unwrap, escrow enroll).

use crate::error::{IMessageError, Result};
use num_bigint::BigUint;

/// p = 2^256 - 2^224 + 2^192 + 2^96 - 1
fn p() -> BigUint {
    BigUint::parse_bytes(
        b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        16,
    )
    .unwrap()
}

/// The curve order n.
pub fn order() -> BigUint {
    BigUint::parse_bytes(
        b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        16,
    )
    .unwrap()
}

/// b coefficient.
fn b_coeff() -> BigUint {
    BigUint::parse_bytes(
        b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        16,
    )
    .unwrap()
}

fn a_coeff() -> BigUint {
    p() - BigUint::from(3u32)
}

type Point = Option<(BigUint, BigUint)>;

fn fe_mod(x: &BigUint) -> BigUint {
    x % p()
}

fn fe_inv(x: &BigUint) -> BigUint {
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
    let three = BigUint::from(3u32);
    let num = fe_mod(&(three * fe_mod(&(&x * &x)) + a_coeff()));
    let den = fe_inv(&fe_mod(&(BigUint::from(2u32) * &y)));
    let lambda = fe_mod(&(num * den));
    let x3 = fe_sub(&fe_mod(&(&lambda * &lambda)), &fe_mod(&(BigUint::from(2u32) * &x)));
    let y3 = fe_sub(&fe_mod(&(&lambda * &fe_sub(&x, &x3))), &y);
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
            return None;
        }
        return point_double(p1);
    }
    let num = fe_sub(&y2, &y1);
    let den = fe_inv(&fe_sub(&x2, &x1));
    let lambda = fe_mod(&(num * den));
    let x3 = fe_sub(&fe_sub(&fe_mod(&(&lambda * &lambda)), &x1), &x2);
    let y3 = fe_sub(&fe_mod(&(&lambda * &fe_sub(&x1, &x3))), &y1);
    Some((x3, y3))
}

fn scalar_mult(k: &BigUint, pt: &Point) -> Point {
    let mut result: Point = None;
    let addend = pt.clone();
    for byte in k.to_bytes_be() {
        for i in (0..8).rev() {
            result = point_double(&result);
            if (byte >> i) & 1 == 1 {
                result = point_add(&result, &addend);
            }
        }
    }
    result
}

/// The P-256 base point G as (x, y) 32-byte big-endian coordinates.
pub fn base_point() -> (Vec<u8>, Vec<u8>) {
    let gx = BigUint::parse_bytes(
        b"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        16,
    )
    .unwrap();
    let gy = BigUint::parse_bytes(
        b"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        16,
    )
    .unwrap();
    (to32(&gx), to32(&gy))
}

fn to32(x: &BigUint) -> Vec<u8> {
    let b = x.to_bytes_be();
    let mut out = vec![0u8; 32];
    out[32 - b.len().min(32)..].copy_from_slice(&b[b.len().saturating_sub(32)..]);
    out
}

/// Multiply an arbitrary point (x, y 32-byte pairs) by a scalar.
pub fn scalar_mult_pub(scalar: &[u8], pt: (Vec<u8>, Vec<u8>)) -> Option<(Vec<u8>, Vec<u8>)> {
    let p = Some((BigUint::from_bytes_be(&pt.0), BigUint::from_bytes_be(&pt.1)));
    let k = BigUint::from_bytes_be(scalar);
    scalar_mult(&k, &p).map(|(x, y)| (to32(&x), to32(&y)))
}

/// Add two points given as (x, y) 32-byte pairs; None on infinity/invalid.
pub fn point_add_pub(
    a: (Vec<u8>, Vec<u8>),
    b: (Vec<u8>, Vec<u8>),
) -> Option<(Vec<u8>, Vec<u8>)> {
    let pa = Some((BigUint::from_bytes_be(&a.0), BigUint::from_bytes_be(&a.1)));
    let pb = Some((BigUint::from_bytes_be(&b.0), BigUint::from_bytes_be(&b.1)));
    point_add(&pa, &pb).map(|(x, y)| (to32(&x), to32(&y)))
}

/// The full public point for a scalar as an uncompressed SEC-1 encoding
/// (0x04 || x || y, 65 bytes).
pub fn public_from_scalar(scalar: &[u8]) -> Vec<u8> {
    let (gx, gy) = base_point();
    let pt = Some((BigUint::from_bytes_be(&gx), BigUint::from_bytes_be(&gy)));
    let k = BigUint::from_bytes_be(scalar);
    match scalar_mult(&k, &pt) {
        Some((x, y)) => {
            let mut out = vec![0x04u8];
            out.extend_from_slice(&to32(&x));
            out.extend_from_slice(&to32(&y));
            out
        }
        None => vec![],
    }
}

/// The public point's x-coordinate for a scalar (32 bytes).
pub fn public_x_from_scalar(scalar: &[u8]) -> Vec<u8> {
    let (gx, gy) = base_point();
    let pt = Some((BigUint::from_bytes_be(&gx), BigUint::from_bytes_be(&gy)));
    let k = BigUint::from_bytes_be(scalar);
    match scalar_mult(&k, &pt) {
        Some((x, _)) => to32(&x),
        None => vec![],
    }
}

/// Recover a point from its x-coordinate (both y parities; order follows the curve equation, not sorted).
pub fn point_from_x(x: &[u8]) -> Result<((Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>))> {
    let x = BigUint::from_bytes_be(x);
    let p = p();
    // y^2 = x^3 - 3x + b; p % 4 == 3 so y = (y2)^((p+1)/4)
    let y2 = fe_mod(&(fe_mod(&(&x * &x * &x)) + &a_coeff() * &x + &b_coeff()));
    let exp = (&p + BigUint::from(1u32)) / BigUint::from(4u32);
    let y = y2.modpow(&exp, &p);
    if fe_mod(&(&y * &y)) != y2 {
        return Err(IMessageError::Crypto("P-256 x not on curve".into()));
    }
    let y_neg = fe_sub(&p, &y);
    Ok((
        (to32(&x), to32(&y)),
        (to32(&x), to32(&y_neg)),
    ))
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

/// P-256 ECDH: shared = (private_scalar * peer_public).x, as 32 bytes.
/// `peer_public` is (x, y) coordinates.
pub fn ecdh_xy(private_scalar: &[u8], peer: &(Vec<u8>, Vec<u8>)) -> Result<Vec<u8>> {
    if !is_on_curve(&peer.0, &peer.1) {
        return Err(IMessageError::Crypto("P-256 peer public not on curve".into()));
    }
    let pt = Some((
        BigUint::from_bytes_be(&peer.0),
        BigUint::from_bytes_be(&peer.1),
    ));
    let k = BigUint::from_bytes_be(private_scalar);
    match scalar_mult(&k, &pt) {
        Some((sx, _)) => Ok(to32(&sx)),
        None => Err(IMessageError::Crypto("P-256 ECDH produced infinity".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_one_is_base_point() {
        let x = public_x_from_scalar(&[1u8]);
        let (gx, _) = base_point();
        assert_eq!(x, gx);
    }

    #[test]
    fn p256_matches_reference() {
        // Reference from Python cryptography (SECP256R1): scalar 0x11*32.
        let a = [0x11u8; 32];
        let x = public_x_from_scalar(&a);
        assert_eq!(
            hex::encode(&x),
            "0217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed"
        );
        // ECDH symmetry
        let b = [0x22u8; 32];
        let a_pub_x = public_x_from_scalar(&a);
        let (p1, p2) = point_from_x(&a_pub_x).unwrap();
        let b_pub_x = public_x_from_scalar(&b);
        let (q1, q2) = point_from_x(&b_pub_x).unwrap();
        // one of the parities yields matching shared secrets both directions
        let mut ok = false;
        for pp in [&p1, &p2] {
            for qq in [&q1, &q2] {
                if ecdh_xy(&a, qq).unwrap() == ecdh_xy(&b, pp).unwrap() {
                    ok = true;
                }
            }
        }
        assert!(ok);
    }
}
