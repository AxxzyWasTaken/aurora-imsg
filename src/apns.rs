//! Apple Push Notification service (APNs) packed courier transport (`apsd`)
//! and Albert device activation enrollment (`albert.apple.com`).
//!
//! # Architecture
//!
//! 1. **Pure-Rust RSA (`RsaPrivateKey`)**: RSA-1024/2048 key generation,
//!    PKCS#1 / PKCS#8 / SPKI DER & PEM codecs, CRT private exponentiation with
//!    fault check, PKCS#1 v1.5 (SHA-1 / SHA-256) and RSASSA-PSS (SHA-256)
//!    signing & verification. Required because `ring` rejects 1024-bit RSA
//!    push keys issued by Apple Albert.
//! 2. **Albert Enrollment (`albert_enroll`, `obtain_push_identity`, `PushIdentity`)**:
//!    Builds the Apple Windows activation PKCS#10 CSR and `ActivationInfoXML`
//!    plist, signs it with the FairPlay activation key, extracts the DER push
//!    certificate from `<Protocol>`, and persists `push_identity.json` atomically
//!    with mode `0600`.
//! 3. **`apns-pack-v1` Packed Binary Codec (`SendCache`, `RecvCache`,
//!    `pack_encode`, `pack_decode_packet`, `pack_decode_attr`)**: Complete
//!    implementation of Apple's connection-scoped FIFO key/value compression
//!    grammar with bounded depth, entry count, and packet size checks.
//! 4. **Courier Transport (`Courier`, `CourierLifecycle`)**: TLS 1.2/1.3 mTLS
//!    connection to `<1..50>-courier.push.apple.com:5223` (or `:443`) using
//!    custom RSA-1024 client certificate signing and ALPN `apns-pack-v1`,
//!    supporting Connect (`0x07`), ConnectAck (`0x08`), FilterTopics (`0x09`),
//!    Send/RecvMessage (`0x0A`), Ack (`0x0B`), KeepAlive (`0x0C`/`0x0D`),
//!    NoStorage (`0x0E`), Flush (`0x0F`), TokenGenerate (`0x11`/`0x12`),
//!    SetState (`0x14`), and StatusKit ChannelSubscribe/Unsubscribe (`0x1D`).

use crate::aurora_baa::{resolve_socket_path, AuroraBaaClient, BaaProfile};
use crate::error::{IMessageError, Result};
use base64::Engine as _;
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, Zero};
use rand::RngCore as _;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// Apple Albert device activation endpoint used to mint APNs push certificates.
pub const ALBERT_ACTIVATION_URL: &str =
    "https://albert.apple.com/deviceservices/deviceActivation?device=Windows";



/// Default APNs courier hostname (prefixed with `<1..host_count>-`).
pub const DEFAULT_COURIER_HOSTNAME: &str = "courier.push.apple.com";

/// Default APNs courier host pool size.
pub const DEFAULT_COURIER_HOST_COUNT: u32 = 50;

/// Primary APNs courier TLS port.
pub const COURIER_PORT_PRIMARY: u16 = 5223;

/// Alternate APNs courier TLS port (for networks blocking 5223).
pub const COURIER_PORT_FALLBACK: u16 = 443;

/// Total TCP connect budget across resolved courier socket addresses.
const COURIER_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-address TCP connect cap when DNS returns multiple addresses (e.g. IPv4 + IPv6).
const COURIER_TCP_PER_ADDR_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded timeout for the courier TLS handshake before restoring [`COURIER_IO_TIMEOUT`].
const COURIER_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Steady-state courier socket read/write timeout after TLS handshake completes.
const COURIER_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum distinct courier shards tried per automatic connect call when rotating on failure.
const COURIER_ROTATION_ATTEMPTS: usize = 2;

/// Prime stride against `DEFAULT_COURIER_HOST_COUNT` (50) so consecutive rotations
/// spread across distinct courier shards.
const COURIER_ROTATION_STRIDE: u32 = 17;

/// ALPN protocol offered by packed APNs courier clients.
pub const APNS_ALPN_PACK_V1: &str = "apns-pack-v1";

/// Maximum accepted APNs packed packet body length (4 MiB) to bound memory use.
pub const MAX_PACKET_BODY_LEN: usize = 4 * 1024 * 1024;

/// Maximum accepted HTTP response body from Albert activation (2 MiB).
const MAX_ALBERT_RESPONSE_LEN: usize = 2 * 1024 * 1024;

/// Maximum nesting depth for packed dict/array values.
pub const MAX_PACK_DEPTH: usize = 32;

/// Maximum entry count in a single packed dict/array container.
pub const MAX_PACK_CONTAINER_ENTRIES: usize = 1024;

/// Default FIFO value-cache byte budget for `apns-pack-v1` when server omits explicit limits.
pub const DEFAULT_CACHE_LIMIT: usize = 4096;

/// Fixed rolling FIFO capacity for the `apns-pack-v1` key cache (`0x20` entries, 5-bit direct index `0..=31`).
pub const KCACHE_MAX_ENTRIES: usize = 32;

/// Per-entry HPACK-style byte overhead accounted in the `apns-pack-v1` value cache (`0x20` bytes).
pub const VCACHE_ENTRY_OVERHEAD: usize = 32;

/// Upper bound on negotiated value-cache byte budget to bound per-connection memory.
const MAX_CACHE_LIMIT: usize = 65536;

/// APNs packet command IDs.
pub const CMD_CONNECT: u8 = 0x07;
pub const CMD_CONNECT_ACK: u8 = 0x08;
pub const CMD_FILTER_TOPICS: u8 = 0x09;
pub const CMD_MESSAGE: u8 = 0x0A;
pub const CMD_ACK: u8 = 0x0B;
pub const CMD_KEEPALIVE: u8 = 0x0C;
pub const CMD_KEEPALIVE_ACK: u8 = 0x0D;
pub const CMD_NO_STORAGE: u8 = 0x0E;
pub const CMD_FLUSH: u8 = 0x0F;
pub const CMD_TOKEN_GENERATE: u8 = 0x11;
pub const CMD_TOKEN_GENERATE_ACK: u8 = 0x12;
pub const CMD_SET_STATE: u8 = 0x14;
pub const CMD_CHANNEL_SUBSCRIPTION: u8 = 0x1D;

/// APNs topic for iMessage traffic (`com.apple.madrid`).
pub const TOPIC_MADRID: &str = "com.apple.madrid";

/// APNs topic for private IDS control notifications (`com.apple.private.ids`).
pub const TOPIC_PRIVATE_IDS: &str = "com.apple.private.ids";

/// APNs topic for Group FaceTime / U+1 call signaling (`com.apple.private.alloy.facetime.multi`).
pub const TOPIC_FACETIME_MULTI: &str = "com.apple.private.alloy.facetime.multi";

/// APNs topic for FaceTime video / ESS notifications (`com.apple.private.alloy.facetime.video`).
pub const TOPIC_FACETIME_VIDEO: &str = "com.apple.private.alloy.facetime.video";

/// APNs topic for Apple QuickRelay allocations (`com.apple.private.alloy.quickrelay`).
pub const TOPIC_QUICKRELAY: &str = "com.apple.private.alloy.quickrelay";

/// Default APNs topics subscribed for full iMessage + IDS + FaceTime signaling.
pub const DEFAULT_APNS_TOPICS: &[&str] = &[
    TOPIC_MADRID,
    TOPIC_PRIVATE_IDS,
    TOPIC_FACETIME_MULTI,
    TOPIC_FACETIME_VIDEO,
    TOPIC_QUICKRELAY,
];

/// EMSA-PKCS1-v1_5 DigestInfo prefix for SHA-1 (RFC 8017 §9.2).
const DIGEST_INFO_SHA1: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];

/// EMSA-PKCS1-v1_5 DigestInfo prefix for SHA-256 (RFC 8017 §9.2).
const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// EMSA-PKCS1-v1_5 DigestInfo prefix for SHA-384 (RFC 8017 §9.2).
const DIGEST_INFO_SHA384: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];

/// `rsaEncryption` OID `1.2.840.113549.1.1.1`.
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// `sha256WithRSAEncryption` OID `1.2.840.113549.1.1.11`.
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER helpers (shared across RSA, CSR, and SPKI verification)
// ---------------------------------------------------------------------------

pub(crate) fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    } else if len <= 0xFF_FFFF {
        vec![
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ]
    } else {
        let b = (len as u32).to_be_bytes();
        vec![0x84, b[0], b[1], b[2], b[3]]
    }
}

pub(crate) fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

pub(crate) fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

pub(crate) fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

pub(crate) fn der_integer_biguint(v: &BigUint) -> Vec<u8> {
    let mut bytes = v.to_bytes_be();
    if bytes.is_empty() {
        bytes.push(0);
    }
    if bytes[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(bytes.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(&bytes);
        let out = der_tlv(0x02, &padded);
        padded.zeroize();
        bytes.zeroize();
        return out;
    }
    let out = der_tlv(0x02, &bytes);
    bytes.zeroize();
    out
}

pub(crate) fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

pub(crate) fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub(crate) fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub(crate) fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

/// Read one DER TLV from `input`, advancing `input`. Returns `(tag, content, full_tlv)`.
pub(crate) fn read_der_tlv<'a>(input: &mut &'a [u8]) -> Result<(u8, &'a [u8], &'a [u8])> {
    if input.len() < 2 {
        return Err(IMessageError::Crypto("truncated DER TLV".into()));
    }
    let start = *input;
    let tag = input[0];
    let len_byte = input[1];
    let (hdr_len, content_len) = if len_byte & 0x80 == 0 {
        (2usize, len_byte as usize)
    } else {
        let n = (len_byte & 0x7F) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err(IMessageError::Crypto("invalid DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | (b as usize);
        }
        (2 + n, len)
    };
    let end = hdr_len
        .checked_add(content_len)
        .ok_or_else(|| IMessageError::Crypto("DER length overflow".into()))?;
    if end > input.len() {
        return Err(IMessageError::Crypto("DER content exceeds buffer".into()));
    }
    let content = &input[hdr_len..end];
    let full = &start[..end];
    *input = &input[end..];
    Ok((tag, content, full))
}

fn read_der_biguint(input: &mut &[u8]) -> Result<BigUint> {
    let (tag, content, _) = read_der_tlv(input)?;
    if tag != 0x02 || content.is_empty() {
        return Err(IMessageError::Crypto("expected DER INTEGER".into()));
    }
    if content[0] & 0x80 != 0 {
        return Err(IMessageError::Crypto("negative DER INTEGER".into()));
    }
    let trimmed = if content.len() > 1 && content[0] == 0x00 {
        &content[1..]
    } else {
        content
    };
    Ok(BigUint::from_bytes_be(trimmed))
}

// ---------------------------------------------------------------------------
// Pure-Rust RSA (1024 / 2048+ bits) with CRT and secret zeroization
// ---------------------------------------------------------------------------

/// Pure-Rust RSA private key supporting 1024-bit and 2048-bit (and larger) keys.
///
/// Private key components are cleared on `Drop`. `Debug` redacts all private
/// exponents and prime factors.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    n: BigUint,
    e: BigUint,
    d: BigUint,
    p: BigUint,
    q: BigUint,
    dp: BigUint,
    dq: BigUint,
    qinv: BigUint,
}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        // Overwrite private components with zero on drop.
        self.d = BigUint::zero();
        self.p = BigUint::zero();
        self.q = BigUint::zero();
        self.dp = BigUint::zero();
        self.dq = BigUint::zero();
        self.qinv = BigUint::zero();
    }
}

impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("bits", &self.bit_len())
            .field("d", &"<redacted>")
            .finish()
    }
}

const SMALL_PRIMES: &[u32] = &[
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
    557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659,
    661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797,
    809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929,
    937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
];

fn random_biguint_bits(bits: usize) -> BigUint {
    let byte_len = bits.div_ceil(8);
    let mut buf = vec![0u8; byte_len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let excess = byte_len * 8 - bits;
    if excess > 0 {
        buf[0] &= 0xFFu8 >> excess;
    }
    let val = BigUint::from_bytes_be(&buf);
    buf.zeroize();
    val
}

fn is_probable_prime(n: &BigUint, rounds: usize) -> bool {
    let two = BigUint::from(2u32);
    if *n < two {
        return false;
    }
    if *n == two || *n == BigUint::from(3u32) {
        return true;
    }
    if (n & BigUint::one()).is_zero() {
        return false;
    }
    for &p in SMALL_PRIMES {
        let bp = BigUint::from(p);
        if *n == bp {
            return true;
        }
        if (n % bp).is_zero() {
            return false;
        }
    }

    // Write n - 1 = d * 2^s with d odd.
    let one = BigUint::one();
    let n_minus_1 = n - &one;
    let s = n_minus_1.trailing_zeros().unwrap_or(0);
    let d = &n_minus_1 >> s;
    let bits = n.bits() as usize;

    for _ in 0..rounds {
        let mut a = random_biguint_bits(bits) % (n - BigUint::from(3u32));
        a += &two;
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
            if x == one {
                return false;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn generate_prime(bits: usize) -> BigUint {
    let byte_len = bits.div_ceil(8);
    let top_shift = (bits - 1) % 8;
    let second_shift = if top_shift == 0 { 7 } else { top_shift - 1 };
    let excess = byte_len * 8 - bits;

    loop {
        let mut buf = vec![0u8; byte_len];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        if excess > 0 {
            buf[0] &= 0xFFu8 >> excess;
        }
        // Set top two bits so p * q always has the exact target bit length.
        buf[0] |= 1u8 << top_shift;
        if top_shift == 0 {
            buf[1] |= 1u8 << second_shift;
        } else {
            buf[0] |= 1u8 << second_shift;
        }
        // Force odd.
        *buf.last_mut().unwrap() |= 1;

        let base = BigUint::from_bytes_be(&buf);
        buf.zeroize();

        // Precompute remainders mod small primes and step by +2.
        let mut rems: Vec<u32> = SMALL_PRIMES
            .iter()
            .map(|&p| {
                let r: BigUint = &base % BigUint::from(p);
                r.to_u32_digits().first().copied().unwrap_or(0)
            })
            .collect();

        for step in 0u32..512 {
            let mut divisible = false;
            for (rem, &p) in rems.iter().zip(SMALL_PRIMES.iter()) {
                if *rem == 0 {
                    divisible = true;
                    break;
                }
                let _ = p;
            }
            if !divisible {
                let cand = &base + BigUint::from(step * 2);
                if cand.bits() as usize == bits && is_probable_prime(&cand, 24) {
                    return cand;
                }
            }
            for (rem, &p) in rems.iter_mut().zip(SMALL_PRIMES.iter()) {
                *rem = (*rem + 2) % p;
            }
        }
    }
}

fn modinv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let (mut old_r, mut r) = (
        BigInt::from_biguint(Sign::Plus, a.clone()),
        BigInt::from_biguint(Sign::Plus, m.clone()),
    );
    let (mut old_s, mut s) = (BigInt::one(), BigInt::zero());
    while !r.is_zero() {
        let q = &old_r / &r;
        let next_r = &old_r - &q * &r;
        old_r = r;
        r = next_r;
        let next_s = &old_s - &q * &s;
        old_s = s;
        s = next_s;
    }
    if old_r != BigInt::one() {
        return None;
    }
    let m_int = BigInt::from_biguint(Sign::Plus, m.clone());
    let mut res = old_s % &m_int;
    if res.sign() == Sign::Minus {
        res += &m_int;
    }
    res.to_biguint()
}

fn gcd_biguint(mut a: BigUint, mut b: BigUint) -> BigUint {
    while !b.is_zero() {
        let r = &a % &b;
        a = b;
        b = r;
    }
    a
}

impl RsaPrivateKey {
    /// Generate a fresh RSA private key of `bits` length (e.g. `1024` or `2048`).
    pub fn generate(bits: usize) -> Result<Self> {
        if bits < 512 || bits > 8192 || bits % 2 != 0 {
            return Err(IMessageError::Crypto(format!(
                "unsupported RSA key size {bits}"
            )));
        }
        let e = BigUint::from(65537u32);
        let one = BigUint::one();
        let half = bits / 2;

        loop {
            let mut p = generate_prime(half);
            let mut q = generate_prime(half);
            if p == q {
                continue;
            }
            if p < q {
                std::mem::swap(&mut p, &mut q);
            }
            let n = &p * &q;
            if n.bits() as usize != bits {
                continue;
            }
            let p1 = &p - &one;
            let q1 = &q - &one;
            let g = gcd_biguint(p1.clone(), q1.clone());
            let lambda = (&p1 / &g) * &q1;
            let Some(d) = modinv(&e, &lambda) else {
                continue;
            };
            let dp = &d % &p1;
            let dq = &d % &q1;
            let Some(qinv) = modinv(&q, &p) else {
                continue;
            };
            return Ok(Self {
                n,
                e,
                d,
                p,
                q,
                dp,
                dq,
                qinv,
            });
        }
    }

    /// Parse a PKCS#1 `RSAPrivateKey` DER blob (RFC 8017 Appendix A.1.2).
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self> {
        let mut top = der;
        let (tag, mut seq, _) = read_der_tlv(&mut top)?;
        if tag != 0x30 {
            return Err(IMessageError::Crypto(
                "PKCS#1 RSAPrivateKey must be a SEQUENCE".into(),
            ));
        }
        let _version = read_der_biguint(&mut seq)?;
        let n = read_der_biguint(&mut seq)?;
        let e = read_der_biguint(&mut seq)?;
        let d = read_der_biguint(&mut seq)?;
        let p = read_der_biguint(&mut seq)?;
        let q = read_der_biguint(&mut seq)?;
        let dp = read_der_biguint(&mut seq)?;
        let dq = read_der_biguint(&mut seq)?;
        let qinv = read_der_biguint(&mut seq)?;
        if n.is_zero() || e.is_zero() || d.is_zero() || p.is_zero() || q.is_zero() {
            return Err(IMessageError::Crypto("invalid zero RSA component".into()));
        }
        Ok(Self {
            n,
            e,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
        })
    }

    /// Parse a PKCS#8 `PrivateKeyInfo` DER blob wrapping a PKCS#1 RSA key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let mut top = der;
        let (tag, mut seq, _) = read_der_tlv(&mut top)?;
        if tag != 0x30 {
            return Err(IMessageError::Crypto(
                "PKCS#8 PrivateKeyInfo must be a SEQUENCE".into(),
            ));
        }
        let _ver = read_der_biguint(&mut seq)?;
        let (alg_tag, mut alg_seq, _) = read_der_tlv(&mut seq)?;
        if alg_tag != 0x30 {
            return Err(IMessageError::Crypto(
                "PKCS#8 missing AlgorithmIdentifier".into(),
            ));
        }
        let (oid_tag, oid_bytes, _) = read_der_tlv(&mut alg_seq)?;
        if oid_tag != 0x06 || oid_bytes != OID_RSA_ENCRYPTION {
            return Err(IMessageError::Crypto("PKCS#8 key is not rsaEncryption".into()));
        }
        let (pk_tag, pk_bytes, _) = read_der_tlv(&mut seq)?;
        if pk_tag != 0x04 {
            return Err(IMessageError::Crypto("PKCS#8 missing privateKey OCTET STRING".into()));
        }
        Self::from_pkcs1_der(pk_bytes)
    }

    /// Parse an RSA private key from PEM (`RSA PRIVATE KEY` or `PRIVATE KEY`)
    /// or raw DER (PKCS#1 or PKCS#8).
    pub fn from_pem_or_der(bytes: &[u8]) -> Result<Self> {
        if let Ok(text) = std::str::from_utf8(bytes) {
            if text.contains("-----BEGIN") {
                if let Some(mut der) = extract_pem_block(text, "RSA PRIVATE KEY") {
                    let res = Self::from_pkcs1_der(&der);
                    der.zeroize();
                    return res;
                }
                if let Some(mut der) = extract_pem_block(text, "PRIVATE KEY") {
                    let res = Self::from_pkcs8_der(&der);
                    der.zeroize();
                    return res;
                }
            }
        }
        Self::from_pkcs1_der(bytes).or_else(|_| Self::from_pkcs8_der(bytes))
    }

    /// Encode as PKCS#1 `RSAPrivateKey` DER.
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        let ver = der_integer_biguint(&BigUint::zero());
        let n = der_integer_biguint(&self.n);
        let e = der_integer_biguint(&self.e);
        let d = der_integer_biguint(&self.d);
        let p = der_integer_biguint(&self.p);
        let q = der_integer_biguint(&self.q);
        let dp = der_integer_biguint(&self.dp);
        let dq = der_integer_biguint(&self.dq);
        let qinv = der_integer_biguint(&self.qinv);
        let out = der_sequence(&[&ver, &n, &e, &d, &p, &q, &dp, &dq, &qinv]);
        // Best-effort clear of temporary DER pieces.
        for mut buf in [d, p, q, dp, dq, qinv] {
            buf.zeroize();
        }
        out
    }

    /// Encode as PKCS#8 `PrivateKeyInfo` DER.
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        let mut pkcs1 = self.to_pkcs1_der();
        let ver = der_integer_biguint(&BigUint::zero());
        let alg = der_sequence(&[&der_oid(OID_RSA_ENCRYPTION), &der_null()]);
        let oct = der_octet_string(&pkcs1);
        pkcs1.zeroize();
        let out = der_sequence(&[&ver, &alg, &oct]);
        out
    }

    /// Encode as PKCS#1 PEM (`-----BEGIN RSA PRIVATE KEY-----`).
    pub fn to_pkcs1_pem(&self) -> String {
        let mut der = self.to_pkcs1_der();
        let pem = encode_pem("RSA PRIVATE KEY", &der);
        der.zeroize();
        pem
    }

    /// Encode the public key as PKCS#1 `RSAPublicKey` DER (`SEQUENCE { n, e }`).
    pub fn public_key_pkcs1_der(&self) -> Vec<u8> {
        der_sequence(&[&der_integer_biguint(&self.n), &der_integer_biguint(&self.e)])
    }

    /// Encode the public key as X.509 `SubjectPublicKeyInfo` (SPKI) DER.
    pub fn to_spki_der(&self) -> Vec<u8> {
        let alg = der_sequence(&[&der_oid(OID_RSA_ENCRYPTION), &der_null()]);
        let pk = der_bit_string(&self.public_key_pkcs1_der());
        der_sequence(&[&alg, &pk])
    }

    /// Modulus length in bits.
    pub fn bit_len(&self) -> usize {
        self.n.bits() as usize
    }

    /// Modulus length in bytes (`ceil(bits / 8)`).
    pub fn modulus_len(&self) -> usize {
        self.bit_len().div_ceil(8)
    }

    /// Modulus `n` as big-endian bytes.
    pub fn modulus_be(&self) -> Vec<u8> {
        self.n.to_bytes_be()
    }

    /// Public exponent `e` as big-endian bytes.
    pub fn exponent_be(&self) -> Vec<u8> {
        self.e.to_bytes_be()
    }

    /// CRT private exponentiation `m^d mod n` with Bellcore verification.
    fn rsa_private_op(&self, m: &BigUint) -> BigUint {
        let m1 = (m % &self.p).modpow(&self.dp, &self.p);
        let m2 = (m % &self.q).modpow(&self.dq, &self.q);
        let m2_mod_p = &m2 % &self.p;
        let diff = if m1 >= m2_mod_p {
            &m1 - &m2_mod_p
        } else {
            &self.p + &m1 - &m2_mod_p
        };
        let h = (&self.qinv * diff) % &self.p;
        let s = &m2 + h * &self.q;
        // Fault-check against public exponent before returning.
        if s.modpow(&self.e, &self.n) == m % &self.n {
            s
        } else {
            m.modpow(&self.d, &self.n)
        }
    }

    fn sign_pkcs1_em(&self, digest_info_prefix: &[u8], digest: &[u8]) -> Vec<u8> {
        let k = self.modulus_len();
        let t_len = digest_info_prefix.len() + digest.len();
        let ps_len = k.saturating_sub(t_len + 3);
        let mut em = Vec::with_capacity(k);
        em.push(0x00);
        em.push(0x01);
        em.resize(2 + ps_len, 0xFF);
        em.push(0x00);
        em.extend_from_slice(digest_info_prefix);
        em.extend_from_slice(digest);
        let m = BigUint::from_bytes_be(&em);
        let s = self.rsa_private_op(&m);
        biguint_to_fixed_be(&s, k)
    }

    /// Sign `data` with RSASSA-PKCS1-v1_5 using SHA-1.
    pub fn sign_pkcs1_sha1(&self, data: &[u8]) -> Vec<u8> {
        let digest = Sha1::digest(data);
        self.sign_pkcs1_em(DIGEST_INFO_SHA1, &digest)
    }

    /// Alias for [`Self::sign_pkcs1_sha1`] used by IDS/Madrid callers.
    pub fn sign_sha1(&self, data: &[u8]) -> Vec<u8> {
        self.sign_pkcs1_sha1(data)
    }

    /// Sign `data` with RSASSA-PKCS1-v1_5 using SHA-256.
    pub fn sign_pkcs1_sha256(&self, data: &[u8]) -> Vec<u8> {
        let digest = Sha256::digest(data);
        self.sign_pkcs1_em(DIGEST_INFO_SHA256, &digest)
    }

    /// Sign `data` with RSASSA-PSS using SHA-256, MGF1-SHA256, and 32-byte salt
    /// (required for TLS 1.3 `RSA_PSS_SHA256` client certificate authentication).
    pub fn sign_pss_sha256(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mod_bits = self.bit_len();
        let em_bits = mod_bits.saturating_sub(1);
        let em_len = em_bits.div_ceil(8);
        let h_len = 32usize;
        let s_len = 32usize;
        if em_len < h_len + s_len + 2 {
            return Err(IMessageError::Crypto(
                "RSA key too small for PSS-SHA256".into(),
            ));
        }

        let m_hash = Sha256::digest(data);
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);

        let mut m_prime = Vec::with_capacity(8 + h_len + s_len);
        m_prime.extend_from_slice(&[0u8; 8]);
        m_prime.extend_from_slice(&m_hash);
        m_prime.extend_from_slice(&salt);
        let h = Sha256::digest(&m_prime);

        let db_len = em_len - h_len - 1;
        let ps_len = db_len - s_len - 1;
        let mut db = Vec::with_capacity(db_len);
        db.resize(ps_len, 0x00);
        db.push(0x01);
        db.extend_from_slice(&salt);

        let db_mask = mgf1_sha256(&h, db_len);
        let mut masked_db: Vec<u8> = db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
        let unused_bits = 8 * em_len - em_bits;
        if unused_bits > 0 {
            masked_db[0] &= 0xFFu8 >> unused_bits;
        }

        let mut em = Vec::with_capacity(em_len);
        em.extend_from_slice(&masked_db);
        em.extend_from_slice(&h);
        em.push(0xBC);

        let m = BigUint::from_bytes_be(&em);
        let s = self.rsa_private_op(&m);
        Ok(biguint_to_fixed_be(&s, self.modulus_len()))
    }

    /// Verify an RSASSA-PKCS1-v1_5 SHA-1 signature against this key's public part.
    pub fn verify_pkcs1_sha1(&self, data: &[u8], sig: &[u8]) -> bool {
        rsa_verify_pkcs1_raw(&self.n, &self.e, DIGEST_INFO_SHA1, &Sha1::digest(data), sig)
    }

    /// Verify an RSASSA-PKCS1-v1_5 SHA-256 signature against this key's public part.
    pub fn verify_pkcs1_sha256(&self, data: &[u8], sig: &[u8]) -> bool {
        rsa_verify_pkcs1_raw(
            &self.n,
            &self.e,
            DIGEST_INFO_SHA256,
            &Sha256::digest(data),
            sig,
        )
    }

    /// Verify an RSASSA-PSS SHA-256 signature against this key's public part.
    pub fn verify_pss_sha256(&self, data: &[u8], sig: &[u8]) -> bool {
        let k = self.modulus_len();
        if sig.len() != k {
            return false;
        }
        let mod_bits = self.bit_len();
        let em_bits = mod_bits.saturating_sub(1);
        let em_len = em_bits.div_ceil(8);
        let h_len = 32usize;
        let s_len = 32usize;
        if em_len < h_len + s_len + 2 {
            return false;
        }
        let s = BigUint::from_bytes_be(sig);
        if s >= self.n {
            return false;
        }
        let m = s.modpow(&self.e, &self.n);
        let em = biguint_to_fixed_be(&m, em_len);
        if em[em_len - 1] != 0xBC {
            return false;
        }
        let db_len = em_len - h_len - 1;
        let masked_db = &em[..db_len];
        let h = &em[db_len..db_len + h_len];
        let unused_bits = 8 * em_len - em_bits;
        if unused_bits > 0 && (masked_db[0] & !(0xFFu8 >> unused_bits)) != 0 {
            return false;
        }
        let db_mask = mgf1_sha256(h, db_len);
        let mut db: Vec<u8> = masked_db
            .iter()
            .zip(db_mask.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        if unused_bits > 0 {
            db[0] &= 0xFFu8 >> unused_bits;
        }
        let ps_len = db_len - s_len - 1;
        if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
            return false;
        }
        let salt = &db[ps_len + 1..];
        let m_hash = Sha256::digest(data);
        let mut m_prime = Vec::with_capacity(8 + h_len + s_len);
        m_prime.extend_from_slice(&[0u8; 8]);
        m_prime.extend_from_slice(&m_hash);
        m_prime.extend_from_slice(salt);
        let h_prime = Sha256::digest(&m_prime);
        ct_slice_eq(h, &h_prime)
    }
}

fn biguint_to_fixed_be(v: &BigUint, len: usize) -> Vec<u8> {
    let raw = v.to_bytes_be();
    if raw.len() >= len {
        raw[raw.len() - len..].to_vec()
    } else {
        let mut out = vec![0u8; len];
        out[len - raw.len()..].copy_from_slice(&raw);
        out
    }
}

fn mgf1_sha256(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 0u32;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

pub(crate) fn ct_slice_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn rsa_verify_pkcs1_raw(
    n: &BigUint,
    e: &BigUint,
    digest_info_prefix: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> bool {
    let k = (n.bits() as usize).div_ceil(8);
    if sig.len() != k || k < digest_info_prefix.len() + digest.len() + 11 {
        return false;
    }
    let s = BigUint::from_bytes_be(sig);
    if s >= *n {
        return false;
    }
    let m = s.modpow(e, n);
    let em = biguint_to_fixed_be(&m, k);
    let t_len = digest_info_prefix.len() + digest.len();
    let ps_len = k - t_len - 3;
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(2 + ps_len, 0xFF);
    expected.push(0x00);
    expected.extend_from_slice(digest_info_prefix);
    expected.extend_from_slice(digest);
    ct_slice_eq(&em, &expected)
}

/// Verify an RSA PKCS#1 v1.5 signature given raw PKCS#1 `RSAPublicKey` DER bytes
/// and hash kind (`1` = SHA-1, `256` = SHA-256, `384` = SHA-384).
pub(crate) fn rsa_verify_pkcs1_pub_der(
    rsa_pub_der: &[u8],
    hash_bits: u16,
    data: &[u8],
    sig: &[u8],
) -> Result<bool> {
    let mut top = rsa_pub_der;
    let (tag, mut seq, _) = read_der_tlv(&mut top)?;
    if tag != 0x30 {
        return Err(IMessageError::Crypto("RSAPublicKey not a SEQUENCE".into()));
    }
    let n = read_der_biguint(&mut seq)?;
    let e = read_der_biguint(&mut seq)?;
    let ok = match hash_bits {
        1 => rsa_verify_pkcs1_raw(&n, &e, DIGEST_INFO_SHA1, &Sha1::digest(data), sig),
        256 => rsa_verify_pkcs1_raw(&n, &e, DIGEST_INFO_SHA256, &Sha256::digest(data), sig),
        384 => rsa_verify_pkcs1_raw(&n, &e, DIGEST_INFO_SHA384, &Sha384::digest(data), sig),
        _ => return Err(IMessageError::Crypto(format!("unsupported RSA hash {hash_bits}"))),
    };
    Ok(ok)
}

pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

pub(crate) fn extract_pem_block(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let rest = &text[start..];
    let stop = rest.find(&end)?;
    let b64: String = rest[..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD.decode(&b64).ok()
}

/// Extract DER certificate bytes from either PEM (`CERTIFICATE`) or raw DER.
pub(crate) fn parse_cert_pem_or_der(bytes: &[u8]) -> Result<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            return extract_pem_block(text, "CERTIFICATE")
                .ok_or_else(|| IMessageError::Apns("malformed PEM certificate".into()));
        }
    }
    if bytes.first() == Some(&0x30) && bytes.len() > 16 {
        return Ok(bytes.to_vec());
    }
    Err(IMessageError::Apns(
        "certificate is neither valid PEM nor DER SEQUENCE".into(),
    ))
}

// ---------------------------------------------------------------------------
// PushIdentity & PushSignatureMaterial & Albert Activation Enrollment
// ---------------------------------------------------------------------------

/// Signed `x-push-*` authentication material produced by an APNs push identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushSignatureMaterial {
    /// Raw 32-byte APNs base push token (`x-push-token` base64).
    pub token: Vec<u8>,
    /// X.509 DER leaf push certificate (`x-push-cert` base64 for single-cert RSA).
    pub cert_der: Vec<u8>,
    /// Full X.509 DER push certificate chain (`[leaf]` for RSA, `[leaf, intermediate]` for SEP BAA).
    pub cert_chain_der: Vec<Vec<u8>>,
    /// 17-byte IDS request nonce (`0x01 || u64be(unix_ms) || rand8`).
    pub nonce: Vec<u8>,
    /// `0x01 0x01 || RSASSA-PKCS1-v1_5-SHA1` (RSA) or `0x01 0x03 || ECDSA-P256-SHA256-DER` (BAA).
    pub signature: Vec<u8>,
}

/// Backing private key for an APNs push identity.
#[derive(Clone, PartialEq, Eq)]
pub enum PushKey {
    /// Software RSA-1024/2048 push key (Albert activation or imported key).
    Rsa(RsaPrivateKey),
    /// Native Apple Silicon Linux hardware SEP ECDSA P-256 BAA key (`com.apple.apsd`).
    AuroraSepBaa {
        socket_path: PathBuf,
        cert_chain_der: Vec<Vec<u8>>,
    },
}

impl std::fmt::Debug for PushKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rsa(k) => f
                .debug_struct("PushKey::Rsa")
                .field("key_bits", &k.bit_len())
                .finish(),
            Self::AuroraSepBaa {
                socket_path,
                cert_chain_der,
            } => f
                .debug_struct("PushKey::AuroraSepBaa")
                .field("socket_path", socket_path)
                .field("chain_len", &cert_chain_der.len())
                .finish(),
        }
    }
}

/// Persistent APNs push identity: RSA or Apple Silicon hardware SEP BAA key, DER certificate,
/// and 32-byte base push token assigned by `ConnectAck` (`0x08`).
#[derive(Clone)]
pub struct PushIdentity {
    pub key: PushKey,
    pub cert_der: Vec<u8>,
    pub token: Vec<u8>,
}

impl std::fmt::Debug for PushIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushIdentity")
            .field("key", &self.key)
            .field("cert_der_len", &self.cert_der.len())
            .field("token_len", &self.token.len())
            .finish()
    }
}

/// Generate a 17-byte IDS signing nonce (`0x01 || u64be(unix_ms) || rand8`).
pub(crate) fn ids_signing_nonce() -> Vec<u8> {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut nonce = Vec::with_capacity(17);
    nonce.push(0x01);
    nonce.extend_from_slice(&ts_ms.to_be_bytes());
    let mut rand8 = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand8);
    nonce.extend_from_slice(&rand8);
    nonce
}

/// Build the FTServices RSA-SHA1 signing payload:
/// `nonce || u32be(len(bag_key)) || bag_key || u32be(len(query)) || query
///        || u32be(len(body)) || body || u32be(len(push_token)) || push_token`.
pub(crate) fn build_ft_rsa_signing_payload(
    nonce: &[u8],
    bag_key: &str,
    query: &str,
    body: &[u8],
    push_token: &[u8],
) -> Vec<u8> {
    let bk = bag_key.as_bytes();
    let q = query.as_bytes();
    let mut out = Vec::with_capacity(nonce.len() + 16 + bk.len() + q.len() + body.len() + push_token.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(bk.len() as u32).to_be_bytes());
    out.extend_from_slice(bk);
    out.extend_from_slice(&(q.len() as u32).to_be_bytes());
    out.extend_from_slice(q);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&(push_token.len() as u32).to_be_bytes());
    out.extend_from_slice(push_token);
    out
}

/// Compute `0x01 0x01 || RSASSA-PKCS1-v1_5-SHA1(signing_payload)`.
pub(crate) fn ft_rsa_sign_with_nonce(
    key: &RsaPrivateKey,
    nonce: &[u8],
    bag_key: &str,
    query: &str,
    body: &[u8],
    push_token: &[u8],
) -> Vec<u8> {
    let payload = build_ft_rsa_signing_payload(nonce, bag_key, query, body, push_token);
    let raw_sig = key.sign_pkcs1_sha1(&payload);
    let mut sig = Vec::with_capacity(2 + raw_sig.len());
    sig.push(0x01);
    sig.push(0x01);
    sig.extend_from_slice(&raw_sig);
    sig
}

impl PushIdentity {
    /// Construct a `PushIdentity` from PEM or DER certificate & RSA private key bytes.
    pub fn from_pem_or_der(cert_bytes: &[u8], key_bytes: &[u8], token: Vec<u8>) -> Result<Self> {
        let cert_der = parse_cert_pem_or_der(cert_bytes)?;
        let key = RsaPrivateKey::from_pem_or_der(key_bytes)?;
        Ok(Self {
            key: PushKey::Rsa(key),
            cert_der,
            token,
        })
    }

    /// Construct a `PushIdentity` backed by an RSA private key.
    pub fn from_rsa(key: RsaPrivateKey, cert_der: Vec<u8>, token: Vec<u8>) -> Self {
        Self {
            key: PushKey::Rsa(key),
            cert_der,
            token,
        }
    }

    /// Construct a `PushIdentity` backed by the local Apple Silicon hardware SEP BAA daemon (`com.apple.apsd`).
    pub fn from_aurora_sep_baa(
        socket_path: PathBuf,
        cert_chain_der: Vec<Vec<u8>>,
        token: Vec<u8>,
    ) -> Result<Self> {
        let leaf_der = cert_chain_der.first().cloned().ok_or_else(|| {
            IMessageError::Apns(
                "Apple Silicon hardware SEP BAA push identity requires at least a leaf cert".into(),
            )
        })?;
        Ok(Self {
            key: PushKey::AuroraSepBaa {
                socket_path,
                cert_chain_der,
            },
            cert_der: leaf_der,
            token,
        })
    }

    /// Return true if this push identity uses native Apple Silicon hardware SEP BAA ECDSA signing.
    pub fn is_aurora_sep_baa(&self) -> bool {
        matches!(self.key, PushKey::AuroraSepBaa { .. })
    }

    /// Return the full certificate chain (`[leaf]` for RSA, `[leaf, interm]` for SEP BAA).
    pub fn cert_chain_der(&self) -> Vec<Vec<u8>> {
        match &self.key {
            PushKey::Rsa(_) => vec![self.cert_der.clone()],
            PushKey::AuroraSepBaa { cert_chain_der, .. } => {
                if cert_chain_der.is_empty() {
                    vec![self.cert_der.clone()]
                } else {
                    cert_chain_der.clone()
                }
            }
        }
    }

    /// Return the raw 32-byte push token slice.
    pub fn push_token(&self) -> &[u8] {
        &self.token
    }

    /// Export the push private key as PKCS#1 DER bytes (RSA identities only).
    pub fn key_der(&self) -> Option<Vec<u8>> {
        match &self.key {
            PushKey::Rsa(k) => Some(k.to_pkcs1_der()),
            PushKey::AuroraSepBaa { .. } => None,
        }
    }

    /// Connect to Apple's APNs courier to obtain or resume the 32-byte push token.
    pub fn refresh_token(&mut self) -> Result<()> {
        let mut lc = CourierLifecycle::from_push_identity(self);
        let courier = lc.connect()?;
        self.token = courier.token().to_vec();
        Ok(())
    }

    /// Sign an `id-register` body with this push key (`x-push-*` headers), returning an error
    /// if a hardware/daemon signer is unavailable.
    pub fn try_push_signature_material(&self, body: &[u8]) -> Result<PushSignatureMaterial> {
        self.try_push_signature_material_for("id-register", "", body)
    }

    /// Sign an arbitrary IDS bag request (`bag_key`, `query`, `body`) with this push key.
    pub fn try_push_signature_material_for(
        &self,
        bag_key: &str,
        query: &str,
        body: &[u8],
    ) -> Result<PushSignatureMaterial> {
        let nonce = ids_signing_nonce();
        match &self.key {
            PushKey::Rsa(rsa) => {
                let signature =
                    ft_rsa_sign_with_nonce(rsa, &nonce, bag_key, query, body, &self.token);
                Ok(PushSignatureMaterial {
                    token: self.token.clone(),
                    cert_der: self.cert_der.clone(),
                    cert_chain_der: vec![self.cert_der.clone()],
                    nonce,
                    signature,
                })
            }
            PushKey::AuroraSepBaa {
                socket_path,
                cert_chain_der,
            } => {
                let payload =
                    build_ft_rsa_signing_payload(&nonce, bag_key, query, body, &self.token);
                let client = AuroraBaaClient::new(socket_path.clone());
                let raw_sig = client.sign_ecdsa_sha256(BaaProfile::Apns, &payload)?;
                let mut signature = Vec::with_capacity(2 + raw_sig.len());
                signature.push(0x01);
                signature.push(0x03);
                signature.extend_from_slice(&raw_sig);
                let chain = if cert_chain_der.is_empty() {
                    vec![self.cert_der.clone()]
                } else {
                    cert_chain_der.clone()
                };
                let leaf = chain.first().cloned().unwrap_or_else(|| self.cert_der.clone());
                Ok(PushSignatureMaterial {
                    token: self.token.clone(),
                    cert_der: leaf,
                    cert_chain_der: chain,
                    nonce,
                    signature,
                })
            }
        }
    }

    /// Sign an `id-register` body with this push key (`x-push-*` headers).
    pub fn push_signature_material(&self, body: &[u8]) -> PushSignatureMaterial {
        self.try_push_signature_material(body)
            .expect("push signature signing failed")
    }

    /// Sign an arbitrary IDS bag request (`bag_key`, `query`, `body`) with this push key.
    pub fn push_signature_material_for(
        &self,
        bag_key: &str,
        query: &str,
        body: &[u8],
    ) -> PushSignatureMaterial {
        self.try_push_signature_material_for(bag_key, query, body)
            .expect("push signature signing failed")
    }

    /// Persist this push identity atomically to JSON with mode `0600` on Unix.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let val = match &self.key {
            PushKey::Rsa(rsa) => {
                let mut key_der = rsa.to_pkcs1_der();
                let v = serde_json::json!({
                    "key_der_b64": b64.encode(&key_der),
                    "cert_der_b64": b64.encode(&self.cert_der),
                    "token_b64": b64.encode(&self.token),
                    "token_hex": hex::encode(&self.token),
                });
                key_der.zeroize();
                v
            }
            PushKey::AuroraSepBaa {
                socket_path,
                cert_chain_der,
            } => {
                let chain_b64: Vec<String> =
                    cert_chain_der.iter().map(|c| b64.encode(c)).collect();
                serde_json::json!({
                    "kind": "aurora_sep_baa",
                    "socket_path": socket_path.to_string_lossy(),
                    "cert_der_b64": b64.encode(&self.cert_der),
                    "cert_chain_der_b64": chain_b64,
                    "token_b64": b64.encode(&self.token),
                    "token_hex": hex::encode(&self.token),
                })
            }
        };
        let mut text = serde_json::to_string_pretty(&val)
            .map_err(|e| IMessageError::Storage(format!("push_identity encode: {e}")))?;
        let res = write_atomic_0600(path, text.as_bytes());
        text.zeroize();
        res
    }

    /// Load a `PushIdentity` saved by [`PushIdentity::save_json`].
    /// Returns `Ok(None)` if `path` does not exist.
    pub fn load_json(path: &Path) -> Result<Option<Self>> {
        let mut text = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(IMessageError::Storage(format!("push_identity read: {e}"))),
        };
        let val: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| IMessageError::Storage(format!("push_identity parse: {e}")))?;
        text.zeroize();

        let b64 = base64::engine::general_purpose::STANDARD;
        let token = if let Some(tb64) = val.get("token_b64").and_then(|v| v.as_str()) {
            b64.decode(tb64)
                .map_err(|e| IMessageError::Storage(format!("push_identity token b64: {e}")))?
        } else if let Some(thex) = val.get("token_hex").and_then(|v| v.as_str()) {
            hex::decode(thex)
                .map_err(|e| IMessageError::Storage(format!("push_identity token hex: {e}")))?
        } else {
            Vec::new()
        };

        if val.get("kind").and_then(|v| v.as_str()) == Some("aurora_sep_baa") {
            let socket_path = val
                .get("socket_path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(resolve_socket_path);

            let client = AuroraBaaClient::new(socket_path.clone());
            let cert_chain_der = match client.certs(BaaProfile::Apns) {
                Ok((chain, _not_after)) => vec![chain.leaf_der, chain.intermediate_der],
                Err(live_err) => {
                    // Fall back to cached certs in push_identity.json when the daemon is offline
                    // (e.g. `imsg status` / `imsg doctor` or offline tests).
                    if let Some(arr) = val.get("cert_chain_der_b64").and_then(|v| v.as_array()) {
                        let mut cached = Vec::with_capacity(arr.len());
                        for item in arr {
                            let s = item.as_str().ok_or_else(|| {
                                IMessageError::Storage(
                                    "push_identity cert_chain_der_b64 entry not string".into(),
                                )
                            })?;
                            cached.push(b64.decode(s.trim()).map_err(|e| {
                                IMessageError::Storage(format!(
                                    "push_identity cert_chain_der_b64 decode: {e}"
                                ))
                            })?);
                        }
                        cached
                    } else if let Some(cb64) = val.get("cert_der_b64").and_then(|v| v.as_str()) {
                        vec![b64.decode(cb64.trim()).map_err(|e| {
                            IMessageError::Storage(format!("push_identity cert b64: {e}"))
                        })?]
                    } else {
                        return Err(live_err);
                    }
                }
            };
            let leaf_der = cert_chain_der.first().cloned().ok_or_else(|| {
                IMessageError::Storage("push_identity aurora_sep_baa missing certificate".into())
            })?;
            return Ok(Some(Self {
                key: PushKey::AuroraSepBaa {
                    socket_path,
                    cert_chain_der,
                },
                cert_der: leaf_der,
                token,
            }));
        }

        let key_b64 = val
            .get("key_der_b64")
            .or_else(|| val.get("key_pkcs1_b64"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| IMessageError::Storage("push_identity missing key_der_b64".into()))?;
        let mut key_der = b64
            .decode(key_b64)
            .map_err(|e| IMessageError::Storage(format!("push_identity key b64: {e}")))?;
        let key = RsaPrivateKey::from_pem_or_der(&key_der);
        key_der.zeroize();
        let key = key?;

        let cert_b64 = val
            .get("cert_der_b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| IMessageError::Storage("push_identity missing cert_der_b64".into()))?;
        let cert_der = b64
            .decode(cert_b64)
            .map_err(|e| IMessageError::Storage(format!("push_identity cert b64: {e}")))?;

        Ok(Some(Self {
            key: PushKey::Rsa(key),
            cert_der,
            token,
        }))
    }
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| IMessageError::Storage(format!("create parent dir: {e}")))?;
        }
    }
    Ok(())
}

pub(crate) fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure_parent_dir(path)?;
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        hex::encode(suffix)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("open tmp: {e}")))?;
        f.write_all(bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| IMessageError::Storage(format!("sync tmp: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| IMessageError::Storage(format!("rename: {e}")))
}

/// Build the PKCS#10 DER CSR expected by `albert.apple.com`:
/// Subject `C=US, ST=CA, L=Cupertino, O=Apple Inc., OU=iPhone, CN=<cn_uuid>`,
/// signed with `sha256WithRSAEncryption`.
pub fn build_albert_csr(key: &RsaPrivateKey, cn_uuid: &str) -> Vec<u8> {
    let rdn = |oid: &[u8], str_tag: u8, val: &str| {
        let atv = der_sequence(&[&der_oid(oid), &der_tlv(str_tag, val.as_bytes())]);
        der_set(&[&atv])
    };
    // 2.5.4.6 (C), 2.5.4.8 (ST), 2.5.4.7 (L), 2.5.4.10 (O), 2.5.4.11 (OU), 2.5.4.3 (CN)
    let rdn_c = rdn(&[0x55, 0x04, 0x06], 0x13, "US"); // PrintableString
    let rdn_st = rdn(&[0x55, 0x04, 0x08], 0x0C, "CA"); // UTF8String
    let rdn_l = rdn(&[0x55, 0x04, 0x07], 0x0C, "Cupertino");
    let rdn_o = rdn(&[0x55, 0x04, 0x0A], 0x0C, "Apple Inc.");
    let rdn_ou = rdn(&[0x55, 0x04, 0x0B], 0x0C, "iPhone");
    let rdn_cn = rdn(&[0x55, 0x04, 0x03], 0x0C, cn_uuid);

    let subject = der_sequence(&[&rdn_c, &rdn_st, &rdn_l, &rdn_o, &rdn_ou, &rdn_cn]);
    let version = der_integer_biguint(&BigUint::zero());
    let spki = key.to_spki_der();
    let attrs = der_tlv(0xA0, &[]); // [0] IMPLICIT empty attributes

    let cri = der_sequence(&[&version, &subject, &spki, &attrs]);
    let sig_alg = der_sequence(&[&der_oid(OID_SHA256_WITH_RSA), &der_null()]);
    let sig = key.sign_pkcs1_sha256(&cri);
    der_sequence(&[&cri, &sig_alg, &der_bit_string(&sig)])
}

/// Build the `ActivationInfoXML` plist bytes and outer `activation-info` plist
/// signed by `fairplay_key`.
pub fn build_albert_activation_plist(
    push_key: &RsaPrivateKey,
    fairplay_key: &RsaPrivateKey,
) -> Result<Vec<u8>> {
    build_albert_activation_plist_with_chain(push_key, fairplay_key, None)
}

/// Build the `ActivationInfoXML` plist bytes and outer `activation-info` plist
/// signed by `fairplay_key`, embedding `fairplay_cert_chain` when provided.
pub fn build_albert_activation_plist_with_chain(
    push_key: &RsaPrivateKey,
    fairplay_key: &RsaPrivateKey,
    fairplay_cert_chain: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut uuid_bytes = [0u8; 16];
    let mut udid_bytes = [0u8; 16];
    let mut rand_uuid = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut uuid_bytes);
    rand::rngs::OsRng.fill_bytes(&mut udid_bytes);
    rand::rngs::OsRng.fill_bytes(&mut rand_uuid);

    let cn_uuid = format_uuid_v4(&mut uuid_bytes, false);
    let act_rand = format_uuid_v4(&mut rand_uuid, false);
    let udid_str = format_uuid_v4(&mut udid_bytes, false);

    let csr_der = build_albert_csr(push_key, &cn_uuid);
    let csr_pem = encode_pem("CERTIFICATE REQUEST", &csr_der);

    let mut inner = plist::Dictionary::new();
    inner.insert("ActivationState".into(), plist::Value::String("Unactivated".into()));
    inner.insert("ActivationRandomness".into(), plist::Value::String(act_rand));
    inner.insert("BuildVersion".into(), plist::Value::String("10.6.4".into()));
    inner.insert("DeviceCertRequest".into(), plist::Value::Data(csr_pem.into_bytes()));
    inner.insert("DeviceClass".into(), plist::Value::String("Windows".into()));
    inner.insert("ProductType".into(), plist::Value::String("windows1,1".into()));
    inner.insert("ProductVersion".into(), plist::Value::String("10.6.4".into()));
    inner.insert("SerialNumber".into(), plist::Value::String("WindowSerial".into()));
    inner.insert("UniqueDeviceID".into(), plist::Value::String(udid_str));

    let mut info_xml = Vec::new();
    plist::to_writer_xml(&mut info_xml, &plist::Value::Dictionary(inner))
        .map_err(|e| IMessageError::Plist(format!("encode ActivationInfoXML: {e}")))?;

    let fairplay_sig = fairplay_key.sign_pkcs1_sha1(&info_xml);

    let mut outer = plist::Dictionary::new();
    outer.insert("ActivationInfoComplete".into(), plist::Value::Boolean(true));
    outer.insert("ActivationInfoXML".into(), plist::Value::Data(info_xml));
    if let Some(chain) = fairplay_cert_chain {
        outer.insert("FairPlayCertChain".into(), plist::Value::Data(chain.to_vec()));
    }
    outer.insert("FairPlaySignature".into(), plist::Value::Data(fairplay_sig));

    let mut outer_xml = Vec::new();
    plist::to_writer_xml(&mut outer_xml, &plist::Value::Dictionary(outer))
        .map_err(|e| IMessageError::Plist(format!("encode activation-info: {e}")))?;
    Ok(outer_xml)
}

/// Extract the DER `DeviceCertificate` from Albert's HTML/XML `<Protocol>` reply.
pub fn parse_albert_device_certificate(body: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(body)
        .map_err(|e| IMessageError::Apns(format!("albert response not UTF-8: {e}")))?;
    let xml_slice = if let (Some(s), Some(e)) = (text.find("<plist"), text.rfind("</plist>")) {
        &text[s..e + "</plist>".len()]
    } else if let (Some(s), Some(e)) = (text.find("<Protocol"), text.rfind("</Protocol>")) {
        let inner = &text[s..e + "</Protocol>".len()];
        if let (Some(ps), Some(pe)) = (inner.find("<plist"), inner.rfind("</plist>")) {
            &inner[ps..pe + "</plist>".len()]
        } else {
            return Err(IMessageError::Apns(
                "albert <Protocol> response missing <plist>".into(),
            ));
        }
    } else {
        text
    };

    let val: plist::Value = plist::from_bytes(xml_slice.as_bytes())
        .map_err(|e| IMessageError::Plist(format!("albert plist parse: {e}")))?;
    let cert_data = val
        .as_dictionary()
        .and_then(|d| d.get("device-activation"))
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("activation-record"))
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("DeviceCertificate"))
        .and_then(|v| v.as_data())
        .ok_or_else(|| {
            let preview: String = text.chars().take(400).collect();
            IMessageError::Apns(format!(
                "albert response missing device-activation.activation-record.DeviceCertificate (body: {preview})"
            ))
        })?;
    parse_cert_pem_or_der(cert_data)
}

fn load_fairplay_activation_key() -> Result<RsaPrivateKey> {
    if let Ok(b64) = std::env::var("IMSG_ALBERT_FAIRPLAY_KEY_B64") {
        let trimmed = b64.trim();
        if !trimmed.is_empty() {
            let mut der = base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .map_err(|e| IMessageError::Apns(format!("IMSG_ALBERT_FAIRPLAY_KEY_B64: {e}")))?;
            let key = RsaPrivateKey::from_pem_or_der(&der);
            der.zeroize();
            return key;
        }
    }
    if let Ok(path) = std::env::var("IMSG_FAIRPLAY_KEY_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let mut raw = std::fs::read(trimmed)
                .map_err(|e| IMessageError::Apns(format!("read IMSG_FAIRPLAY_KEY_PATH: {e}")))?;
            let key = RsaPrivateKey::from_pem_or_der(&raw);
            raw.zeroize();
            return key;
        }
    }
    Err(IMessageError::Apns(
        "Albert activation requires a valid Apple FairPlay activation key and cert chain:          set IMSG_ALBERT_FAIRPLAY_KEY_B64 (or IMSG_FAIRPLAY_KEY_PATH) and          IMSG_ALBERT_FAIRPLAY_CERT_CHAIN_B64 (or IMSG_FAIRPLAY_CERT_CHAIN_PATH),          or import an existing Apple Push Services identity with `imsg import-push <cert> <key> --connect`"
            .into(),
    ))
}

fn load_fairplay_cert_chain() -> Result<Option<Vec<u8>>> {
    if let Ok(b64) = std::env::var("IMSG_ALBERT_FAIRPLAY_CERT_CHAIN_B64") {
        let trimmed = b64.trim();
        if !trimmed.is_empty() {
            let der = base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .map_err(|e| {
                    IMessageError::Apns(format!("IMSG_ALBERT_FAIRPLAY_CERT_CHAIN_B64: {e}"))
                })?;
            return Ok(Some(der));
        }
    }
    if let Ok(path) = std::env::var("IMSG_FAIRPLAY_CERT_CHAIN_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let raw = std::fs::read(trimmed).map_err(|e| {
                IMessageError::Apns(format!("read IMSG_FAIRPLAY_CERT_CHAIN_PATH: {e}"))
            })?;
            return Ok(Some(raw));
        }
    }
    Ok(None)
}

/// Enroll a fresh RSA-1024 APNs push certificate via `albert.apple.com` using
/// the provided FairPlay activation signing key and optional certificate chain.
pub fn albert_enroll_with_key_and_chain(
    fairplay_key: &RsaPrivateKey,
    fairplay_cert_chain: Option<&[u8]>,
) -> Result<(RsaPrivateKey, Vec<u8>)> {
    let push_key = RsaPrivateKey::generate(1024)?;
    let outer_xml =
        build_albert_activation_plist_with_chain(&push_key, fairplay_key, fairplay_cert_chain)?;
    let outer_str = String::from_utf8(outer_xml)
        .map_err(|e| IMessageError::Apns(format!("activation-info UTF-8: {e}")))?;

    let agent = crate::tls::apple_no_redirect_agent();
    let resp = agent
        .post(ALBERT_ACTIVATION_URL)
        .set("User-Agent", "iTunes/10.6.4 (Windows; Microsoft Windows 7)")
        .send_form(&[("activation-info", &outer_str)])
        .map_err(|e| IMessageError::Network(format!("albert POST failed: {e}")))?;

    let body = read_bounded_http_body(resp, MAX_ALBERT_RESPONSE_LEN)?;
    let cert_der = parse_albert_device_certificate(&body)?;
    Ok((push_key, cert_der))
}

/// Enroll a fresh RSA-1024 APNs push certificate via `albert.apple.com` using
/// the provided FairPlay activation signing key.
pub fn albert_enroll_with_key(fairplay_key: &RsaPrivateKey) -> Result<(RsaPrivateKey, Vec<u8>)> {
    let chain = load_fairplay_cert_chain()?;
    albert_enroll_with_key_and_chain(fairplay_key, chain.as_deref())
}

/// Enroll a fresh RSA-1024 APNs push certificate via `albert.apple.com`.
///
/// Reads the FairPlay activation key from `IMSG_ALBERT_FAIRPLAY_KEY_B64` or
/// `IMSG_FAIRPLAY_KEY_PATH` (and optional cert chain from
/// `IMSG_ALBERT_FAIRPLAY_CERT_CHAIN_B64` or `IMSG_FAIRPLAY_CERT_CHAIN_PATH`).
pub fn albert_enroll() -> Result<(RsaPrivateKey, Vec<u8>)> {
    let fairplay_key = load_fairplay_activation_key()?;
    let chain = load_fairplay_cert_chain()?;
    albert_enroll_with_key_and_chain(&fairplay_key, chain.as_deref())
}

/// Enroll a fresh APNs push certificate via Albert and immediately connect to
/// Apple's APNs courier to obtain the 32-byte base push token.
pub fn obtain_push_identity() -> Result<PushIdentity> {
    let (key, cert_der) = albert_enroll()?;
    let mut lc = CourierLifecycle::new(cert_der.clone(), key.clone(), None);
    let courier = lc.connect()?;
    Ok(PushIdentity {
        key: PushKey::Rsa(key),
        cert_der,
        token: courier.token().to_vec(),
    })
}

/// Enroll via `albert_enroll_with_key` and fetch the 32-byte base push token.
pub fn obtain_push_identity_with_key(fairplay_key: &RsaPrivateKey) -> Result<PushIdentity> {
    let (key, cert_der) = albert_enroll_with_key(fairplay_key)?;
    let mut lc = CourierLifecycle::new(cert_der.clone(), key.clone(), None);
    let courier = lc.connect()?;
    Ok(PushIdentity {
        key: PushKey::Rsa(key),
        cert_der,
        token: courier.token().to_vec(),
    })
}

/// Obtain a native Apple Silicon hardware SEP BAA APNs push identity (`com.apple.apsd`, ~3-year
/// ECDSA P-256 certificate chain) and connect to Apple's APNs courier to obtain the
/// 32-byte base push token.
pub fn obtain_push_identity_aurora_sep(socket_path: Option<PathBuf>) -> Result<PushIdentity> {
    let sock = socket_path.unwrap_or_else(resolve_socket_path);
    let client = AuroraBaaClient::new(sock.clone());
    let (chain, _not_after) = client.certs(BaaProfile::Apns)?;
    let cert_chain_der = vec![chain.leaf_der.clone(), chain.intermediate_der];
    let push_key = PushKey::AuroraSepBaa {
        socket_path: sock,
        cert_chain_der,
    };
    let mut lc = CourierLifecycle::new_with_push_key(chain.leaf_der.clone(), push_key.clone(), None);
    let courier = lc.connect()?;
    Ok(PushIdentity {
        key: push_key,
        cert_der: chain.leaf_der,
        token: courier.token().to_vec(),
    })
}

fn format_uuid_v4(b: &mut [u8; 16], upper: bool) -> String {
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let h = if upper {
        hex::encode_upper(b)
    } else {
        hex::encode(b)
    };
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

fn read_bounded_http_body(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut reader = resp.into_reader().take((max_bytes as u64) + 1);
    reader
        .read_to_end(&mut buf)
        .map_err(|e| IMessageError::Network(format!("HTTP body read: {e}")))?;
    if buf.len() > max_bytes {
        return Err(IMessageError::Network(format!(
            "HTTP response exceeded {max_bytes} byte limit"
        )));
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// `apns-pack-v1` Packed Binary Codec
// ---------------------------------------------------------------------------

/// Attribute key in an `apns-pack-v1` packet or nested dictionary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackedKey {
    /// Inline 4-bit field ID (`0..=15`).
    FieldId(u8),
    /// Literal key bytes (used for field IDs `>= 16` or string/binary dict keys).
    Bytes(Vec<u8>),
}

impl PackedKey {
    /// Return the single-byte field ID if this key is `FieldId(id)` or a 1-byte `Bytes([id])`.
    pub fn field_id(&self) -> Option<u8> {
        match self {
            PackedKey::FieldId(id) => Some(*id),
            PackedKey::Bytes(b) if b.len() == 1 => Some(b[0]),
            _ => None,
        }
    }

    /// Construct a `PackedKey` for an APNs numeric field ID.
    pub fn from_field_id(id: u8) -> Self {
        if id <= 15 {
            PackedKey::FieldId(id)
        } else {
            PackedKey::Bytes(vec![id])
        }
    }

    /// Return the key as a UTF-8 string if it is literal UTF-8 bytes.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PackedKey::Bytes(b) => std::str::from_utf8(b).ok(),
            PackedKey::FieldId(_) => None,
        }
    }
}

/// Value in an `apns-pack-v1` packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackedValue {
    /// Raw data bytes (`vtag` pattern `0b00xxxxxx`).
    Bytes(Vec<u8>),
    /// UTF-8 string (`vtag` pattern `0b010xxxxx`).
    String(String),
    /// Signed 64-bit integer (`0b100xxxxx` small `0..=31` or `0b1010xxxx` multi-byte).
    Int(i64),
    /// Nested dictionary (`vtag` pattern `0b1100xxxx`).
    Dict(Vec<(PackedKey, PackedValue)>),
    /// Nested array (`vtag` pattern `0b1101xxxx`).
    Array(Vec<PackedValue>),
    /// Boolean (`0xE0` = false, `0xE1` = true).
    Bool(bool),
}

impl PackedValue {
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            PackedValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            PackedValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            PackedValue::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            PackedValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u8(&self) -> Option<u8> {
        match self {
            PackedValue::Int(v) if (0..=255).contains(v) => Some(*v as u8),
            PackedValue::Bytes(b) if b.len() == 1 => Some(b[0]),
            _ => None,
        }
    }

    pub fn as_u32_be(&self) -> Option<u32> {
        match self {
            PackedValue::Int(v) if *v >= 0 && *v <= u32::MAX as i64 => Some(*v as u32),
            PackedValue::Bytes(b) => match b.len() {
                1 => Some(b[0] as u32),
                2 => Some(u16::from_be_bytes([b[0], b[1]]) as u32),
                4 => Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_u64_be(&self) -> Option<u64> {
        match self {
            PackedValue::Int(v) if *v >= 0 => Some(*v as u64),
            PackedValue::Bytes(b) if !b.is_empty() && b.len() <= 8 => {
                let mut arr = [0u8; 8];
                arr[8 - b.len()..].copy_from_slice(b);
                Some(u64::from_be_bytes(arr))
            }
            _ => None,
        }
    }
}

fn varint_encoded_len(mut val: usize) -> usize {
    let mut n = 1usize;
    while val >= 0x80 {
        val >>= 7;
        n += 1;
    }
    n
}

fn tagged_encoded_len(bits: u8, val: usize) -> usize {
    let mask = (1usize << bits) - 1;
    if val < mask {
        1
    } else {
        1 + varint_encoded_len(val - mask)
    }
}

/// Exact wire-encoded length of a scalar `PackedValue` (conservative bound for `SendCache`).
fn packed_value_encoded_len(val: &PackedValue) -> usize {
    match val {
        PackedValue::Bytes(b) => tagged_encoded_len(6, b.len()).saturating_add(b.len()),
        PackedValue::String(s) => tagged_encoded_len(5, s.len()).saturating_add(s.len()),
        PackedValue::Int(n) => {
            if *n >= 0 && *n <= 31 {
                1
            } else {
                let raw = n.unsigned_abs().to_be_bytes();
                let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(7);
                1 + (8 - first_nz)
            }
        }
        PackedValue::Bool(_) => 1,
        PackedValue::Array(items) => {
            let body: usize = items.iter().map(packed_value_encoded_len).sum();
            tagged_encoded_len(4, items.len()).saturating_add(body)
        }
        PackedValue::Dict(entries) => {
            let body: usize = entries
                .iter()
                .map(|(k, v)| {
                    let klen = match k {
                        PackedKey::FieldId(id) if *id <= 15 => 1,
                        PackedKey::FieldId(_) => 2,
                        PackedKey::Bytes(b) if b.is_empty() => 1,
                        PackedKey::Bytes(b) => tagged_encoded_len(4, b.len() - 1) + b.len(),
                    };
                    klen.saturating_add(packed_value_encoded_len(v))
                })
                .sum();
            tagged_encoded_len(4, entries.len()).saturating_add(body)
        }
    }
}

/// Conservative `vcache` byte cost for `RecvCache`: `min(wire_len, 1 + content_len) + 32`.
///
/// Exact match with `apsd` for all short values (`len + 33`), and never over-evicts
/// relative to either `wire_len + 32` or `(type_byte + content_len) + 32` accounting.
fn packed_value_recv_cost(val: &PackedValue, wire_len: usize) -> usize {
    let content_plus_tag = match val {
        PackedValue::Bytes(b) => b.len().saturating_add(1),
        PackedValue::String(s) => s.len().saturating_add(1),
        _ => wire_len,
    };
    wire_len
        .min(content_plus_tag)
        .saturating_add(VCACHE_ENTRY_OVERHEAD)
}

/// Connection-scoped FIFO compression cache for outbound `apns-pack-v1` packets.
///
/// Matches Apple's `apns-pack-v1` wire specification:
/// - `kcache`: fixed 32-entry (`0x20`) rolling FIFO table (5-bit direct index `0..=31`).
/// - `vcache`: byte-budget FIFO table capped at the negotiated ALPN limit (e.g. `4096` bytes),
///   charging `encoded_wire_len + 32` bytes per cached value.
/// - Passing `limit = 0` disables both caches (stateless encoding).
#[derive(Clone, Debug)]
pub struct SendCache {
    limit: usize,
    kcache: VecDeque<Vec<u8>>,
    vcache: VecDeque<(PackedValue, usize)>,
    vcache_bytes: usize,
}

impl SendCache {
    pub fn new(limit: usize) -> Self {
        let clamped = limit.min(MAX_CACHE_LIMIT);
        Self {
            limit: clamped,
            kcache: VecDeque::with_capacity(if clamped > 0 { KCACHE_MAX_ENTRIES } else { 0 }),
            vcache: VecDeque::with_capacity(if clamped > 0 { 64 } else { 0 }),
            vcache_bytes: 0,
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn vcache_bytes(&self) -> usize {
        self.vcache_bytes
    }

    /// Find `key` in `kcache`, returning its 0-based index (`0..32`) from the most recent entry.
    pub fn find_key(&self, key: &[u8]) -> Option<usize> {
        let len = self.kcache.len();
        for idx in 0..len {
            if self.kcache[len - 1 - idx].as_slice() == key {
                return Some(idx);
            }
        }
        None
    }

    /// Insert `key` into the fixed 32-entry FIFO `kcache` (no-op when stateless `limit == 0`).
    pub fn push_key(&mut self, key: Vec<u8>) {
        if self.limit == 0 {
            return;
        }
        while self.kcache.len() >= KCACHE_MAX_ENTRIES {
            self.kcache.pop_front();
        }
        self.kcache.push_back(key);
    }

    /// Find `val` in `vcache`, returning its 0-based index from the most recent entry.
    pub fn find_value(&self, val: &PackedValue) -> Option<usize> {
        let len = self.vcache.len();
        for idx in 0..len {
            if &self.vcache[len - 1 - idx].0 == val {
                return Some(idx);
            }
        }
        None
    }

    /// Return `true` if `val` is eligible for `vcache` insertion within this cache's byte budget.
    pub fn can_cache_value(&self, val: &PackedValue) -> bool {
        if self.limit == 0 || !should_cache_value(val) {
            return false;
        }
        packed_value_encoded_len(val).saturating_add(VCACHE_ENTRY_OVERHEAD) <= self.limit
    }

    /// Insert `val` into the byte-budget FIFO `vcache` (evicting oldest entries while over `limit`).
    pub fn push_value(&mut self, val: PackedValue) {
        let wire_len = packed_value_encoded_len(&val);
        self.push_value_with_wire_len(val, wire_len);
    }

    /// Insert `val` with its measured encoded `wire_len` into the byte-budget FIFO `vcache`.
    pub fn push_value_with_wire_len(&mut self, val: PackedValue, wire_len: usize) {
        if self.limit == 0 {
            return;
        }
        let cost = wire_len.saturating_add(VCACHE_ENTRY_OVERHEAD);
        if cost > self.limit {
            return;
        }
        while self.vcache_bytes.saturating_add(cost) > self.limit {
            let Some((_, old_cost)) = self.vcache.pop_front() else {
                break;
            };
            self.vcache_bytes = self.vcache_bytes.saturating_sub(old_cost);
        }
        self.vcache_bytes = self.vcache_bytes.saturating_add(cost);
        self.vcache.push_back((val, cost));
    }
}

impl Default for SendCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_LIMIT)
    }
}

/// Connection-scoped FIFO decompression cache for inbound `apns-pack-v1` packets.
///
/// Matches Apple's `apns-pack-v1` wire specification:
/// - `kcache`: always a fixed 32-entry (`0x20`) rolling FIFO table (5-bit direct index `0..=31`).
/// - `vcache`: byte-budget FIFO table capped at the negotiated ALPN limit (e.g. `4096` bytes).
#[derive(Clone, Debug)]
pub struct RecvCache {
    limit: usize,
    kcache: VecDeque<Vec<u8>>,
    vcache: VecDeque<(PackedValue, usize)>,
    vcache_bytes: usize,
}

impl RecvCache {
    pub fn new(limit: usize) -> Self {
        let clamped = limit.min(MAX_CACHE_LIMIT);
        Self {
            limit: clamped,
            kcache: VecDeque::with_capacity(KCACHE_MAX_ENTRIES),
            vcache: VecDeque::with_capacity(if clamped > 0 { 64 } else { 0 }),
            vcache_bytes: 0,
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn vcache_bytes(&self) -> usize {
        self.vcache_bytes
    }

    pub fn get_key(&self, idx_from_recent: usize) -> Result<Vec<u8>> {
        let len = self.kcache.len();
        if idx_from_recent >= len {
            return Err(IMessageError::Apns(format!(
                "packed kcache index {idx_from_recent} out of range (len {len})"
            )));
        }
        Ok(self.kcache[len - 1 - idx_from_recent].clone())
    }

    pub fn push_key(&mut self, key: Vec<u8>) {
        while self.kcache.len() >= KCACHE_MAX_ENTRIES {
            self.kcache.pop_front();
        }
        self.kcache.push_back(key);
    }

    pub fn get_value(&self, idx_from_recent: usize) -> Result<PackedValue> {
        let len = self.vcache.len();
        if idx_from_recent >= len {
            return Err(IMessageError::Apns(format!(
                "packed vcache index {idx_from_recent} out of range (len {len})"
            )));
        }
        Ok(self.vcache[len - 1 - idx_from_recent].0.clone())
    }

    pub fn push_value(&mut self, val: PackedValue) {
        let wire_len = packed_value_encoded_len(&val);
        self.push_value_with_wire_len(val, wire_len);
    }

    pub fn push_value_with_wire_len(&mut self, val: PackedValue, wire_len: usize) {
        if self.limit == 0 {
            return;
        }
        let cost = packed_value_recv_cost(&val, wire_len);
        if cost > self.limit {
            self.vcache.clear();
            self.vcache_bytes = 0;
            return;
        }
        while self.vcache_bytes.saturating_add(cost) > self.limit {
            let Some((_, old_cost)) = self.vcache.pop_front() else {
                break;
            };
            self.vcache_bytes = self.vcache_bytes.saturating_sub(old_cost);
        }
        self.vcache_bytes = self.vcache_bytes.saturating_add(cost);
        self.vcache.push_back((val, cost));
    }
}

impl Default for RecvCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_LIMIT)
    }
}

/// Write a 7-bit little-endian continuation varint.
pub fn write_varint(mut val: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Read a 7-bit little-endian continuation varint from `input`.
pub fn read_varint(input: &mut &[u8]) -> Result<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let (&b, rest) = input
            .split_first()
            .ok_or_else(|| IMessageError::Apns("truncated packed varint".into()))?;
        *input = rest;
        if shift >= usize::BITS - 1 {
            return Err(IMessageError::Apns("packed varint overflow".into()));
        }
        val |= ((b & 0x7F) as usize) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Encode `val` into the low `bits` of `prefix` byte; if `val >= (1 << bits) - 1`,
/// set all low `bits` to `1` and append `write_varint(val - mask)`.
fn write_tagged(bits: u8, prefix: u8, val: usize, out: &mut Vec<u8>) {
    let mask = (1usize << bits) - 1;
    if val < mask {
        out.push(prefix | (val as u8));
    } else {
        out.push(prefix | (mask as u8));
        write_varint(val - mask, out);
    }
}

/// Decode a tagged length/index from the low `bits` of `first_byte`, reading a
/// continuation varint when all low `bits` are `1`.
fn read_tagged(bits: u8, first_byte: u8, input: &mut &[u8]) -> Result<usize> {
    let mask = (1usize << bits) - 1;
    let low = (first_byte as usize) & mask;
    if low < mask {
        Ok(low)
    } else {
        let cont = read_varint(input)?;
        mask.checked_add(cont)
            .ok_or_else(|| IMessageError::Apns("packed tagged integer overflow".into()))
    }
}

/// Encode outer `apns-pack-v1` body length:
/// `< 255` -> single byte; `>= 255` -> `0xFF || varint(len - 255)`.
pub fn encode_body_len(len: usize, out: &mut Vec<u8>) {
    if len < 255 {
        out.push(len as u8);
    } else {
        out.push(0xFF);
        write_varint(len - 255, out);
    }
}

/// Read outer `apns-pack-v1` body length from a stream, enforcing `MAX_PACKET_BODY_LEN`.
fn read_body_len_from_reader<R: Read>(reader: &mut R) -> Result<usize> {
    let mut b0 = [0u8; 1];
    reader.read_exact(&mut b0)?;
    if b0[0] < 0xFF {
        return Ok(b0[0] as usize);
    }
    let mut extra = 0usize;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        reader.read_exact(&mut b)?;
        if shift >= 28 {
            return Err(IMessageError::Apns("packet body length varint overflow".into()));
        }
        extra |= ((b[0] & 0x7F) as usize) << shift;
        if b[0] & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    let total = 255usize
        .checked_add(extra)
        .ok_or_else(|| IMessageError::Apns("packet body length overflow".into()))?;
    if total > MAX_PACKET_BODY_LEN {
        return Err(IMessageError::Apns(format!(
            "packet body length {total} exceeds limit {MAX_PACKET_BODY_LEN}"
        )));
    }
    Ok(total)
}

fn should_cache_value(val: &PackedValue) -> bool {
    match val {
        PackedValue::Bytes(b) => b.len() >= 4 && b.len() <= 256,
        PackedValue::String(s) => s.len() >= 4 && s.len() <= 256,
        _ => false,
    }
}

fn pack_encode_value(val: &PackedValue, cache: &mut SendCache, out: &mut Vec<u8>) {
    match val {
        PackedValue::Bytes(b) => {
            write_tagged(6, 0x00, b.len(), out);
            out.extend_from_slice(b);
        }
        PackedValue::String(s) => {
            write_tagged(5, 0x40, s.len(), out);
            out.extend_from_slice(s.as_bytes());
        }
        PackedValue::Int(n) => {
            if *n >= 0 && *n <= 31 {
                out.push(0x80 | (*n as u8));
            } else {
                let neg = *n < 0;
                let mag: u64 = n.unsigned_abs();
                let raw = mag.to_be_bytes();
                let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(7);
                let slice = &raw[first_nz..];
                let len_m1 = (slice.len() - 1) as u8;
                let sign_bit = if neg { 0x08 } else { 0x00 };
                out.push(0xA0 | sign_bit | len_m1);
                out.extend_from_slice(slice);
            }
        }
        PackedValue::Dict(entries) => {
            write_tagged(4, 0xC0, entries.len(), out);
            for (k, v) in entries {
                pack_encode_attr(k, v, cache, out);
            }
        }
        PackedValue::Array(items) => {
            write_tagged(4, 0xD0, items.len(), out);
            for item in items {
                pack_encode_value(item, cache, out);
            }
        }
        PackedValue::Bool(false) => out.push(0xE0),
        PackedValue::Bool(true) => out.push(0xE1),
    }
}

/// Encode a single `(key, value)` attribute using `SendCache`.
pub fn pack_encode_attr(
    key: &PackedKey,
    val: &PackedValue,
    cache: &mut SendCache,
    out: &mut Vec<u8>,
) {
    // Decide value cache mode: back-reference (`0x80`), cache-insert (`0x40`), or plain (`0x00`).
    let vref = if cache.limit() > 0 {
        cache.find_value(val)
    } else {
        None
    };
    let insert_val = vref.is_none() && cache.can_cache_value(val);
    let val_flags: u8 = if vref.is_some() {
        0x80
    } else if insert_val {
        0x40
    } else {
        0x00
    };

    // Encode attr_tag + key bytes.
    // `kcache` is capped at 32 entries (`0..=31`), so key back-references use a direct
    // 5-bit index (`val_flags | 0x20 | kidx`) with NO continuation varint at `kidx == 31`.
    match key {
        PackedKey::FieldId(id) if *id <= 15 => {
            out.push(val_flags | (*id & 0x0F));
        }
        PackedKey::FieldId(id) => {
            let kb = [*id];
            if let Some(kidx) = cache.find_key(&kb) {
                debug_assert!(kidx < KCACHE_MAX_ENTRIES);
                out.push(val_flags | 0x20 | (kidx as u8));
            } else {
                write_tagged(4, val_flags | 0x10, 0, out); // len - 1 = 0 => len = 1
                out.push(*id);
                cache.push_key(kb.to_vec());
            }
        }
        PackedKey::Bytes(kb) if kb.is_empty() => {
            // Inline field 0 fallback if caller passed empty bytes.
            out.push(val_flags);
        }
        PackedKey::Bytes(kb) => {
            if let Some(kidx) = cache.find_key(kb) {
                debug_assert!(kidx < KCACHE_MAX_ENTRIES);
                out.push(val_flags | 0x20 | (kidx as u8));
            } else {
                write_tagged(4, val_flags | 0x10, kb.len() - 1, out);
                out.extend_from_slice(kb);
                cache.push_key(kb.clone());
            }
        }
    }

    // Encode value (back-ref index via 8-bit tagged length or literal value).
    if let Some(idx) = vref {
        write_tagged(8, 0x00, idx, out);
    } else {
        let start = out.len();
        pack_encode_value(val, cache, out);
        if insert_val {
            let wire_len = out.len().saturating_sub(start);
            cache.push_value_with_wire_len(val.clone(), wire_len);
        }
    }
}

fn pack_decode_value(
    input: &mut &[u8],
    cache: &mut RecvCache,
    depth: usize,
) -> Result<PackedValue> {
    if depth > MAX_PACK_DEPTH {
        return Err(IMessageError::Apns(
            "packed value nesting exceeds maximum depth".into(),
        ));
    }
    let (&vtag, rest) = input
        .split_first()
        .ok_or_else(|| IMessageError::Apns("truncated packed value tag".into()))?;
    *input = rest;

    match vtag >> 6 {
        0b00 => {
            // 0x00..=0x3F: Raw Bytes
            let len = read_tagged(6, vtag, input)?;
            if len > input.len() {
                return Err(IMessageError::Apns(format!(
                    "packed bytes len {len} exceeds remaining {}",
                    input.len()
                )));
            }
            let data = input[..len].to_vec();
            *input = &input[len..];
            Ok(PackedValue::Bytes(data))
        }
        0b01 => {
            // 0x40..=0x5F: UTF-8 String
            if vtag & 0x20 != 0 {
                return Err(IMessageError::Apns(format!(
                    "reserved packed string vtag 0x{vtag:02x}"
                )));
            }
            let len = read_tagged(5, vtag, input)?;
            if len > input.len() {
                return Err(IMessageError::Apns(format!(
                    "packed string len {len} exceeds remaining {}",
                    input.len()
                )));
            }
            let s = std::str::from_utf8(&input[..len])
                .map_err(|e| IMessageError::Apns(format!("packed string invalid UTF-8: {e}")))?
                .to_owned();
            *input = &input[len..];
            Ok(PackedValue::String(s))
        }
        0b10 => {
            if vtag & 0x20 == 0 {
                // 0x80..=0x9F: Small unsigned integer 0..=31
                Ok(PackedValue::Int((vtag & 0x1F) as i64))
            } else if vtag & 0xF0 == 0xA0 {
                // 0xA0..=0xAF: Multi-byte integer
                let len = ((vtag & 0x07) + 1) as usize;
                let neg = (vtag & 0x08) != 0;
                if len > input.len() {
                    return Err(IMessageError::Apns("truncated packed multi-byte int".into()));
                }
                let mut mag = 0u64;
                for &b in &input[..len] {
                    mag = (mag << 8) | (b as u64);
                }
                *input = &input[len..];
                let val = if neg {
                    if mag == (1u64 << 63) {
                        i64::MIN
                    } else if mag < (1u64 << 63) {
                        -(mag as i64)
                    } else {
                        return Err(IMessageError::Apns("packed negative int overflow".into()));
                    }
                } else {
                    i64::try_from(mag)
                        .map_err(|_| IMessageError::Apns("packed positive int overflow".into()))?
                };
                Ok(PackedValue::Int(val))
            } else {
                Err(IMessageError::Apns(format!(
                    "unknown packed integer vtag 0x{vtag:02x}"
                )))
            }
        }
        0b11 => {
            if vtag & 0xF0 == 0xC0 {
                // 0xC0..=0xCF: Nested Dict
                let count = read_tagged(4, vtag, input)?;
                if count > MAX_PACK_CONTAINER_ENTRIES {
                    return Err(IMessageError::Apns(format!(
                        "packed dict entry count {count} exceeds limit {MAX_PACK_CONTAINER_ENTRIES}"
                    )));
                }
                let mut entries = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    entries.push(pack_decode_attr(input, cache, depth + 1)?);
                }
                Ok(PackedValue::Dict(entries))
            } else if vtag & 0xF0 == 0xD0 {
                // 0xD0..=0xDF: Nested Array
                let count = read_tagged(4, vtag, input)?;
                if count > MAX_PACK_CONTAINER_ENTRIES {
                    return Err(IMessageError::Apns(format!(
                        "packed array entry count {count} exceeds limit {MAX_PACK_CONTAINER_ENTRIES}"
                    )));
                }
                let mut items = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    items.push(pack_decode_value(input, cache, depth + 1)?);
                }
                Ok(PackedValue::Array(items))
            } else if vtag == 0xE0 {
                Ok(PackedValue::Bool(false))
            } else if vtag == 0xE1 {
                Ok(PackedValue::Bool(true))
            } else {
                Err(IMessageError::Apns(format!(
                    "unknown packed vtag 0x{vtag:02x}"
                )))
            }
        }
        _ => unreachable!(),
    }
}

/// Decode a single `(PackedKey, PackedValue)` attribute from `input` using `RecvCache`.
pub fn pack_decode_attr(
    input: &mut &[u8],
    cache: &mut RecvCache,
    depth: usize,
) -> Result<(PackedKey, PackedValue)> {
    if depth > MAX_PACK_DEPTH {
        return Err(IMessageError::Apns(
            "packed attribute nesting exceeds maximum depth".into(),
        ));
    }
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| IMessageError::Apns("truncated packed attr tag".into()))?;
    *input = rest;

    if tag & 0xC0 == 0xC0 {
        return Err(IMessageError::Apns(format!(
            "invalid packed attr tag 0x{tag:02x}"
        )));
    }

    // Decode key according to bits 5..4:
    // - `tag & 0x20 != 0`: direct 5-bit `kcache` index (`0..=31`, NO continuation varint at 31).
    // - `tag & 0x10 != 0`: literal key (`len = read_tagged(4) + 1`), inserted into 32-entry `kcache`.
    // - `tag & 0x30 == 0`: inline 4-bit field ID (`0..=15`).
    let key = if tag & 0x20 != 0 {
        let idx = (tag & 0x1F) as usize;
        PackedKey::Bytes(cache.get_key(idx)?)
    } else if tag & 0x10 != 0 {
        let len = read_tagged(4, tag, input)?
            .checked_add(1)
            .ok_or_else(|| IMessageError::Apns("packed key length overflow".into()))?;
        if len > input.len() {
            return Err(IMessageError::Apns(format!(
                "packed key len {len} exceeds remaining {}",
                input.len()
            )));
        }
        let kb = input[..len].to_vec();
        *input = &input[len..];
        cache.push_key(kb.clone());
        PackedKey::Bytes(kb)
    } else {
        PackedKey::FieldId(tag & 0x0F)
    };

    // Decode value according to bits 7..6 (`0x80` = vcache ref, `0x40` = cache literal).
    let value = if tag & 0x80 != 0 {
        let (&first, rest) = input
            .split_first()
            .ok_or_else(|| IMessageError::Apns("truncated packed vcache index".into()))?;
        *input = rest;
        let idx = read_tagged(8, first, input)?;
        cache.get_value(idx)?
    } else {
        let before_len = input.len();
        let v = pack_decode_value(input, cache, depth)?;
        if tag & 0x40 != 0 {
            let wire_len = before_len.saturating_sub(input.len());
            cache.push_value_with_wire_len(v.clone(), wire_len);
        }
        v
    };

    Ok((key, value))
}

/// Encode a complete `apns-pack-v1` framed packet using a connection [`SendCache`].
pub fn pack_encode_with_cache(
    command: u8,
    attrs: &[(PackedKey, PackedValue)],
    cache: &mut SendCache,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in attrs {
        pack_encode_attr(k, v, cache, &mut body);
    }
    let mut pkt = Vec::with_capacity(1 + 5 + body.len());
    pkt.push(command);
    encode_body_len(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

/// Encode a complete `apns-pack-v1` framed packet with caching disabled (stateless).
pub fn pack_encode(command: u8, attrs: &[(PackedKey, PackedValue)]) -> Vec<u8> {
    let mut cache = SendCache::new(0);
    pack_encode_with_cache(command, attrs, &mut cache)
}

/// Decoded `apns-pack-v1` courier packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub command: u8,
    pub attrs: Vec<(PackedKey, PackedValue)>,
}

/// Parsed fields of an incoming `0x0A` Notification packet (Server -> Client).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingNotification {
    /// Destination device push token (field `1`).
    pub token: Vec<u8>,
    /// 20-byte SHA-1 topic hash (field `2`).
    pub topic_hash: Vec<u8>,
    /// Raw notification payload bytes (field `3`).
    pub payload: Vec<u8>,
    /// Message ID bytes (field `4`; acknowledge with its low 4 bytes).
    pub message_id: Vec<u8>,
}

/// Alias for [`IncomingNotification`].
pub type ApnsNotification = IncomingNotification;

/// Convert a decoded `apns-pack-v1` [`PackedValue`] into a [`plist::Value`].
pub fn packed_value_to_plist(val: &PackedValue) -> plist::Value {
    match val {
        PackedValue::Bytes(b) => plist::Value::Data(b.clone()),
        PackedValue::String(s) => plist::Value::String(s.clone()),
        PackedValue::Int(n) => plist::Value::Integer((*n).into()),
        PackedValue::Bool(b) => plist::Value::Boolean(*b),
        PackedValue::Array(items) => {
            plist::Value::Array(items.iter().map(packed_value_to_plist).collect())
        }
        PackedValue::Dict(entries) => {
            let mut dict = plist::Dictionary::new();
            for (k, v) in entries {
                let key = match k {
                    PackedKey::Bytes(kb) => String::from_utf8_lossy(kb).into_owned(),
                    PackedKey::FieldId(id) => id.to_string(),
                };
                dict.insert(key, packed_value_to_plist(v));
            }
            plist::Value::Dictionary(dict)
        }
    }
}

impl Packet {
    /// Return the first attribute value matching numeric `field_id`.
    pub fn get(&self, field_id: u8) -> Option<&PackedValue> {
        self.attrs
            .iter()
            .find(|(k, _)| k.field_id() == Some(field_id))
            .map(|(_, v)| v)
    }

    /// Return the first raw byte value matching numeric `field_id`.
    pub fn get_bytes(&self, field_id: u8) -> Option<&[u8]> {
        self.get(field_id).and_then(PackedValue::as_bytes)
    }

    /// Return all raw byte values matching numeric `field_id` (e.g. repeated topic hashes).
    pub fn get_all_bytes(&self, field_id: u8) -> Vec<&[u8]> {
        self.attrs
            .iter()
            .filter(|(k, _)| k.field_id() == Some(field_id))
            .filter_map(|(_, v)| v.as_bytes())
            .collect()
    }

    pub fn get_u8(&self, field_id: u8) -> Option<u8> {
        self.get(field_id).and_then(PackedValue::as_u8)
    }

    pub fn get_u32(&self, field_id: u8) -> Option<u32> {
        self.get(field_id).and_then(PackedValue::as_u32_be)
    }

    pub fn get_u64(&self, field_id: u8) -> Option<u64> {
        self.get(field_id).and_then(PackedValue::as_u64_be)
    }

    /// Extract `(status, optional_token)` from a `0x08` ConnectAck packet.
    pub fn as_connect_ack(&self) -> Option<(u8, Option<Vec<u8>>)> {
        if self.command != CMD_CONNECT_ACK {
            return None;
        }
        let status = self.get_u8(1).unwrap_or(0xFF);
        let token = self.get_bytes(3).map(<[u8]>::to_vec);
        Some((status, token))
    }

    /// Extract an [`IncomingNotification`] from a `0x0A` Server -> Client packet
    /// (where field `1` is the device token and field `2` is `SHA1(topic)`).
    pub fn as_notification(&self) -> Option<IncomingNotification> {
        if self.command != CMD_MESSAGE {
            return None;
        }
        let message_id = match self.get(4) {
            Some(PackedValue::Bytes(b)) => b.clone(),
            Some(PackedValue::Int(n)) => (*n as u32).to_be_bytes().to_vec(),
            _ => Vec::new(),
        };
        let payload = match self.get(3) {
            Some(PackedValue::Bytes(b)) => b.clone(),
            Some(v @ PackedValue::Dict(_)) => {
                let mut out = Vec::new();
                if plist::to_writer_binary(&mut out, &packed_value_to_plist(v)).is_ok() {
                    out
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        Some(IncomingNotification {
            token: self.get_bytes(1).unwrap_or(&[]).to_vec(),
            topic_hash: self.get_bytes(2)?.to_vec(),
            payload,
            message_id,
        })
    }

    /// Extract `(message_id, status)` from a `0x0B` Ack packet.
    pub fn as_ack(&self) -> Option<(Vec<u8>, u8)> {
        if self.command != CMD_ACK {
            return None;
        }
        let id = match self.get(4) {
            Some(PackedValue::Bytes(b)) => b.clone(),
            Some(PackedValue::Int(n)) => (*n as u32).to_be_bytes().to_vec(),
            _ => Vec::new(),
        };
        let status = self.get_u8(8).unwrap_or(0);
        Some((id, status))
    }

    /// Extract `(status, topic_hash, per_topic_token)` from a `0x12` TokenGenerateAck packet.
    pub fn as_token_generate_ack(&self) -> Option<(u8, Vec<u8>, Vec<u8>)> {
        if self.command != CMD_TOKEN_GENERATE_ACK {
            return None;
        }
        let status = self.get_u8(1).unwrap_or(0xFF);
        let topic_hash = self.get_bytes(2).unwrap_or(&[]).to_vec();
        let token = self.get_bytes(3).unwrap_or(&[]).to_vec();
        Some((status, topic_hash, token))
    }
}

/// Decode a complete `apns-pack-v1` framed packet from a byte slice using `RecvCache`.
pub fn pack_decode_packet(data: &[u8], cache: &mut RecvCache) -> Result<Packet> {
    let mut input = data;
    let (&command, rest) = input
        .split_first()
        .ok_or_else(|| IMessageError::Apns("empty packed packet".into()))?;
    input = rest;

    let (&len_b0, rest2) = input
        .split_first()
        .ok_or_else(|| IMessageError::Apns("truncated packed body length".into()))?;
    input = rest2;
    let body_len = if len_b0 < 0xFF {
        len_b0 as usize
    } else {
        let extra = read_varint(&mut input)?;
        255usize
            .checked_add(extra)
            .ok_or_else(|| IMessageError::Apns("packed body length overflow".into()))?
    };
    if body_len > MAX_PACKET_BODY_LEN {
        return Err(IMessageError::Apns(format!(
            "packed body length {body_len} exceeds max {MAX_PACKET_BODY_LEN}"
        )));
    }
    if body_len > input.len() {
        return Err(IMessageError::Apns(format!(
            "packed body length {body_len} exceeds buffer {}",
            input.len()
        )));
    }
    let mut body = &input[..body_len];
    let mut attrs = Vec::new();
    while !body.is_empty() {
        if attrs.len() >= MAX_PACK_CONTAINER_ENTRIES {
            return Err(IMessageError::Apns(
                "packet attribute count exceeds limit".into(),
            ));
        }
        attrs.push(pack_decode_attr(&mut body, cache, 0)?);
    }
    Ok(Packet { command, attrs })
}

/// Compute the 20-byte SHA-1 topic hash used in APNs `0x09`/`0x0A`/`0x11` packets.
pub fn topic_hash(topic: &str) -> [u8; 20] {
    Sha1::digest(topic.as_bytes()).into()
}

/// Extract the low 4 bytes of an incoming `0x0A` message ID for `0x0B` Ack replies.
pub fn low32_msg_id(msg_id: &[u8]) -> [u8; 4] {
    let mut out = [0u8; 4];
    if msg_id.len() >= 4 {
        out.copy_from_slice(&msg_id[msg_id.len() - 4..]);
    } else {
        out[4 - msg_id.len()..].copy_from_slice(msg_id);
    }
    out
}

// ---------------------------------------------------------------------------
// Packet builders (0x07..0x1D) & StatusKit channel subscriptions
// ---------------------------------------------------------------------------

/// Subscription descriptor for StatusKit / APNs pub-sub channel packet `0x1D`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSubscription {
    pub topic: String,
    pub channel_id: Vec<u8>,
    pub last_msg_ns: Option<u64>,
}

fn pb_write_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_write_bytes(field_num: u32, data: &[u8], out: &mut Vec<u8>) {
    pb_write_varint(((field_num as u64) << 3) | 2, out);
    pb_write_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn pb_write_u64(field_num: u32, val: u64, out: &mut Vec<u8>) {
    pb_write_varint((field_num as u64) << 3, out);
    pb_write_varint(val, out);
}

fn encode_channel_sub_proto(
    action: u64,
    checkpoint_only: bool,
    subs: &[ChannelSubscription],
) -> Vec<u8> {
    let mut proto = Vec::new();
    // field 1: action (1 = subscribe, 2 = unsubscribe)
    pb_write_u64(1, action, &mut proto);
    // field 2: checkpoint / initial sync flag
    pb_write_u64(2, u64::from(checkpoint_only), &mut proto);
    // repeated field 3: subscription entries
    for sub in subs {
        let mut entry = Vec::new();
        pb_write_bytes(1, sub.topic.as_bytes(), &mut entry);
        pb_write_bytes(2, &sub.channel_id, &mut entry);
        if let Some(ns) = sub.last_msg_ns {
            pb_write_u64(3, ns, &mut entry);
        }
        pb_write_bytes(3, &entry, &mut proto);
    }
    proto
}

/// Encode an APNs `0x1D` channel subscribe packet (`unk1 = 1`) for StatusKit pub-sub.
pub fn encode_subscribe_channels_packet(
    token: &[u8],
    index: u32,
    subs: &[ChannelSubscription],
    checkpoint_only: bool,
) -> Vec<u8> {
    let proto = encode_channel_sub_proto(1, checkpoint_only, subs);
    let attrs = vec![
        (PackedKey::FieldId(1), PackedValue::Bytes(index.to_be_bytes().to_vec())),
        (PackedKey::FieldId(2), PackedValue::Bytes(proto)),
        (PackedKey::FieldId(3), PackedValue::Bytes(token.to_vec())),
    ];
    pack_encode(CMD_CHANNEL_SUBSCRIPTION, &attrs)
}

/// Encode an APNs `0x1D` channel unsubscribe packet (`unk1 = 2`).
pub fn encode_unsubscribe_channels_packet(
    token: &[u8],
    index: u32,
    subs: &[ChannelSubscription],
) -> Vec<u8> {
    let proto = encode_channel_sub_proto(2, false, subs);
    let attrs = vec![
        (PackedKey::FieldId(1), PackedValue::Bytes(index.to_be_bytes().to_vec())),
        (PackedKey::FieldId(2), PackedValue::Bytes(proto)),
        (PackedKey::FieldId(3), PackedValue::Bytes(token.to_vec())),
    ];
    pack_encode(CMD_CHANNEL_SUBSCRIPTION, &attrs)
}

/// Build the `0x07` Connect packet attributes for an mTLS courier connection
/// (where the push certificate is authenticated in TLS, so fields `12`/`13`/`14`
/// are omitted).
pub fn build_connect_attrs_mtls(prev_token: Option<&[u8]>) -> Vec<(PackedKey, PackedValue)> {
    let mut attrs = Vec::with_capacity(4);
    if let Some(tok) = prev_token {
        if !tok.is_empty() {
            attrs.push((PackedKey::FieldId(1), PackedValue::Bytes(tok.to_vec())));
        }
    }
    attrs.push((PackedKey::FieldId(2), PackedValue::Int(1))); // state = 1
    attrs.push((PackedKey::FieldId(5), PackedValue::Int(65))); // flags = 65
    attrs.push((PackedKey::from_field_id(16), PackedValue::Int(9))); // protocol version = 9
    attrs
}

/// Build the `0x07` Connect packet attributes with explicit in-band cert/nonce/sig.
///
/// Connect nonce uses leading byte `0x00` (`0x00 || u64be(unix_ms) || rand8`),
/// distinct from IDS's `0x01` nonce prefix.
pub fn build_connect_attrs(
    cert_der: &[u8],
    key: &RsaPrivateKey,
    prev_token: Option<&[u8]>,
) -> Vec<(PackedKey, PackedValue)> {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut nonce = Vec::with_capacity(17);
    nonce.push(0x00);
    nonce.extend_from_slice(&ts_ms.to_be_bytes());
    let mut rand8 = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand8);
    nonce.extend_from_slice(&rand8);

    let raw_sig = key.sign_pkcs1_sha1(&nonce);
    let mut sig = Vec::with_capacity(2 + raw_sig.len());
    sig.push(0x01);
    sig.push(0x01);
    sig.extend_from_slice(&raw_sig);

    let mut attrs = Vec::with_capacity(7);
    if let Some(tok) = prev_token {
        if !tok.is_empty() {
            attrs.push((PackedKey::FieldId(1), PackedValue::Bytes(tok.to_vec())));
        }
    }
    attrs.push((PackedKey::FieldId(2), PackedValue::Int(1))); // state = 1
    attrs.push((PackedKey::FieldId(5), PackedValue::Int(65))); // flags = 65
    attrs.push((PackedKey::FieldId(12), PackedValue::Bytes(cert_der.to_vec())));
    attrs.push((PackedKey::FieldId(13), PackedValue::Bytes(nonce)));
    attrs.push((PackedKey::FieldId(14), PackedValue::Bytes(sig)));
    attrs.push((
        PackedKey::from_field_id(16),
        PackedValue::Int(9), // protocol version = 9
    ));
    attrs
}

/// Build the `0x07` Connect packet attributes with explicit in-band ECDSA BAA
/// cert chain (repeated field `12`: leaf then intermediate), `0x00` nonce (field `13`),
/// and `0x01 0x03 || DER(ECDSA-P256-SHA256(nonce))` signature (field `14`),
/// matching `apsd` (`APSProtocolParser`).
pub fn build_connect_attrs_ecdsa_with_signer(
    cert_chain_der: &[Vec<u8>],
    prev_token: Option<&[u8]>,
    sign_fn: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<(PackedKey, PackedValue)>> {
    if cert_chain_der.is_empty() {
        return Err(IMessageError::Apns(
            "ECDSA BAA Connect requires at least one certificate".into(),
        ));
    }
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut nonce = Vec::with_capacity(17);
    nonce.push(0x00);
    nonce.extend_from_slice(&ts_ms.to_be_bytes());
    let mut rand8 = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand8);
    nonce.extend_from_slice(&rand8);

    let raw_sig = sign_fn(&nonce)?;
    let mut sig = Vec::with_capacity(2 + raw_sig.len());
    sig.push(0x01);
    sig.push(0x03);
    sig.extend_from_slice(&raw_sig);

    let mut attrs = Vec::with_capacity(6 + cert_chain_der.len());
    if let Some(tok) = prev_token {
        if !tok.is_empty() {
            attrs.push((PackedKey::FieldId(1), PackedValue::Bytes(tok.to_vec())));
        }
    }
    attrs.push((PackedKey::FieldId(2), PackedValue::Int(1))); // state = 1
    // BAA presence flags (`apsd`: 0x8040 | 0x020A Wi-Fi | 0x2000 filter opt | 0x5000 BAA).
    attrs.push((PackedKey::FieldId(5), PackedValue::Int(0xF24A)));
    attrs.push((PackedKey::FieldId(6), PackedValue::Int(1))); // interface = Wi-Fi
    attrs.push((PackedKey::FieldId(7), PackedValue::Int(5))); // activeInterval = 5
    for cert in cert_chain_der {
        attrs.push((PackedKey::FieldId(12), PackedValue::Bytes(cert.clone())));
    }
    attrs.push((PackedKey::FieldId(13), PackedValue::Bytes(nonce)));
    attrs.push((PackedKey::FieldId(14), PackedValue::Bytes(sig)));
    attrs.push((PackedKey::from_field_id(16), PackedValue::Int(12))); // protocol version = 12 (BAA)
    attrs.push((PackedKey::from_field_id(17), PackedValue::Int(0))); // redirectCount = 0
    Ok(attrs)
}

/// Build the `0x07` Connect packet attributes with explicit in-band ECDSA cert chain/nonce/sig
/// signed via the local Apple Silicon hardware SEP BAA daemon (`BaaProfile::Apns`).
pub fn build_connect_attrs_ecdsa(
    cert_chain_der: &[Vec<u8>],
    socket_path: &Path,
    prev_token: Option<&[u8]>,
) -> Result<Vec<(PackedKey, PackedValue)>> {
    let client = AuroraBaaClient::new(socket_path.to_path_buf());
    build_connect_attrs_ecdsa_with_signer(cert_chain_der, prev_token, |nonce| {
        client.sign_ecdsa_sha256(BaaProfile::Apns, nonce)
    })
}

// ---------------------------------------------------------------------------
// Custom rustls client-certificate signer for RSA-1024 / RSA-2048 push keys
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ApnsRsaSigner {
    key: RsaPrivateKey,
    scheme: rustls::SignatureScheme,
}

impl rustls::sign::Signer for ApnsRsaSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        match self.scheme {
            rustls::SignatureScheme::RSA_PSS_SHA256 => self
                .key
                .sign_pss_sha256(message)
                .map_err(|e| rustls::Error::General(e.to_string())),
            rustls::SignatureScheme::RSA_PKCS1_SHA256 => Ok(self.key.sign_pkcs1_sha256(message)),
            rustls::SignatureScheme::RSA_PKCS1_SHA1 => Ok(self.key.sign_pkcs1_sha1(message)),
            other => Err(rustls::Error::General(format!(
                "unsupported APNs RSA scheme {other:?}"
            ))),
        }
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
struct ApnsRsaSigningKey {
    key: RsaPrivateKey,
}

impl rustls::sign::SigningKey for ApnsRsaSigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        // Prefer PSS-SHA256 (TLS 1.3), then PKCS1-SHA256 (TLS 1.2), then PKCS1-SHA1.
        for &pref in &[
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
        ] {
            if offered.contains(&pref) {
                return Some(Box::new(ApnsRsaSigner {
                    key: self.key.clone(),
                    scheme: pref,
                }));
            }
        }
        None
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::RSA
    }
}

#[derive(Debug)]
struct ApnsClientCertResolver {
    certified_key: Arc<rustls::sign::CertifiedKey>,
}

impl rustls::client::ResolvesClientCert for ApnsClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.certified_key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[allow(deprecated)]
fn build_apns_tls_config(cert_der: &[u8], key: &PushKey) -> Arc<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring TLS defaults are valid")
    .with_root_certificates(crate::tls::apple_root_store());

    let mut cfg = match key {
        PushKey::Rsa(rsa) => {
            let certified = Arc::new(rustls::sign::CertifiedKey::new(
                vec![rustls::pki_types::CertificateDer::from(cert_der.to_vec())],
                Arc::new(ApnsRsaSigningKey { key: rsa.clone() }),
            ));
            let mut c = builder.with_client_cert_resolver(Arc::new(ApnsClientCertResolver {
                certified_key: certified,
            }));
            // Offer ONLY `apns-pack-v1`. Apple replies with `apns-pack-v1:<send>:<recv>`,
            // which does not exact-match the offered bytes, so we disable exact ALPN
            // matching in rustls and strictly validate the prefix ourselves right after
            // handshake.
            c.alpn_protocols = vec![APNS_ALPN_PACK_V1.as_bytes().to_vec()];
            c
        }
        PushKey::AuroraSepBaa { .. } => {
            // `apsd` disables TLS client auth for BAA identities by offering
            // `apns-security-v3` alongside `apns-pack-v1` and authenticates in-band
            // in `0x07 Connect` via repeated field 12 (leaf + intermediate CA),
            // field 13 (`0x00` nonce), and field 14 (`0x01 0x03 || DER`).
            let mut c = builder.with_no_client_auth();
            c.alpn_protocols = vec![
                b"apns-security-v3".to_vec(),
                APNS_ALPN_PACK_V1.as_bytes().to_vec(),
            ];
            c
        }
    };
    cfg.check_selected_alpn = false;
    Arc::new(cfg)
}

/// Parse and validate the server-selected ALPN string.
/// Accepts `apns-pack-v1` or `apns-pack-v1:<send_cache>:<recv_cache>`.
/// Rejects missing ALPN, `apns-security-v3`, or any other protocol.
pub fn parse_negotiated_alpn(alpn_bytes: Option<&[u8]>) -> Result<(String, usize, usize)> {
    let raw = alpn_bytes.ok_or_else(|| {
        IMessageError::Apns("APNs server did not negotiate an ALPN protocol".into())
    })?;
    let s = std::str::from_utf8(raw)
        .map_err(|_| IMessageError::Apns("APNs ALPN is not valid UTF-8".into()))?;
    if s == APNS_ALPN_PACK_V1 {
        return Ok((s.to_owned(), DEFAULT_CACHE_LIMIT, DEFAULT_CACHE_LIMIT));
    }
    let Some(rest) = s.strip_prefix("apns-pack-v1:") else {
        return Err(IMessageError::Apns(format!(
            "unexpected APNs ALPN protocol '{s}' (expected apns-pack-v1)"
        )));
    };
    let mut parts = rest.split(':');
    let send_lim = parts
        .next()
        .and_then(|p| p.parse::<usize>().ok())
        .ok_or_else(|| IMessageError::Apns(format!("invalid send cache limit in ALPN '{s}'")))?;
    let recv_lim = parts
        .next()
        .and_then(|p| p.parse::<usize>().ok())
        .ok_or_else(|| IMessageError::Apns(format!("invalid recv cache limit in ALPN '{s}'")))?;
    Ok((
        s.to_owned(),
        send_lim.min(MAX_CACHE_LIMIT),
        recv_lim.min(MAX_CACHE_LIMIT),
    ))
}

// ---------------------------------------------------------------------------
// Courier & CourierLifecycle
// ---------------------------------------------------------------------------

/// Live bidirectional TLS connection to Apple's APNs packed courier (`apsd`).
pub struct Courier {
    stream: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    token: Vec<u8>,
    alpn: String,
    send_cache: SendCache,
    recv_cache: RecvCache,
    next_id: u32,
    enabled_topics: Vec<String>,
    poisoned: bool,
    #[cfg(test)]
    outbound_capture: Option<Vec<(String, Vec<u8>)>>,
}

impl Courier {
    /// Construct an offline loopback-backed `Courier` for unit tests that drive
    /// [`crate::messages::Messenger`] via queued notifications without live TLS I/O.
    #[cfg(test)]
    pub(crate) fn dummy_for_test(token: Vec<u8>) -> Self {
        Self::dummy_for_test_inner(token, false)
    }

    /// Construct an offline test `Courier` that captures outbound `send_message`
    /// payloads in memory instead of writing to the dummy TLS stream.
    #[cfg(test)]
    pub(crate) fn dummy_capturing_for_test(token: Vec<u8>) -> Self {
        Self::dummy_for_test_inner(token, true)
    }

    #[cfg(test)]
    fn dummy_for_test_inner(token: Vec<u8>, capture: bool) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let addr = listener.local_addr().expect("loopback addr");
        let tcp = TcpStream::connect(addr).expect("loopback connect");
        let _accepted = listener.accept().expect("loopback accept");
        let tls_cfg = crate::tls::apple_tls_config();
        let sni = rustls::pki_types::ServerName::try_from(DEFAULT_COURIER_HOSTNAME.to_owned())
            .expect("valid courier SNI");
        let conn = rustls::ClientConnection::new(tls_cfg, sni).expect("client connection");
        Self {
            stream: rustls::StreamOwned::new(conn, tcp),
            token,
            alpn: "apns-pack-v1".to_owned(),
            send_cache: SendCache::new(0),
            recv_cache: RecvCache::new(DEFAULT_CACHE_LIMIT),
            next_id: 1,
            enabled_topics: vec![
                "com.apple.madrid".to_owned(),
                "com.apple.private.ids".to_owned(),
            ],
            poisoned: false,
            outbound_capture: capture.then(Vec::new),
        }
    }

    #[cfg(test)]
    pub(crate) fn take_captured_messages(&mut self) -> Vec<(String, Vec<u8>)> {
        self.outbound_capture
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Connect to a randomly selected `<1..50>-courier.push.apple.com:5223` host,
    /// perform the `0x07` Connect / `0x08` ConnectAck handshake, and return a
    /// live `Courier`.
    pub fn connect(
        cert_der: &[u8],
        key: &RsaPrivateKey,
        prev_token: Option<&[u8]>,
    ) -> Result<Self> {
        Self::connect_with_push_key(cert_der, &PushKey::Rsa(key.clone()), prev_token)
    }

    /// Connect to a randomly selected courier host using either an RSA or hardware SEP BAA push key,
    /// rotating to another shard if TCP connect or TLS handshake stalls/fails.
    pub fn connect_with_push_key(
        cert_der: &[u8],
        key: &PushKey,
        prev_token: Option<&[u8]>,
    ) -> Result<Self> {
        let mut r = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut r);
        let start_idx = u32::from_be_bytes(r) % DEFAULT_COURIER_HOST_COUNT;
        let hosts = select_courier_hosts(
            DEFAULT_COURIER_HOSTNAME,
            DEFAULT_COURIER_HOST_COUNT,
            start_idx,
            COURIER_ROTATION_ATTEMPTS,
        );
        let mut last_err = None;
        for (i, host) in hosts.iter().enumerate() {
            match Self::connect_to_with_push_key(
                host,
                COURIER_PORT_PRIMARY,
                cert_der,
                key,
                prev_token,
            ) {
                Ok(courier) => return Ok(courier),
                Err(err @ (IMessageError::Network(_) | IMessageError::Io(_))) => {
                    if i + 1 < hosts.len() {
                        log::warn!(
                            "APNs courier connect to {host} failed ({err}); rotating shard"
                        );
                    }
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            IMessageError::Network("no APNs courier hosts available".into())
        }))
    }

    /// Connect to a specific courier `host` and `port` (SNI is always `courier.push.apple.com`).
    pub fn connect_to(
        host: &str,
        port: u16,
        cert_der: &[u8],
        key: &RsaPrivateKey,
        prev_token: Option<&[u8]>,
    ) -> Result<Self> {
        Self::connect_to_with_push_key(host, port, cert_der, &PushKey::Rsa(key.clone()), prev_token)
    }

    /// Connect to a specific courier `host` and `port` using either an RSA or hardware SEP BAA push key.
    pub fn connect_to_with_push_key(
        host: &str,
        port: u16,
        cert_der: &[u8],
        key: &PushKey,
        prev_token: Option<&[u8]>,
    ) -> Result<Self> {
        let inband_ecdsa = matches!(key, PushKey::AuroraSepBaa { .. });
        Self::connect_once(host, port, cert_der, key, prev_token, inband_ecdsa)
    }

    fn connect_once(
        host: &str,
        port: u16,
        cert_der: &[u8],
        key: &PushKey,
        prev_token: Option<&[u8]>,
        inband_ecdsa: bool,
    ) -> Result<Self> {
        let tls_cfg = build_apns_tls_config(cert_der, key);
        let sni = rustls::pki_types::ServerName::try_from(DEFAULT_COURIER_HOSTNAME.to_owned())
            .map_err(|e| IMessageError::Apns(format!("courier SNI: {e}")))?;
        let conn = rustls::ClientConnection::new(tls_cfg, sni)
            .map_err(|e| IMessageError::Apns(format!("courier TLS init: {e}")))?;

        let tcp = connect_tcp_with_timeout(host, port, COURIER_TCP_CONNECT_TIMEOUT)?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(COURIER_TLS_HANDSHAKE_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(COURIER_TLS_HANDSHAKE_TIMEOUT));

        let mut stream = rustls::StreamOwned::new(conn, tcp);
        // Complete TLS handshake explicitly within a bounded deadline so a stalled
        // socket fails fast instead of hanging 30s, then restore steady-state timeouts.
        complete_tls_handshake(&mut stream, COURIER_TLS_HANDSHAKE_TIMEOUT)?;
        let _ = stream.sock.set_read_timeout(Some(COURIER_IO_TIMEOUT));
        let _ = stream.sock.set_write_timeout(Some(COURIER_IO_TIMEOUT));
        let (alpn, _send_lim, recv_lim) = parse_negotiated_alpn(stream.conn.alpn_protocol())?;

        let mut id_seed = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut id_seed);
        let next_id = (u32::from_be_bytes(id_seed) & 0x7FFF_FFFF).max(1);

        let mut courier = Self {
            stream,
            token: prev_token.unwrap_or(&[]).to_vec(),
            alpn,
            send_cache: SendCache::new(0),
            recv_cache: RecvCache::new(recv_lim),
            next_id,
            enabled_topics: Vec::new(),
            poisoned: false,
            #[cfg(test)]
            outbound_capture: None,
        };

        // 0x07 Connect -> 0x08 ConnectAck
        let connect_attrs = match (inband_ecdsa, key) {
            (
                true,
                PushKey::AuroraSepBaa {
                    socket_path,
                    cert_chain_der,
                },
            ) => {
                let fallback_chain;
                let chain = if cert_chain_der.is_empty() {
                    fallback_chain = vec![cert_der.to_vec()];
                    &fallback_chain[..]
                } else {
                    &cert_chain_der[..]
                };
                build_connect_attrs_ecdsa(chain, socket_path, prev_token)?
            }
            _ => build_connect_attrs_mtls(prev_token),
        };
        courier.send_packet(CMD_CONNECT, &connect_attrs)?;

        let ack = courier.read_packet()?;
        let (status, assigned_token) = ack.as_connect_ack().ok_or_else(|| {
            IMessageError::Apns(format!(
                "expected 0x08 ConnectAck after Connect, got 0x{:02x}",
                ack.command
            ))
        })?;
        if status != 0 {
            return Err(IMessageError::Apns(format!(
                "APNs ConnectAck rejected with status {status}"
            )));
        }
        if let Some(tok) = assigned_token {
            if !tok.is_empty() {
                courier.token = tok;
            }
        }
        if courier.token.is_empty() {
            return Err(IMessageError::Apns(
                "APNs ConnectAck succeeded without a push token".into(),
            ));
        }

        Ok(courier)
    }

    /// Active 32-byte APNs base push token for this session.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// Server-negotiated ALPN protocol string (e.g. `apns-pack-v1:4096:4096`).
    pub fn negotiated_alpn(&self) -> &str {
        &self.alpn
    }

    /// Return `true` when this courier stream has suffered a framing/cache desync or fatal I/O
    /// error and must be reconnected before reuse.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Generate the next positive 32-bit message ID.
    pub fn next_msg_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    /// Configure the underlying TCP read timeout (`None` for blocking reads).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.stream
            .sock
            .set_read_timeout(timeout)
            .map_err(IMessageError::Io)
    }

    /// Encode and write one `apns-pack-v1` packet using this connection's [`SendCache`].
    pub fn send_packet(&mut self, command: u8, attrs: &[(PackedKey, PackedValue)]) -> Result<()> {
        let wire = pack_encode_with_cache(command, attrs, &mut self.send_cache);
        self.send_raw_packet(&wire)
    }

    /// Write pre-encoded packet bytes directly to the TLS stream and flush.
    pub fn send_raw_packet(&mut self, wire: &[u8]) -> Result<()> {
        if self.poisoned {
            return Err(IMessageError::Network(
                "APNs courier stream desynced; reconnect required".into(),
            ));
        }
        if let Err(e) = self.stream.write_all(wire) {
            self.poisoned = true;
            return Err(IMessageError::Network(format!("courier write: {e}")));
        }
        if let Err(e) = self.stream.flush() {
            self.poisoned = true;
            return Err(IMessageError::Network(format!("courier flush: {e}")));
        }
        Ok(())
    }

    /// Send `0x14` SetState (`1=state`, `2=0x7FFFFFFF`).
    pub fn set_state(&mut self, state: u8) -> Result<()> {
        let attrs = vec![
            (PackedKey::FieldId(1), PackedValue::Int(i64::from(state))),
            (PackedKey::FieldId(2), PackedValue::Int(0x7FFF_FFFF)),
        ];
        self.send_packet(CMD_SET_STATE, &attrs)
    }

    /// Currently subscribed APNs enabled topics (populated by [`Self::filter_topics`]).
    pub fn enabled_topics(&self) -> &[String] {
        &self.enabled_topics
    }

    /// Send `0x09` FilterTopics subscribing to `enabled` topic names.
    pub fn filter_topics(&mut self, enabled: &[String]) -> Result<()> {
        self.filter_topics_full(enabled, &[], &[], &[])
    }

    /// Send `0x09` FilterTopics with all four APNs topic lists
    /// (`2=enabled`, `3=ignored`, `4=opportunistic`, `5=paused`).
    pub fn filter_topics_full(
        &mut self,
        enabled: &[String],
        ignored: &[String],
        opportunistic: &[String],
        paused: &[String],
    ) -> Result<()> {
        let mut attrs = Vec::with_capacity(
            1 + enabled.len() + ignored.len() + opportunistic.len() + paused.len(),
        );
        attrs.push((
            PackedKey::FieldId(1),
            PackedValue::Bytes(self.token.clone()),
        ));
        for t in enabled {
            attrs.push((
                PackedKey::FieldId(2),
                PackedValue::Bytes(topic_hash(t).to_vec()),
            ));
        }
        for t in ignored {
            attrs.push((
                PackedKey::FieldId(3),
                PackedValue::Bytes(topic_hash(t).to_vec()),
            ));
        }
        for t in opportunistic {
            attrs.push((
                PackedKey::FieldId(4),
                PackedValue::Bytes(topic_hash(t).to_vec()),
            ));
        }
        for t in paused {
            attrs.push((
                PackedKey::FieldId(5),
                PackedValue::Bytes(topic_hash(t).to_vec()),
            ));
        }
        self.send_packet(CMD_FILTER_TOPICS, &attrs)?;
        self.enabled_topics = enabled.to_vec();
        Ok(())
    }

    /// Send an outbound `0x0A` SendMessage packet on `topic` using this session's
    /// base push token and `msg_id`.
    pub fn send_message(&mut self, topic: &str, payload: &[u8], msg_id: u32) -> Result<()> {
        #[cfg(test)]
        if let Some(cap) = self.outbound_capture.as_mut() {
            cap.push((topic.to_owned(), payload.to_vec()));
            return Ok(());
        }
        let dest = self.token.clone();
        self.send_message_to(topic, &dest, payload, msg_id)
    }

    /// Send an outbound `0x0A` SendMessage packet with an auto-assigned message ID.
    pub fn send_message_auto(&mut self, topic: &str, payload: &[u8]) -> Result<u32> {
        let msg_id = self.next_msg_id();
        self.send_message(topic, payload, msg_id)?;
        Ok(msg_id)
    }

    /// Send an outbound `0x0A` SendMessage packet with an explicit `dest_token`.
    pub fn send_message_to(
        &mut self,
        topic: &str,
        dest_token: &[u8],
        payload: &[u8],
        msg_id: u32,
    ) -> Result<()> {
        let attrs = vec![
            (
                PackedKey::FieldId(1),
                PackedValue::Bytes(topic_hash(topic).to_vec()),
            ),
            (
                PackedKey::FieldId(2),
                PackedValue::Bytes(dest_token.to_vec()),
            ),
            (PackedKey::FieldId(3), PackedValue::Bytes(payload.to_vec())),
            (PackedKey::FieldId(4), PackedValue::Int(i64::from(msg_id))),
        ];
        self.send_packet(CMD_MESSAGE, &attrs)
    }

    /// Wait up to `timeout` for the next incoming `0x0A` Notification packet,
    /// transparently handling KeepAlive (`0x0C`) and skipping non-notification
    /// control packets (`0x0B` Ack, `0x0D` KeepAliveAck, `0x0E` NoStorage).
    pub fn recv_notification(&mut self, timeout: Duration) -> Result<Option<IncomingNotification>> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                return Ok(None);
            }
            let Some(pkt) = self.read_packet_timeout(rem)? else {
                return Ok(None);
            };
            match pkt.command {
                CMD_MESSAGE => {
                    if let Some(notif) = pkt.as_notification() {
                        return Ok(Some(notif));
                    }
                }
                CMD_KEEPALIVE => {
                    let _ = self.send_packet(CMD_KEEPALIVE_ACK, &[]);
                }
                _ => {}
            }
        }
    }

    /// Acknowledge an incoming `0x0A` Notification (`0x0B` Ack, status `0`).
    pub fn ack_notification(&mut self, msg_id: &[u8]) -> Result<()> {
        self.send_ack(msg_id, 0)
    }

    /// Acknowledge an incoming `0x0A` Notification (`0x0B` Ack) using the low 4 bytes
    /// of its message ID and `status` (`0` = delivered).
    pub fn send_ack(&mut self, msg_id: &[u8], status: u8) -> Result<()> {
        let low32 = low32_msg_id(msg_id);
        let attrs = vec![
            (
                PackedKey::FieldId(1),
                PackedValue::Bytes(self.token.clone()),
            ),
            (
                PackedKey::FieldId(4),
                PackedValue::Int(i64::from(u32::from_be_bytes(low32))),
            ),
            (PackedKey::FieldId(8), PackedValue::Int(i64::from(status))),
        ];
        self.send_packet(CMD_ACK, &attrs)
    }

    /// Send a `0x0C` KeepAlive ping (server answers with `0x0D` KeepAliveAck).
    pub fn keepalive(&mut self) -> Result<()> {
        self.send_packet(CMD_KEEPALIVE, &[])
    }

    /// Send a `0x0F` Flush packet (`1=want_padding`).
    pub fn flush(&mut self, want_padding: u16) -> Result<()> {
        let attrs = vec![(
            PackedKey::FieldId(1),
            PackedValue::Int(i64::from(want_padding)),
        )];
        self.send_packet(CMD_FLUSH, &attrs)
    }

    /// Send a `0x11` TokenGenerate request to derive a per-topic push token (`0x12` reply).
    pub fn request_topic_token(&mut self, topic: &str) -> Result<()> {
        let attrs = vec![
            (
                PackedKey::FieldId(1),
                PackedValue::Bytes(self.token.clone()),
            ),
            (
                PackedKey::FieldId(2),
                PackedValue::Bytes(topic_hash(topic).to_vec()),
            ),
        ];
        self.send_packet(CMD_TOKEN_GENERATE, &attrs)
    }

    /// Subscribe to StatusKit / APNs pub-sub channels via packet `0x1D`.
    pub fn subscribe_channels(
        &mut self,
        index: u32,
        subs: &[ChannelSubscription],
        checkpoint_only: bool,
    ) -> Result<()> {
        let proto = encode_channel_sub_proto(1, checkpoint_only, subs);
        let attrs = vec![
            (
                PackedKey::FieldId(1),
                PackedValue::Bytes(index.to_be_bytes().to_vec()),
            ),
            (PackedKey::FieldId(2), PackedValue::Bytes(proto)),
            (
                PackedKey::FieldId(3),
                PackedValue::Bytes(self.token.clone()),
            ),
        ];
        self.send_packet(CMD_CHANNEL_SUBSCRIPTION, &attrs)
    }

    /// Unsubscribe from StatusKit / APNs pub-sub channels via packet `0x1D` (`unk1 = 2`).
    pub fn unsubscribe_channels(
        &mut self,
        index: u32,
        subs: &[ChannelSubscription],
    ) -> Result<()> {
        let proto = encode_channel_sub_proto(2, false, subs);
        let attrs = vec![
            (
                PackedKey::FieldId(1),
                PackedValue::Bytes(index.to_be_bytes().to_vec()),
            ),
            (PackedKey::FieldId(2), PackedValue::Bytes(proto)),
            (
                PackedKey::FieldId(3),
                PackedValue::Bytes(self.token.clone()),
            ),
        ];
        self.send_packet(CMD_CHANNEL_SUBSCRIPTION, &attrs)
    }

    fn read_packet_body(&mut self, command: u8) -> Result<Packet> {
        let body_len = match read_body_len_from_reader(&mut self.stream) {
            Ok(n) => n,
            Err(e) => {
                self.poisoned = true;
                log::warn!(
                    "APNs body length read failed (cmd=0x{command:02x} alpn={} klen={} vlen={}): {e}",
                    self.alpn,
                    self.recv_cache.kcache.len(),
                    self.recv_cache.vcache.len(),
                );
                return Err(e);
            }
        };
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            if let Err(e) = self.stream.read_exact(&mut body) {
                self.poisoned = true;
                log::warn!(
                    "APNs body read failed mid-frame (cmd=0x{command:02x} alpn={} body_len={} klen={} vlen={}): {e}",
                    self.alpn,
                    body_len,
                    self.recv_cache.kcache.len(),
                    self.recv_cache.vcache.len(),
                );
                return Err(IMessageError::Io(e));
            }
        }
        let mut cursor = body.as_slice();
        let mut attrs = Vec::new();
        while !cursor.is_empty() {
            if attrs.len() >= MAX_PACK_CONTAINER_ENTRIES {
                self.poisoned = true;
                log::warn!(
                    "APNs attr count exceeded limit (cmd=0x{command:02x} alpn={} body_len={} attrs={})",
                    self.alpn,
                    body.len(),
                    attrs.len(),
                );
                return Err(IMessageError::Apns(
                    "incoming packet attribute count exceeds limit".into(),
                ));
            }
            match pack_decode_attr(&mut cursor, &mut self.recv_cache, 0) {
                Ok(a) => attrs.push(a),
                Err(e) => {
                    self.poisoned = true;
                    let off = body.len().saturating_sub(cursor.len());
                    let start = off.saturating_sub(4);
                    let end = (off + 8).min(body.len());
                    log::warn!(
                        "APNs packed decode failed (cmd=0x{command:02x} alpn={} body_len={} off={} klen={} vlen={} vbytes={} bytes={}): {e}",
                        self.alpn,
                        body.len(),
                        off,
                        self.recv_cache.kcache.len(),
                        self.recv_cache.vcache.len(),
                        self.recv_cache.vcache_bytes(),
                        hex::encode(&body[start..end]),
                    );
                    return Err(e);
                }
            }
        }
        Ok(Packet { command, attrs })
    }

    /// Read and decode one `apns-pack-v1` packet from the courier stream.
    pub fn read_packet(&mut self) -> Result<Packet> {
        if self.poisoned {
            return Err(IMessageError::Network(
                "APNs courier stream desynced; reconnect required".into(),
            ));
        }
        let mut cmd_buf = [0u8; 1];
        if let Err(e) = self.stream.read_exact(&mut cmd_buf) {
            self.poisoned = true;
            return Err(IMessageError::Io(e));
        }
        self.read_packet_body(cmd_buf[0])
    }

    /// Read one packet with a bounded read timeout. Returns `Ok(None)` when the
    /// read times out cleanly before any packet header byte arrives.
    pub fn read_packet_timeout(&mut self, timeout: Duration) -> Result<Option<Packet>> {
        if self.poisoned {
            return Err(IMessageError::Network(
                "APNs courier stream desynced; reconnect required".into(),
            ));
        }
        self.set_read_timeout(Some(timeout))?;
        let mut cmd_buf = [0u8; 1];
        match self.stream.read(&mut cmd_buf) {
            Ok(0) => {
                self.poisoned = true;
                Err(IMessageError::Network("courier EOF".into()))
            }
            Ok(1) => {
                // Header byte arrived; give full body a generous read timeout so we never split a frame.
                let _ = self.set_read_timeout(Some(timeout.max(Duration::from_secs(10))));
                self.read_packet_body(cmd_buf[0]).map(Some)
            }
            Ok(_) => unreachable!(),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => {
                self.poisoned = true;
                Err(IMessageError::Io(e))
            }
        }
    }
}

/// Interleave IPv4 and IPv6 addresses (starting with IPv4) so a blackholed IPv6
/// route on VPN/dual-stack networks fails over cleanly to IPv4 and vice versa.
fn order_socket_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        match addr {
            SocketAddr::V4(_) => v4.push(addr),
            SocketAddr::V6(_) => v6.push(addr),
        }
    }
    let mut ordered = Vec::with_capacity(v4.len() + v6.len());
    let mut i4 = v4.into_iter();
    let mut i6 = v6.into_iter();
    loop {
        match (i4.next(), i6.next()) {
            (Some(a), Some(b)) => {
                ordered.push(a);
                ordered.push(b);
            }
            (Some(a), None) => ordered.push(a),
            (None, Some(b)) => ordered.push(b),
            (None, None) => break,
        }
    }
    ordered
}

/// Resolve `(host, port)` and connect within a single bounded `total_timeout`
/// (covering both DNS resolution and ordered per-address TCP connect attempts)
/// so a stalled resolver or blackholed IP never hangs 30s+.
fn connect_tcp_with_timeout(host: &str, port: u16, total_timeout: Duration) -> Result<TcpStream> {
    let deadline = Instant::now() + total_timeout;
    let host_owned = host.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<SocketAddr>>());
        let _ = tx.send(res);
    });
    let rem_dns = deadline.saturating_duration_since(Instant::now());
    let resolved = match rx.recv_timeout(rem_dns) {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(e)) => {
            return Err(IMessageError::Network(format!(
                "courier resolve {host}:{port}: {e}"
            )));
        }
        Err(_) => {
            return Err(IMessageError::Network(format!(
                "courier resolve {host}:{port}: timed out after {}s",
                total_timeout.as_secs()
            )));
        }
    };
    if resolved.is_empty() {
        return Err(IMessageError::Network(format!(
            "courier resolve {host}:{port}: no addresses returned"
        )));
    }
    let ordered = order_socket_addrs(resolved);
    let multi = ordered.len() > 1;
    let mut last_err: Option<std::io::Error> = None;

    for addr in ordered {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let slice = if multi {
            rem.min(COURIER_TCP_PER_ADDR_TIMEOUT)
        } else {
            rem
        }
        .max(Duration::from_millis(1));
        match TcpStream::connect_timeout(&addr, slice) {
            Ok(tcp) => return Ok(tcp),
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| format!("timed out after {}s", total_timeout.as_secs()));
    Err(IMessageError::Network(format!(
        "courier connect {host}:{port}: {detail}"
    )))
}

/// Drive a `rustls` client TLS handshake to completion within a hard `timeout`,
/// stepping one `write_tls` / `read_tls` syscall per iteration so a trickling
/// peer cannot extend the handshake past the deadline, and handling `Interrupted`
/// and transient `WouldBlock`/`TimedOut` cleanly.
fn complete_tls_handshake(
    stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while stream.conn.is_handshaking() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(IMessageError::Network(format!(
                "courier TLS handshake timed out after {}s",
                timeout.as_secs()
            )));
        }
        // Never pass a sub-millisecond Duration to setsockopt(SO_RCVTIMEO/SO_SNDTIMEO),
        // because 0 microseconds disables the socket timeout on Linux.
        let sock_timeout = rem.max(Duration::from_millis(1));
        let _ = stream.sock.set_read_timeout(Some(sock_timeout));
        let _ = stream.sock.set_write_timeout(Some(sock_timeout));

        if stream.conn.wants_write() {
            match stream.conn.write_tls(&mut stream.sock) {
                Ok(0) => {
                    return Err(IMessageError::Network(
                        "courier TLS handshake: unexpected EOF on write".into(),
                    ));
                }
                Ok(_) => continue,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(IMessageError::Network(format!(
                            "courier TLS handshake: {e}"
                        )));
                    }
                    std::thread::sleep(left.min(Duration::from_millis(10)));
                    continue;
                }
                Err(e) => {
                    return Err(IMessageError::Network(format!(
                        "courier TLS handshake: {e}"
                    )));
                }
            }
        }

        if stream.conn.wants_read() {
            match stream.conn.read_tls(&mut stream.sock) {
                Ok(0) => {
                    return Err(IMessageError::Network(
                        "courier TLS handshake: peer closed connection".into(),
                    ));
                }
                Ok(_) => {
                    stream.conn.process_new_packets().map_err(|e| {
                        IMessageError::Network(format!("courier TLS handshake: {e}"))
                    })?;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(IMessageError::Network(format!(
                            "courier TLS handshake: {e}"
                        )));
                    }
                    std::thread::sleep(left.min(Duration::from_millis(10)));
                }
                Err(e) => {
                    return Err(IMessageError::Network(format!(
                        "courier TLS handshake: {e}"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Advance a 0-based courier shard index deterministically across `count` shards.
fn next_courier_host_index(prev: u32, count: u32) -> u32 {
    let c = count.max(1);
    if c <= 1 {
        return 0;
    }
    let step = if c % COURIER_ROTATION_STRIDE != 0 {
        COURIER_ROTATION_STRIDE
    } else {
        1
    };
    (prev + step) % c
}

/// Generate up to `max_hosts` distinct `<1..=host_count>-<hostname>` shards
/// starting at 0-based `start_idx`.
fn select_courier_hosts(
    hostname: &str,
    host_count: u32,
    start_idx: u32,
    max_hosts: usize,
) -> Vec<String> {
    let count = host_count.max(1);
    let n = max_hosts.max(1).min(count as usize);
    let mut out = Vec::with_capacity(n);
    let mut idx = start_idx % count;
    for _ in 0..n {
        out.push(format!("{}-{hostname}", idx + 1));
        idx = next_courier_host_index(idx, count);
    }
    out
}

/// Manages APNs courier connection setup, topic filter restoration, push-token
/// persistence, shard rotation, and capped exponential-backoff reconnection (`1s..30s`).
#[derive(Clone)]
pub struct CourierLifecycle {
    cert_der: Vec<u8>,
    key: PushKey,
    token: Option<Vec<u8>>,
    topics: Vec<String>,
    hostname: String,
    host_count: u32,
    port: u16,
    backoff_attempt: u32,
    last_host_idx: Option<u32>,
}

impl CourierLifecycle {
    pub fn new(cert_der: Vec<u8>, key: RsaPrivateKey, token: Option<Vec<u8>>) -> Self {
        Self::new_with_push_key(cert_der, PushKey::Rsa(key), token)
    }

    pub fn new_with_push_key(cert_der: Vec<u8>, key: PushKey, token: Option<Vec<u8>>) -> Self {
        Self {
            cert_der,
            key,
            token,
            topics: Vec::new(),
            hostname: DEFAULT_COURIER_HOSTNAME.to_owned(),
            host_count: DEFAULT_COURIER_HOST_COUNT,
            port: COURIER_PORT_PRIMARY,
            backoff_attempt: 0,
            last_host_idx: None,
        }
    }

    pub fn from_push_identity(push: &PushIdentity) -> Self {
        let tok = if push.token.is_empty() {
            None
        } else {
            Some(push.token.clone())
        };
        Self::new_with_push_key(push.cert_der.clone(), push.key.clone(), tok)
    }

    /// Set the APNs topics subscribed automatically after `ConnectAck`.
    pub fn set_topics(&mut self, topics: &[String]) {
        self.topics = topics.to_vec();
    }

    /// Subscribe to [`DEFAULT_APNS_TOPICS`] (iMessage + IDS + FaceTime Multi/Video + QuickRelay).
    pub fn with_default_topics(mut self) -> Self {
        self.topics = DEFAULT_APNS_TOPICS
            .iter()
            .map(|t| (*t).to_owned())
            .collect();
        self
    }

    pub fn topics(&self) -> &[String] {
        &self.topics
    }

    /// Most recently assigned 32-byte APNs base push token, if known.
    pub fn token(&self) -> Option<&[u8]> {
        self.token.as_deref()
    }

    pub fn set_hostname(&mut self, hostname: impl Into<String>) {
        self.hostname = hostname.into();
    }

    pub fn set_host_count(&mut self, host_count: u32) {
        self.host_count = host_count.max(1);
    }

    pub fn set_port(&mut self, port: u16) {
        self.port = port;
    }

    /// Compute the capped exponential reconnect backoff (`1s, 2s, 4s, 8s, 16s, 30s`).
    pub fn backoff_delay(attempt: u32) -> Duration {
        let secs = 1u64.checked_shl(attempt.min(5)).unwrap_or(30).min(30);
        Duration::from_secs(secs)
    }

    /// Connect to the courier, restore `SetState(1)` -> empty `Filter` -> full
    /// `Filter(topics)`, and update the cached push token.
    pub fn connect(&mut self) -> Result<Courier> {
        let (courier, _changed) = self.connect_tracking_rotation()?;
        Ok(courier)
    }

    /// Connect and also report whether Apple rotated the 32-byte push token.
    /// Rotates across distinct courier shards on TCP/TLS connect failure so a
    /// stalled shard never causes repeated 30s hangs against the same host.
    pub fn connect_tracking_rotation(&mut self) -> Result<(Courier, bool)> {
        let count = self.host_count.max(1);
        let start_idx = match self.last_host_idx {
            Some(prev) => next_courier_host_index(prev, count),
            None => {
                let mut r = [0u8; 4];
                rand::rngs::OsRng.fill_bytes(&mut r);
                u32::from_be_bytes(r) % count
            }
        };
        let attempts = if count > 1 {
            COURIER_ROTATION_ATTEMPTS.min(count as usize)
        } else {
            1
        };

        let prev = self.token.clone();
        let mut courier_opt = None;
        let mut last_err = None;
        let mut idx = start_idx;
        for attempt in 0..attempts {
            self.last_host_idx = Some(idx);
            let host = format!("{}-{}", idx + 1, self.hostname);
            match Courier::connect_to_with_push_key(
                &host,
                self.port,
                &self.cert_der,
                &self.key,
                prev.as_deref(),
            ) {
                Ok(c) => {
                    courier_opt = Some(c);
                    break;
                }
                Err(err @ (IMessageError::Network(_) | IMessageError::Io(_))) => {
                    if attempt + 1 < attempts {
                        log::warn!(
                            "APNs courier connect to {host} failed ({err}); rotating to next shard"
                        );
                    }
                    last_err = Some(err);
                    idx = next_courier_host_index(idx, count);
                }
                Err(err) => return Err(err),
            }
        }
        let mut courier = match courier_opt {
            Some(c) => c,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    IMessageError::Network("APNs courier connect failed".into())
                }));
            }
        };

        // Restore active state and topic filters per apsd lifecycle.
        courier.set_state(1)?;
        courier.filter_topics(&[])?;
        if !self.topics.is_empty() {
            courier.filter_topics(&self.topics)?;
        }

        let new_tok = courier.token().to_vec();
        let token_changed = prev.as_deref().is_some_and(|old| !old.is_empty() && old != new_tok.as_slice());
        self.token = Some(new_tok);
        self.backoff_attempt = 0;
        Ok((courier, token_changed))
    }

    /// Sleep for the capped exponential backoff (`1s..30s`) and reconnect.
    /// Returns `(courier, token_changed)`.
    pub fn reconnect(&mut self) -> Result<(Courier, bool)> {
        let delay = Self::backoff_delay(self.backoff_attempt);
        self.backoff_attempt = self.backoff_attempt.saturating_add(1);
        std::thread::sleep(delay);
        self.connect_tracking_rotation()
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_1024_keygen_serialization_and_signatures() {
        let key = RsaPrivateKey::generate(1024).expect("RSA-1024 keygen");
        assert_eq!(key.bit_len(), 1024);
        assert_eq!(key.modulus_len(), 128);

        // PKCS#1 DER roundtrip
        let pkcs1 = key.to_pkcs1_der();
        let restored1 = RsaPrivateKey::from_pkcs1_der(&pkcs1).unwrap();
        assert_eq!(restored1, key);

        // PKCS#8 DER roundtrip
        let pkcs8 = key.to_pkcs8_der();
        let restored8 = RsaPrivateKey::from_pkcs8_der(&pkcs8).unwrap();
        assert_eq!(restored8, key);

        // PEM roundtrip
        let pem = key.to_pkcs1_pem();
        assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----\n"));
        let restored_pem = RsaPrivateKey::from_pem_or_der(pem.as_bytes()).unwrap();
        assert_eq!(restored_pem, key);

        // SPKI DER structure check
        let spki = key.to_spki_der();
        assert_eq!(spki[0], 0x30);

        // PKCS#1 v1.5 SHA-1, SHA-256, and PSS-SHA256 signatures
        let msg = b"apple-apns-courier-test-vector";
        let sig1 = key.sign_pkcs1_sha1(msg);
        assert_eq!(sig1.len(), 128);
        assert!(key.verify_pkcs1_sha1(msg, &sig1));
        assert!(!key.verify_pkcs1_sha1(b"tampered", &sig1));

        let sig256 = key.sign_pkcs1_sha256(msg);
        assert_eq!(sig256.len(), 128);
        assert!(key.verify_pkcs1_sha256(msg, &sig256));
        assert!(!key.verify_pkcs1_sha256(b"tampered", &sig256));

        let pss = key.sign_pss_sha256(msg).unwrap();
        assert_eq!(pss.len(), 128);
        assert!(key.verify_pss_sha256(msg, &pss));
        assert!(!key.verify_pss_sha256(b"tampered", &pss));
    }

    #[test]
    fn albert_csr_activation_plist_and_cert_parser() {
        let push_key = RsaPrivateKey::generate(1024).unwrap();
        let fp_key = RsaPrivateKey::generate(1024).unwrap();

        let csr = build_albert_csr(&push_key, "11111111-2222-4333-8444-555555555555");
        assert_eq!(csr[0], 0x30);
        // Verify CSR signature over CertificationRequestInfo
        let mut top = csr.as_slice();
        let (_, mut seq, _) = read_der_tlv(&mut top).unwrap();
        let (_, _, cri_full) = read_der_tlv(&mut seq).unwrap();
        let _sig_alg = read_der_tlv(&mut seq).unwrap();
        let (bs_tag, bs_body, _) = read_der_tlv(&mut seq).unwrap();
        assert_eq!(bs_tag, 0x03);
        assert_eq!(bs_body[0], 0x00);
        assert!(push_key.verify_pkcs1_sha256(cri_full, &bs_body[1..]));

        // Build ActivationInfoXML + FairPlaySignature and verify signature
        let outer_xml = build_albert_activation_plist(&push_key, &fp_key).unwrap();
        let v: plist::Value = plist::from_bytes(&outer_xml).unwrap();
        let d = v.as_dictionary().unwrap();
        let info_xml = d.get("ActivationInfoXML").unwrap().as_data().unwrap();
        let fp_sig = d.get("FairPlaySignature").unwrap().as_data().unwrap();
        assert!(fp_key.verify_pkcs1_sha1(info_xml, fp_sig));

        // Parse simulated Albert <Protocol> HTML wrapper
        let fake_der = vec![0x30, 0x82, 0x00, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
        let fake_pem = encode_pem("CERTIFICATE", &fake_der);
        let b64_pem = base64::engine::general_purpose::STANDARD.encode(fake_pem.as_bytes());
        let html = format!(
            "<html><body><Protocol><plist version=\"1.0\"><dict>\
             <key>device-activation</key><dict><key>activation-record</key><dict>\
             <key>DeviceCertificate</key><data>{b64_pem}</data>\
             </dict></dict></dict></plist></Protocol></body></html>"
        );
        let parsed = parse_albert_device_certificate(html.as_bytes()).unwrap();
        assert_eq!(parsed, fake_der);
    }

    #[test]
    fn packed_codec_roundtrips_all_value_types_and_fifo_caches() {
        let mut sc = SendCache::new(DEFAULT_CACHE_LIMIT);
        let mut rc = RecvCache::new(DEFAULT_CACHE_LIMIT);

        let token = vec![0xAA; 32];
        let nested_dict = PackedValue::Dict(vec![
            (PackedKey::Bytes(b"long_key_name".to_vec()), PackedValue::String("hello world".into())),
            (PackedKey::Bytes(b"long_key_name".to_vec()), PackedValue::Int(-123456789)),
            (PackedKey::FieldId(3), PackedValue::Bool(true)),
            (PackedKey::FieldId(4), PackedValue::Bool(false)),
            (
                PackedKey::FieldId(5),
                PackedValue::Array(vec![
                    PackedValue::Int(0),
                    PackedValue::Int(31),
                    PackedValue::Int(32),
                    PackedValue::Int(-1),
                    PackedValue::Int(i64::MIN),
                    PackedValue::Bytes(vec![0xDE; 300]), // triggers tagged length continuation
                ]),
            ),
        ]);

        let attrs = vec![
            (PackedKey::FieldId(1), PackedValue::Bytes(token.clone())),
            (PackedKey::FieldId(2), PackedValue::Bytes(token.clone())), // vcache hit!
            (PackedKey::from_field_id(16), PackedValue::Bytes(vec![9])), // field ID >= 16 via kcache
            (PackedKey::FieldId(7), nested_dict.clone()),
        ];

        let wire1 = pack_encode_with_cache(CMD_MESSAGE, &attrs, &mut sc);
        let pkt1 = pack_decode_packet(&wire1, &mut rc).unwrap();
        assert_eq!(pkt1.command, CMD_MESSAGE);
        assert_eq!(pkt1.get_bytes(1), Some(token.as_slice()));
        assert_eq!(pkt1.get_bytes(2), Some(token.as_slice()));
        assert_eq!(pkt1.get_u8(16), Some(9));
        assert_eq!(pkt1.get(7), Some(&nested_dict));

        // Second packet reuses cached key (16) and value (token) -> smaller wire size!
        let attrs2 = vec![
            (PackedKey::FieldId(1), PackedValue::Bytes(token.clone())),
            (PackedKey::from_field_id(16), PackedValue::Bytes(vec![9])),
        ];
        let wire2 = pack_encode_with_cache(CMD_ACK, &attrs2, &mut sc);
        assert!(wire2.len() < 16, "expected cache hit compression, got {} bytes", wire2.len());
        let pkt2 = pack_decode_packet(&wire2, &mut rc).unwrap();
        assert_eq!(pkt2.command, CMD_ACK);
        assert_eq!(pkt2.get_bytes(1), Some(token.as_slice()));
        assert_eq!(pkt2.get_u8(16), Some(9));
    }

    #[test]
    fn packed_codec_evicts_fifo_at_cache_limit() {
        // Each 8-byte Data value costs (1 + 8) + 32 = 41 bytes in vcache.
        // A 90-byte budget fits at most 2 entries (82 bytes); the 3rd evicts vals[0].
        let mut sc = SendCache::new(90);
        let mut rc = RecvCache::new(90);
        let vals = [
            vec![1u8; 8],
            vec![2u8; 8],
            vec![3u8; 8], // evicts vals[0]
        ];
        let attrs: Vec<_> = vals
            .iter()
            .enumerate()
            .map(|(i, v)| (PackedKey::FieldId((i + 1) as u8), PackedValue::Bytes(v.clone())))
            .collect();
        let wire = pack_encode_with_cache(CMD_FILTER_TOPICS, &attrs, &mut sc);
        let pkt = pack_decode_packet(&wire, &mut rc).unwrap();
        assert_eq!(pkt.get_bytes(1), Some(vals[0].as_slice()));
        assert_eq!(pkt.get_bytes(2), Some(vals[1].as_slice()));
        assert_eq!(pkt.get_bytes(3), Some(vals[2].as_slice()));
        assert_eq!(rc.vcache.len(), 2);
        assert_eq!(rc.vcache_bytes(), 82);
        assert_eq!(rc.get_value(0).unwrap(), PackedValue::Bytes(vals[2].clone()));
        assert_eq!(rc.get_value(1).unwrap(), PackedValue::Bytes(vals[1].clone()));
        assert!(rc.get_value(2).is_err());

        // Oversized 0x40 literal value (> limit) must never underflow vcache_bytes.
        let mut big_wire = vec![CMD_MESSAGE];
        let mut body = vec![0x41]; // FieldId(1) + 0x40 cache-insert
        write_tagged(6, 0x00, 100, &mut body);
        body.extend_from_slice(&vec![0xEF; 100]);
        encode_body_len(body.len(), &mut big_wire);
        big_wire.extend_from_slice(&body);
        let big_pkt = pack_decode_packet(&big_wire, &mut rc).unwrap();
        assert_eq!(big_pkt.get_bytes(1).map(<[u8]>::len), Some(100));
        assert_eq!(rc.vcache.len(), 0);
        assert_eq!(rc.vcache_bytes(), 0);
    }

    #[test]
    fn alpn_parsing_and_rejection() {
        assert_eq!(
            parse_negotiated_alpn(Some(b"apns-pack-v1:256:512")).unwrap(),
            ("apns-pack-v1:256:512".into(), 256, 512)
        );
        assert_eq!(
            parse_negotiated_alpn(Some(b"apns-pack-v1")).unwrap(),
            ("apns-pack-v1".into(), DEFAULT_CACHE_LIMIT, DEFAULT_CACHE_LIMIT)
        );
        assert!(parse_negotiated_alpn(None).is_err());
        assert!(parse_negotiated_alpn(Some(b"apns-security-v3")).is_err());
    }

    #[test]
    fn connect_and_channel_subscription_packets_decode_cleanly() {
        let key = RsaPrivateKey::generate(1024).unwrap();
        let cert = vec![0x30, 0x82, 0x01, 0x00];
        let prev = vec![0xBB; 32];

        let attrs = build_connect_attrs(&cert, &key, Some(&prev));
        let wire = pack_encode(CMD_CONNECT, &attrs);
        let mut rc = RecvCache::new(0);
        let pkt = pack_decode_packet(&wire, &mut rc).unwrap();
        assert_eq!(pkt.command, CMD_CONNECT);
        assert_eq!(pkt.get_bytes(1), Some(prev.as_slice()));
        assert_eq!(pkt.get_u8(2), Some(1));
        assert_eq!(pkt.get_u32(5), Some(65));
        assert_eq!(pkt.get_bytes(12), Some(cert.as_slice()));
        let nonce = pkt.get_bytes(13).unwrap();
        assert_eq!(nonce.len(), 17);
        assert_eq!(nonce[0], 0x00); // Connect nonce leading byte is 0x00
        let sig = pkt.get_bytes(14).unwrap();
        assert_eq!(&sig[..2], &[0x01, 0x01]);
        assert!(key.verify_pkcs1_sha1(nonce, &sig[2..]));
        assert_eq!(pkt.get_u8(16), Some(9));

        // 0x1D StatusKit subscribe & unsubscribe
        let sub = ChannelSubscription {
            topic: "com.apple.private.alloy.status.keysharing".into(),
            channel_id: vec![0xCC; 16],
            last_msg_ns: Some(1_750_000_000_000_000_000),
        };
        let sub_wire = encode_subscribe_channels_packet(&prev, 42, &[sub.clone()], false);
        let sub_pkt = pack_decode_packet(&sub_wire, &mut rc).unwrap();
        assert_eq!(sub_pkt.command, CMD_CHANNEL_SUBSCRIPTION);
        assert_eq!(sub_pkt.get_u32(1), Some(42));
        assert_eq!(sub_pkt.get_bytes(3), Some(prev.as_slice()));
        let sub_proto = sub_pkt.get_bytes(2).unwrap();
        assert_eq!(&sub_proto[..2], &[0x08, 0x01]); // field 1 = 1 (subscribe)

        let unsub_wire = encode_unsubscribe_channels_packet(&prev, 43, &[sub]);
        let unsub_pkt = pack_decode_packet(&unsub_wire, &mut rc).unwrap();
        assert_eq!(unsub_pkt.command, CMD_CHANNEL_SUBSCRIPTION);
        assert_eq!(unsub_pkt.get_u32(1), Some(43));
        assert_eq!(&unsub_pkt.get_bytes(2).unwrap()[..2], &[0x08, 0x02]); // field 1 = 2 (unsubscribe)
    }

    #[test]
    fn push_identity_json_0600_roundtrip_and_signature() {
        let key = RsaPrivateKey::generate(1024).unwrap();
        let push = PushIdentity {
            key: PushKey::Rsa(key.clone()),
            cert_der: vec![0x30, 0x82, 0x00, 0x10, 1, 2, 3, 4],
            token: vec![0x42; 32],
        };
        let sig = push.push_signature_material_for("id-get-handles", "", b"body");
        assert_eq!(sig.nonce.len(), 17);
        assert_eq!(sig.nonce[0], 0x01); // IDS nonce leading byte is 0x01
        assert_eq!(&sig.signature[..2], &[0x01, 0x01]);
        assert_eq!(sig.cert_chain_der.len(), 1);
        let payload = build_ft_rsa_signing_payload(&sig.nonce, "id-get-handles", "", b"body", &push.token);
        assert!(key.verify_pkcs1_sha1(&payload, &sig.signature[2..]));

        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let path = std::env::temp_dir().join(format!("imsg-push-id-{}.json", hex::encode(suffix)));
        push.save_json(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = PushIdentity::load_json(&path).unwrap().unwrap();
        assert_eq!(loaded.cert_der, push.cert_der);
        assert_eq!(loaded.token, push.token);
        assert_eq!(loaded.key, push.key);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn aurora_sep_baa_push_identity_roundtrip_ecdsa_connect_and_tls_config() {
        let leaf = vec![0x30, 0x82, 0x00, 0x04, 1, 2, 3, 4];
        let interm = vec![0x30, 0x82, 0x00, 0x04, 5, 6, 7, 8];
        let sock = PathBuf::from("/nonexistent/aurora-baa-test.sock");
        let push = PushIdentity::from_aurora_sep_baa(
            sock.clone(),
            vec![leaf.clone(), interm.clone()],
            vec![0x99; 32],
        )
        .unwrap();
        assert!(push.is_aurora_sep_baa());
        assert_eq!(push.cert_chain_der().len(), 2);

        // Save and reload (falls back cleanly to cached cert_chain_der when socket is offline)
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let path =
            std::env::temp_dir().join(format!("imsg-aurora-push-{}.json", hex::encode(suffix)));
        push.save_json(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"kind\": \"aurora_sep_baa\""));

        let loaded = PushIdentity::load_json(&path).unwrap().unwrap();
        assert!(loaded.is_aurora_sep_baa());
        assert_eq!(loaded.cert_der, leaf);
        assert_eq!(loaded.cert_chain_der(), vec![leaf.clone(), interm.clone()]);
        assert_eq!(loaded.token, vec![0x99; 32]);
        let _ = std::fs::remove_file(&path);

        // TLS config disables client auth and offers apns-security-v3 + apns-pack-v1
        let tls_cfg = build_apns_tls_config(&push.cert_der, &push.key);
        assert_eq!(
            tls_cfg.alpn_protocols,
            vec![b"apns-security-v3".to_vec(), b"apns-pack-v1".to_vec()]
        );

        // In-band ECDSA Connect packet emits repeated field 12 (leaf + interm),
        // 0x00 nonce, 0x01 0x03 || DER sig, and protocol version 12.
        let chain = vec![leaf.clone(), interm.clone()];
        let attrs = build_connect_attrs_ecdsa_with_signer(
            &chain,
            Some(&[0x11; 32]),
            |nonce| {
                assert_eq!(nonce.len(), 17);
                assert_eq!(nonce[0], 0x00);
                Ok(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02])
            },
        )
        .unwrap();
        let field12s: Vec<&[u8]> = attrs
            .iter()
            .filter_map(|(k, v)| match (k, v) {
                (PackedKey::FieldId(12), PackedValue::Bytes(b)) => Some(b.as_slice()),
                _ => None,
            })
            .collect();
        assert_eq!(field12s, vec![leaf.as_slice(), interm.as_slice()]);
        let pkt = Packet {
            command: CMD_CONNECT,
            attrs,
        };
        assert_eq!(pkt.get_u32(5), Some(0xF24A));
        assert_eq!(pkt.get_u32(6), Some(1));
        assert_eq!(pkt.get_u32(7), Some(5));
        assert_eq!(pkt.get_bytes(13).unwrap()[0], 0x00);
        assert_eq!(&pkt.get_bytes(14).unwrap()[..2], &[0x01, 0x03]);
        assert_eq!(pkt.get_u32(16), Some(12));
        assert_eq!(pkt.get_u32(17), Some(0));
    }

    #[cfg(unix)]
    #[test]
    fn aurora_sep_baa_push_identity_signs_and_refreshes_over_unix_socket() {
        use crate::aurora_baa::rpc::{bind_socket, serve_listener};
        use crate::aurora_baa::store::test_support::make_mock_store;
        use std::sync::atomic::AtomicUsize;

        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!("imsg-apns-baa-{}", hex::encode(suffix)));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("sock");
        let store = Arc::new(make_mock_store(
            dir.join("state"),
            Arc::new(AtomicUsize::new(0)),
            90 * 86_400,
        ));
        let listener = bind_socket(&sock, None).unwrap();
        let srv_store = Arc::clone(&store);
        std::thread::spawn(move || {
            let _ = serve_listener(listener, srv_store);
        });

        let client = AuroraBaaClient::new(sock.clone());
        let (chain, _) = client.certs(BaaProfile::Apns).unwrap();
        let push = PushIdentity::from_aurora_sep_baa(
            sock.clone(),
            vec![chain.leaf_der.clone(), chain.intermediate_der.clone()],
            vec![0x55; 32],
        )
        .unwrap();

        let mat = push
            .try_push_signature_material_for("id-register", "", b"body")
            .unwrap();
        assert_eq!(mat.nonce.len(), 17);
        assert_eq!(mat.nonce[0], 0x01);
        assert_eq!(&mat.signature[..2], &[0x01, 0x03]);
        assert!(mat.signature.len() > 10);
        assert_eq!(mat.cert_chain_der.len(), 2);
        assert_eq!(mat.cert_chain_der[0], chain.leaf_der);
        assert_eq!(mat.cert_chain_der[1], chain.intermediate_der);

        // Save with stale cert, reload should refresh fresh chain from live socket
        let save_path = dir.join("push_identity.json");
        let stale = PushIdentity::from_aurora_sep_baa(
            sock,
            vec![vec![0x30, 0x00]],
            vec![0x55; 32],
        )
        .unwrap();
        stale.save_json(&save_path).unwrap();
        let reloaded = PushIdentity::load_json(&save_path).unwrap().unwrap();
        assert_eq!(reloaded.cert_der, chain.leaf_der);
        assert_eq!(reloaded.cert_chain_der().len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backoff_and_low32_helpers() {
        assert_eq!(CourierLifecycle::backoff_delay(0), Duration::from_secs(1));
        assert_eq!(CourierLifecycle::backoff_delay(1), Duration::from_secs(2));
        assert_eq!(CourierLifecycle::backoff_delay(2), Duration::from_secs(4));
        assert_eq!(CourierLifecycle::backoff_delay(3), Duration::from_secs(8));
        assert_eq!(CourierLifecycle::backoff_delay(4), Duration::from_secs(16));
        assert_eq!(CourierLifecycle::backoff_delay(5), Duration::from_secs(30));
        assert_eq!(CourierLifecycle::backoff_delay(10), Duration::from_secs(30));

        assert_eq!(low32_msg_id(&[1, 2, 3, 4, 5, 6, 7, 8]), [5, 6, 7, 8]);
        assert_eq!(low32_msg_id(&[0xAB, 0xCD]), [0x00, 0x00, 0xAB, 0xCD]);
    }

    #[test]
    fn mtls_connect_omits_auth_fields_and_notification_handles_packed_dict() {
        let attrs = build_connect_attrs_mtls(Some(&[0x11; 32]));
        let pkt = Packet {
            command: CMD_CONNECT,
            attrs,
        };
        assert!(pkt.get_bytes(12).is_none());
        assert!(pkt.get_bytes(13).is_none());
        assert!(pkt.get_bytes(14).is_none());
        assert_eq!(pkt.get_u32(2), Some(1));
        assert_eq!(pkt.get_u32(5), Some(0x41));
        assert_eq!(pkt.get_u32(16), Some(9));

        // Apple sends FieldId(3) as PackedValue::Dict on apns-pack-v1
        let dict_payload = PackedValue::Dict(vec![
            (PackedKey::Bytes(b"c".to_vec()), PackedValue::Int(97)),
            (PackedKey::Bytes(b"hs".to_vec()), PackedValue::Int(200)),
        ]);
        let notif_pkt = Packet {
            command: CMD_MESSAGE,
            attrs: vec![
                (PackedKey::FieldId(2), PackedValue::Bytes(vec![0xAA; 20])),
                (PackedKey::FieldId(3), dict_payload),
                (PackedKey::FieldId(4), PackedValue::Int(7)),
            ],
        };
        let notif = notif_pkt.as_notification().expect("dict payload should convert to bplist00");
        assert_eq!(notif.topic_hash, vec![0xAA; 20]);
        assert_eq!(notif.message_id, 7i32.to_be_bytes().to_vec());
        let parsed: plist::Value = plist::from_bytes(&notif.payload).unwrap();
        let d = parsed.as_dictionary().unwrap();
        assert_eq!(d.get("c").and_then(plist::Value::as_signed_integer), Some(97));
        assert_eq!(d.get("hs").and_then(plist::Value::as_signed_integer), Some(200));
    }

    #[test]
    fn packed_kcache_direct_5bit_index_31_and_32_entry_cap() {
        let mut sc = SendCache::new(DEFAULT_CACHE_LIMIT);
        let mut rc = RecvCache::new(DEFAULT_CACHE_LIMIT);

        // Push 37 distinct literal keys (matching live session klen=37 before cap).
        // Both SendCache and RecvCache must cap kcache at exactly 32 entries (keys 05..=36).
        let mut init_attrs = Vec::new();
        for i in 0..37usize {
            init_attrs.push((
                PackedKey::Bytes(format!("k{i:02}").into_bytes()),
                PackedValue::Int(i as i64),
            ));
        }
        let wire1 = pack_encode_with_cache(CMD_MESSAGE, &init_attrs, &mut sc);
        let pkt1 = pack_decode_packet(&wire1, &mut rc).unwrap();
        assert_eq!(pkt1.attrs.len(), 37);
        assert_eq!(sc.kcache.len(), KCACHE_MAX_ENTRIES);
        assert_eq!(rc.kcache.len(), KCACHE_MAX_ENTRIES);
        // Index 31 is the oldest surviving key ("k05"); index 28 is "k08"; index 0 is "k36".
        assert_eq!(rc.get_key(31).unwrap(), b"k05");
        assert_eq!(rc.get_key(28).unwrap(), b"k08");
        assert_eq!(rc.get_key(0).unwrap(), b"k36");
        assert!(rc.get_key(32).is_err());

        // Populate 11 distinct vcache entries (matching live capture vlen=11).
        let mut vcache_attrs = Vec::new();
        for i in 0..11usize {
            vcache_attrs.push((
                PackedKey::FieldId(1),
                PackedValue::String(format!("cached_val_{i:02}")),
            ));
        }
        let vwire = pack_encode_with_cache(CMD_MESSAGE, &vcache_attrs, &mut sc);
        let _ = pack_decode_packet(&vwire, &mut rc).unwrap();
        assert_eq!(rc.vcache.len(), 11);

        // Reproduce the EXACT live Apple wire capture (`2026-12-24T15:38:42.611Z`):
        //   body[27..39] = a0 78 bf 08 3c 10 42 fb 44 73 62 3b ...
        // - attr 0: inline field 1, value = a0 78 (1-byte positive int = 120, e.g. c=120)
        // - attr 1: bf 08 => tag=0xbf (0x80 vcache ref | 0x20 kcache ref | idx=31), vcache idx=8
        // - attr 2: 3c 10 42 fb 44 73 62 3b ... => tag=0x3c (kcache idx=28), 16-byte Data UUID
        let uuid16: [u8; 16] = [
            0x42, 0xfb, 0x44, 0x73, 0x62, 0x3b, 0x4a, 0x11, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44,
            0x33, 0x22,
        ];
        let mut raw_body = vec![
            0x01, // FieldId(1), uncached literal
            0xa0, 0x78, // Int(120)
            0xbf, 0x08, // kcache[31] ("k05") + vcache[8] ("cached_val_02")
            0x3c, 0x10, // kcache[28] ("k08") + 16-byte Data
        ];
        raw_body.extend_from_slice(&uuid16);
        let mut live_pkt = vec![CMD_MESSAGE];
        encode_body_len(raw_body.len(), &mut live_pkt);
        live_pkt.extend_from_slice(&raw_body);

        let decoded_live = pack_decode_packet(&live_pkt, &mut rc).unwrap();
        assert_eq!(decoded_live.attrs.len(), 3);
        assert_eq!(decoded_live.attrs[0], (PackedKey::FieldId(1), PackedValue::Int(120)));
        assert_eq!(
            decoded_live.attrs[1],
            (
                PackedKey::Bytes(b"k05".to_vec()),
                PackedValue::String("cached_val_02".into())
            )
        );
        assert_eq!(
            decoded_live.attrs[2],
            (
                PackedKey::Bytes(b"k08".to_vec()),
                PackedValue::Bytes(uuid16.to_vec())
            )
        );

        // Also reproduce the 13:14:53Z live capture pattern: kcache[31] (0x3f / 0x7f) directly
        // followed by a Data payload whose vtag is 0x3f (63) — previously parsed as 31 + 63 = 94!
        let payload_300 = vec![0x33u8; 300]; // > 256 B => uncached (tag = 0x3f, vtag = 0x3f ...)
        let payload_126 = vec![0x42u8; 126]; // 4..=256 B => cached (tag = 0x7f, vtag = 0x3f 0x3f ...)
        let attrs_roundtrip = vec![
            // kcache[31] + vcache[8] hit (0xbf 0x08) — verify encoder emits NO spurious 0x00 byte!
            (
                PackedKey::Bytes(b"k05".to_vec()),
                PackedValue::String("cached_val_02".into()),
            ),
            // kcache[31] + uncached 300-byte Data (0x3f 0x3f ...)
            (
                PackedKey::Bytes(b"k05".to_vec()),
                PackedValue::Bytes(payload_300.clone()),
            ),
            // kcache[31] + cached 126-byte Data (0x7f 0x3f 0x3f ...)
            (
                PackedKey::Bytes(b"k05".to_vec()),
                PackedValue::Bytes(payload_126.clone()),
            ),
        ];
        let wire2 = pack_encode_with_cache(CMD_MESSAGE, &attrs_roundtrip, &mut sc);
        // Verify the encoded attr for kcache[31] + vcache[8] contains exact bytes [0xbf, 0x08],
        // NOT [0xbf, 0x00, 0x08], and kcache[31] + 0x3f Data emits [0x3f, 0x3f] and [0x7f, 0x3f, 0x3f].
        assert!(
            wire2.windows(2).any(|w| w == [0xbf, 0x08]),
            "encoder must emit single-byte direct 5-bit kcache[31] tag 0xbf followed by vcache idx 0x08"
        );
        assert!(
            !wire2.windows(3).any(|w| w == [0xbf, 0x00, 0x08]),
            "encoder must not emit continuation byte after kcache[31]"
        );
        assert!(wire2.windows(2).any(|w| w == [0x3f, 0x3f]));
        assert!(wire2.windows(3).any(|w| w == [0x7f, 0x3f, 0x3f]));

        let pkt2 = pack_decode_packet(&wire2, &mut rc).unwrap();
        assert_eq!(pkt2.attrs.len(), 3);
        assert_eq!(
            pkt2.attrs[0],
            (
                PackedKey::Bytes(b"k05".to_vec()),
                PackedValue::String("cached_val_02".into())
            )
        );
        assert_eq!(
            pkt2.attrs[1],
            (
                PackedKey::Bytes(b"k05".to_vec()),
                PackedValue::Bytes(payload_300)
            )
        );
        assert_eq!(
            pkt2.attrs[2],
            (
                PackedKey::Bytes(b"k05".to_vec()),
                PackedValue::Bytes(payload_126)
            )
        );

        // Invalid attribute tag mode 0b11 (0xC0..0xFF) must be rejected cleanly.
        let bad_pkt = vec![CMD_MESSAGE, 2, 0xc1, 0x80];
        assert!(pack_decode_packet(&bad_pkt, &mut rc).is_err());
    }

    #[test]
    fn packed_codec_4096_byte_stream_cycles_kcache_and_vcache_without_desync() {
        let mut sc = SendCache::new(DEFAULT_CACHE_LIMIT);
        let mut rc = RecvCache::new(DEFAULT_CACHE_LIMIT);

        // Cycle 96 keys (3x the 32-entry kcache) and 96 values of 48..80 bytes (> 4096 B total),
        // exercising both single-byte and multi-byte Data length prefixes + FIFO eviction.
        for round in 0..96usize {
            let key = format!("hdr_key_{round:03}").into_bytes();
            let val_len = 48 + (round % 33); // spans < 63 and >= 63 byte varint boundary
            let val = vec![(round & 0xFF) as u8; val_len];
            let attrs = vec![
                (PackedKey::Bytes(key.clone()), PackedValue::Bytes(val.clone())),
                // Immediate reuse of same key (kcache[0]) and value (vcache[0]).
                (PackedKey::Bytes(key.clone()), PackedValue::Bytes(val.clone())),
            ];
            let wire = pack_encode_with_cache(CMD_MESSAGE, &attrs, &mut sc);
            let pkt = pack_decode_packet(&wire, &mut rc).unwrap();
            assert_eq!(pkt.attrs.len(), 2);
            assert_eq!(pkt.attrs[0], (PackedKey::Bytes(key.clone()), PackedValue::Bytes(val.clone())));
            assert_eq!(pkt.attrs[1], (PackedKey::Bytes(key), PackedValue::Bytes(val)));
            assert!(rc.kcache.len() <= KCACHE_MAX_ENTRIES);
            assert!(rc.vcache_bytes() <= DEFAULT_CACHE_LIMIT);
            assert!(sc.kcache.len() <= KCACHE_MAX_ENTRIES);
            assert!(sc.vcache_bytes() <= DEFAULT_CACHE_LIMIT);
        }
        assert_eq!(rc.kcache.len(), KCACHE_MAX_ENTRIES);
        assert!(rc.vcache.len() < 96, "vcache must have evicted older entries under 4096 B budget");

        // Reference the oldest surviving key (kcache[31] = hdr_key_064) and oldest surviving
        // value in SendCache to confirm both caches stayed 100% in lockstep.
        let oldest_key = b"hdr_key_064".to_vec();
        let oldest_val = sc.vcache.front().unwrap().0.clone();
        let check_attrs = vec![(PackedKey::Bytes(oldest_key.clone()), oldest_val.clone())];
        let wire = pack_encode_with_cache(CMD_MESSAGE, &check_attrs, &mut sc);
        let pkt = pack_decode_packet(&wire, &mut rc).unwrap();
        assert_eq!(pkt.attrs[0], (PackedKey::Bytes(oldest_key), oldest_val));

        // RecvCache with vcache budget 0 still tracks the 32-entry kcache.
        let mut rc_zero = RecvCache::new(0);
        let mut sc_keys = SendCache::new(DEFAULT_CACHE_LIMIT);
        let k_attrs = vec![
            (PackedKey::Bytes(b"zero_vcache_key".to_vec()), PackedValue::Int(1)),
            (PackedKey::Bytes(b"zero_vcache_key".to_vec()), PackedValue::Int(2)),
        ];
        let k_wire = pack_encode_with_cache(CMD_MESSAGE, &k_attrs, &mut sc_keys);
        let k_pkt = pack_decode_packet(&k_wire, &mut rc_zero).unwrap();
        assert_eq!(k_pkt.attrs.len(), 2);
        assert_eq!(k_pkt.attrs[1], (PackedKey::Bytes(b"zero_vcache_key".to_vec()), PackedValue::Int(2)));
    }

    #[test]
    fn courier_host_rotation_and_addr_ordering() {
        // Interleaves IPv4 and IPv6 starting with IPv4 so VPN IPv6 blackholes fail over fast.
        let v4_a: SocketAddr = "17.57.145.1:5223".parse().unwrap();
        let v4_b: SocketAddr = "17.57.145.2:5223".parse().unwrap();
        let v6_a: SocketAddr = "[2620:149:a44::1]:5223".parse().unwrap();
        let v6_b: SocketAddr = "[2620:149:a44::2]:5223".parse().unwrap();
        let ordered = order_socket_addrs(vec![v6_a, v6_b, v4_a, v4_b]);
        assert_eq!(ordered, vec![v4_a, v6_a, v4_b, v6_b]);

        // Rotating across 50 shards produces 50 unique 1..=50 hosts without repeating.
        let hosts = select_courier_hosts(DEFAULT_COURIER_HOSTNAME, 50, 39, 50);
        assert_eq!(hosts.len(), 50);
        assert_eq!(hosts[0], "40-courier.push.apple.com");
        assert_ne!(hosts[1], hosts[0]);
        let unique: std::collections::HashSet<&String> = hosts.iter().collect();
        assert_eq!(unique.len(), 50);

        // Edge cases: host_count=1 and host_count divisible by stride (17).
        assert_eq!(
            select_courier_hosts(DEFAULT_COURIER_HOSTNAME, 1, 0, 3),
            vec!["1-courier.push.apple.com"]
        );
        let hosts17 = select_courier_hosts(DEFAULT_COURIER_HOSTNAME, 17, 0, 17);
        let unique17: std::collections::HashSet<&String> = hosts17.iter().collect();
        assert_eq!(unique17.len(), 17);
    }

    #[test]
    fn courier_tls_handshake_respects_tight_timeout_on_stalled_peer() {
        // Bind a loopback TCP server that accepts and never responds to ClientHello.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let _server = std::thread::spawn(move || {
            if let Ok((sock, _)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(2));
                drop(sock);
            }
        });

        let tcp = connect_tcp_with_timeout("127.0.0.1", addr.port(), Duration::from_secs(2))
            .expect("loopback TCP connect");
        let tls_cfg = crate::tls::apple_tls_config();
        let sni = rustls::pki_types::ServerName::try_from(DEFAULT_COURIER_HOSTNAME.to_owned())
            .expect("valid courier SNI");
        let conn = rustls::ClientConnection::new(tls_cfg, sni).expect("client connection");
        let mut stream = rustls::StreamOwned::new(conn, tcp);

        let started = Instant::now();
        let err = complete_tls_handshake(&mut stream, Duration::from_millis(200))
            .expect_err("stalled peer must time out within handshake deadline");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(150) && elapsed < Duration::from_secs(2),
            "handshake timeout elapsed {elapsed:?} outside expected bounded window"
        );
        assert!(
            matches!(err, IMessageError::Network(_)),
            "expected Network error on TLS timeout, got {err:?}"
        );
    }

    #[test]
    fn courier_tls_handshake_enforces_hard_deadline_against_trickling_peer() {
        // Bind a loopback TCP server that trickles partial TLS record header bytes
        // slowly (1 byte every 40ms) to verify the handshake cannot stretch past deadline.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let _server = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                // Valid TLS 1.2/1.3 ServerHello record header prefix (0x16, 0x03, 0x03, len=0x00, 0x40)
                // trickled 1 byte at a time so rustls keeps waiting for the full record.
                let trickle = [0x16u8, 0x03, 0x03, 0x00, 0x40, 0x02, 0x00, 0x00, 0x3c, 0x03];
                for b in trickle {
                    std::thread::sleep(Duration::from_millis(45));
                    if sock.write_all(&[b]).is_err() {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });

        let tcp = connect_tcp_with_timeout("127.0.0.1", addr.port(), Duration::from_secs(2))
            .expect("loopback TCP connect");
        let tls_cfg = crate::tls::apple_tls_config();
        let sni = rustls::pki_types::ServerName::try_from(DEFAULT_COURIER_HOSTNAME.to_owned())
            .expect("valid courier SNI");
        let conn = rustls::ClientConnection::new(tls_cfg, sni).expect("client connection");
        let mut stream = rustls::StreamOwned::new(conn, tcp);

        let started = Instant::now();
        let err = complete_tls_handshake(&mut stream, Duration::from_millis(220))
            .expect_err("trickling peer must hit hard handshake deadline");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(700),
            "trickling peer stretched handshake to {elapsed:?} past hard deadline"
        );
        assert!(matches!(err, IMessageError::Network(_)));
    }
}
