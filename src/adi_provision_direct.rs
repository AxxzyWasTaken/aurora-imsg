//! Direct ClearADI provisioning: spim/session setup, cpim encryption, and PTM decrypt.

use crate::adi_tables::{byte_of, byte_table, consts16, put_u32le, u32le, word_table};
use sha2::{Digest, Sha256};

fn words(bytes: &[u8]) -> [i32; 4] {
    std::array::from_fn(|i| u32le(bytes, 4 * i))
}

fn from_words(words: &[i32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..4 {
        put_u32le(&mut out, 4 * i, words[i]);
    }
    out
}

fn be_word(bytes: &[u8], offset: usize) -> i32 {
    i32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("big-endian word"))
}

fn join(a: i32, b: i32, c: i32, d: i32) -> i32 {
    word_table(0x256ec0, byte_of(a, 0)) ^ word_table(0x256ac0, byte_of(b, 1))
        ^ word_table(0x2566c0, byte_of(c, 2)) ^ word_table(0x2562c0, byte_of(d, 3))
}

fn join2(i: usize, a: i32, b: i32, c: i32) -> i32 {
    word_table(0x2556c0, i & 0xff) ^ word_table(0x255ac0, byte_of(a, 1))
        ^ word_table(0x2552c0, byte_of(b, 2)) ^ word_table(0x255ec0, byte_of(c, 3))
}

fn ala(x: i32) -> i32 {
    word_table(0x25b2c0, byte_of(x, 0)) ^ word_table(0x25b6c0, byte_of(x, 1))
        ^ word_table(0x25bac0, byte_of(x, 2)) ^ word_table(0x25bec0, byte_of(x, 3))
}

fn outgen(x: i32) -> i32 {
    word_table(0x25f2c0, byte_of(x, 0)) ^ word_table(0x25f6c0, byte_of(x, 1))
        ^ word_table(0x25eac0, byte_of(x, 2)) ^ word_table(0x25eec0, byte_of(x, 3))
}

fn ingest(block: &[u8]) -> [i32; 4] {
    let w = words(block);
    let src = [
        w[2] ^ 0x54f532ea, w[3] ^ 0x2a1bfbf2,
        w[0] ^ 0x61d5f556, w[1] ^ 0x07d1fc1d,
    ];
    std::array::from_fn(|k| {
        word_table(0x2622c0, byte_of(src[k], 0)) ^ word_table(0x262ac0, byte_of(src[k], 1))
            ^ word_table(0x2626c0, byte_of(src[k], 2)) ^ word_table(0x262ec0, byte_of(src[k], 3))
    })
}

/// Parsed spim response fields.
pub struct SpimParts<'a> {
    pub field1: u32,
    pub payload: &'a [u8; 240],
    pub trailing: &'a [u8],
}

/// Parse `[field1][payloadLen][payload240][trailing]`.
pub fn parse_spim(data: &[u8]) -> Option<SpimParts<'_>> {
    if data.len() < 8 {
        return None;
    }
    let field1 = u32::from_be_bytes(data[..4].try_into().ok()?);
    let payload_len = u32::from_be_bytes(data[4..8].try_into().ok()?) as usize;
    if payload_len != 240 || data.len() < 8 + payload_len {
        return None;
    }
    Some(SpimParts {
        field1,
        payload: data[8..248].try_into().ok()?,
        trailing: &data[248..],
    })
}

/// Decode the 240-byte spim payload.
pub fn decode_spim(input: &[u8]) -> [u8; 240] {
    const KX: [u8; 16] = [0x86, 0x81, 0x9a, 0xcb, 0x16, 0x05, 0x2f, 0x64, 0x3d, 0xce, 0x68, 0x39, 0xd5, 0xd9, 0x82, 0x53];
    const RC: [usize; 9] = [0x1a4750, 0x1a2780, 0x1a3770, 0x1a5290, 0x1a2220, 0x1a5550, 0x1a4410, 0x1a5b20, 0x1a57f0];
    let t3 = byte_table(0x2597c0);
    let t2 = byte_table(0x2596c0);
    let t1 = byte_table(0x2599c0);
    let t4 = byte_table(0x2598c0);
    let mut out = [0u8; 240];
    let mut c2 = consts16(0x1a2a00).to_vec();
    for blk in 0..15 {
        let ib = &input[16 * blk..16 * blk + 16];
        let mut w = [0i32; 4];
        for k in 0..4 {
            let b0 = usize::from(ib[4 * k] ^ KX[4 * k]);
            let b1 = usize::from(ib[4 * k + 1] ^ KX[4 * k + 1]);
            let b2 = usize::from(ib[4 * k + 2] ^ KX[4 * k + 2]);
            let b3 = usize::from(ib[4 * k + 3] ^ KX[4 * k + 3]);
            w[k] = ((t3[b0] as i32) << 24) | ((t2[b1] as i32) << 16) | ((t1[b2] as i32) << 8) | t4[b3] as i32;
        }
        let c1w = words(consts16(0x1a5b10));
        let mut state = std::array::from_fn(|i| w[i] ^ c1w[i]);
        for r in 0..9 {
            let rcw = words(consts16(RC[r]));
            let mut next = [0i32; 4];
            for i in 0..4 {
                next[(i + 1) & 3] = join(state[i], state[(i + 1) & 3], state[(i + 2) & 3], state[(i + 3) & 3]) ^ rcw[i];
            }
            state = next;
        }
        let cw3 = words(consts16(0x1a4760));
        let c2w = words(&c2);
        let mut outw = [0i32; 4];
        for j in 1..=4 {
            let k = j & 3;
            outw[k] = join2(state[j - 1] as usize, state[k], state[(k + 1) & 3], state[(k + 2) & 3])
                ^ cw3[j - 1] ^ c2w[k];
        }
        out[16 * blk..16 * blk + 16].copy_from_slice(&from_words(&outw));
        let mut cb = consts16(0x1a3e80).to_vec();
        let wb = from_words(&w);
        for i in 0..16 {
            cb[i] ^= wb[i];
        }
        c2 = cb;
    }
    out
}

const DOC_RC: [usize; 9] = [0x1a31d0, 0x1a19a0, 0x1a5b40, 0x1a31e0, 0x1a1f70, 0x1a5580, 0x1a31f0, 0x1a09a0, 0x1a3200];

fn docrypt(block: &[u8], keys: &[[u8; 48]; 4], key4: &[u8; 16], io: [i32; 4]) -> ([i32; 4], [i32; 4]) {
    let t = ingest(block);
    let ks = [
        outgen(u32le(&keys[1], 0x24)), outgen(u32le(&keys[2], 0x24)),
        outgen(u32le(&keys[3], 0x24)), outgen(u32le(&keys[0], 0x24)),
    ];
    let io_new = [
        t[2] ^ u32le(consts16(0x1a1bf0), 8), t[3] ^ u32le(consts16(0x1a1bf0), 12),
        t[0] ^ u32le(consts16(0x1a1bf0), 0), t[1] ^ u32le(consts16(0x1a1bf0), 4),
    ];
    let mut state = std::array::from_fn(|i| t[i] ^ u32le(consts16(0x1a2a20), 4 * i) ^ ks[i]);
    for r in 0..9 {
        let rcw = words(consts16(DOC_RC[r]));
        let mut next = [0i32; 4];
        for i in 0..4 {
            let kw = u32le(&keys[(i + 4usize).wrapping_sub(r) & 3], 0x20usize.wrapping_sub(4 * r));
            next[i] = rcw[i] ^ ala(kw)
                ^ word_table(0x2632c0, byte_of(state[i], 0))
                ^ word_table(0x263ec0, byte_of(state[(i + 1) & 3], 1))
                ^ word_table(0x2636c0, byte_of(state[(i + 2) & 3], 2))
                ^ word_table(0x263ac0, byte_of(state[(i + 3) & 3], 3));
        }
        state = next;
    }
    let k4w = words(key4);
    let k4p = [k4w[0], k4w[3], k4w[2], k4w[1]];
    let v: [i32; 4] = std::array::from_fn(|i| {
        word_table(0x2612c0, byte_of(state[i], 0)) ^ word_table(0x2616c0, byte_of(state[(i + 1) & 3], 1))
            ^ word_table(0x261ac0, byte_of(state[(i + 2) & 3], 2)) ^ word_table(0x261ec0, byte_of(state[(i + 3) & 3], 3))
            ^ k4p[i] ^ u32le(consts16(0x1a3c60), 4 * i) ^ io[i]
    });
    let consts = [0x2965bc00, 0x1664b0a2, 0x84f08d8cu32 as i32, 0x52e41983];
    let mut out = [0i32; 4];
    for i in 0..4 {
        let x = ((byte_table(0x2611c0)[byte_of(v[i], 3)] as i32) << 24)
            | ((byte_table(0x2610c0)[byte_of(v[i], 2)] as i32) << 16)
            | ((byte_table(0x260fc0)[byte_of(v[i], 1)] as i32) << 8)
            | byte_table(0x260ec0)[byte_of(v[i], 0)] as i32;
        let y = (x ^ consts[i]) as u32;
        out[i] = (((y & 0xff) << 24) | ((y & 0xff00) << 8) | (((y as u32) >> 8) & 0xff00) | (((y as u32) >> 24) & 0xff)) as i32;
    }
    (out, io_new)
}

fn encrypt_ingest(ctx: &[u8], block: &[u8]) -> [i32; 4] {
    let constants_w = [(8, 0x1dc3032f), (12, 0x63b3d12e), (0, 0xa772ab1du32 as i32), (4, 0xf156a067u32 as i32)];
    let constants_c = [
        (8, [0x68, 0x3a, 0x54, 0x82]), (12, [0x83, 0x95, 0xed, 0xc2]),
        (0, [0xe3, 0x52, 0x56, 0x1d]), (4, [0x35, 0xbd, 0x04, 0x69]),
    ];
    let t0 = byte_table(0x259ac0);
    let t1 = byte_table(0x259dc0);
    let t2 = byte_table(0x259cc0);
    let t3 = byte_table(0x259bc0);
    let mut out = [0i32; 4];
    for (k, offset) in [(0, 8), (1, 12), (2, 0), (3, 4)] {
        let x = be_word(block, offset) ^ constants_w[offset / 4].1;
        let c = constants_c[offset / 4].1;
        out[k] = ((ctx[0x21f0 + (usize::from(t0[byte_of(x, 3)]) ^ c[3] as usize)] as i32) << 24)
            | (ctx[0x22f0 + (usize::from(t1[byte_of(x, 0)]) ^ c[0] as usize)] as i32)
            | ((ctx[0x23f0 + (usize::from(t2[byte_of(x, 1)]) ^ c[1] as usize)] as i32) << 8)
            | ((ctx[0x20f0 + (usize::from(t3[byte_of(x, 2)]) ^ c[2] as usize)] as i32) << 16);
    }
    out
}

/// Encrypt data with a session context from `init_session`.
pub fn encrypt(ctx: &[u8], iv: Option<&[u8; 16]>, data: &[u8]) -> Vec<u8> {
    const RC: [usize; 9] = [0x1a2a10, 0x1a3a30, 0x1a1100, 0x1a0ec0, 0x1a5020, 0x1a24c0, 0x1a24d0, 0x1a31c0, 0x1a34f0];
    const ROUND_TABS: [usize; 4] = [0x0f0, 0x4f0, 0x8f0, 0xcf0];
    const FINAL_TABS: [usize; 4] = [0x18f0, 0x1cf0, 0x10f0, 0x14f0];
    const P: [usize; 4] = [0, 1, 3, 2];
    const OUT_X: [usize; 4] = [0x50, 0xac, 0x80, 0x82];
    let enc_c = consts16(0x1a41b0);
    let mut state = if let Some(iv) = iv {
        let iw = encrypt_ingest(ctx, iv);
        std::array::from_fn(|i| u32le(enc_c, 4 * i) ^ iw[i])
    } else {
        std::array::from_fn(|i| u32le(enc_c, 4 * i))
    };
    let mut out = Vec::with_capacity(data.len() / 16 * 16);
    for block in data.chunks_exact(16) {
        let t = encrypt_ingest(ctx, block);
        let mut st = [
            state[0] ^ t[0] ^ u32le(ctx, 8) ^ 0x669b24cb,
            state[1] ^ t[1] ^ u32le(ctx, 0xc) ^ 0xf257f9b5u32 as i32,
            state[3] ^ t[3] ^ u32le(ctx, 4) ^ 0x0e340d47,
            state[2] ^ t[2] ^ u32le(ctx, 0) ^ 0xc80f1d02u32 as i32,
        ];
        for r in 0..9 {
            let xw = words(consts16(RC[r]));
            let base = (r + 1) * 4;
            let kv = [
                u32le(ctx, 4 * (base + ((r + 3) & 3))), u32le(ctx, 4 * (base + (r & 3))),
                u32le(ctx, 4 * (base + ((r + 1) & 3))), u32le(ctx, 4 * (base + ((r + 2) & 3))),
            ];
            let mut next = [0i32; 4];
            for i in 0..4 {
                let mut acc = xw[i] ^ kv[i];
                for k in 0..4 {
                    let src = st[P[(i + 4 - k) % 4]];
                    acc ^= u32le(ctx, ROUND_TABS[k] + 4 * byte_of(src, k));
                }
                next[i] = acc;
            }
            st = [next[0], next[1], next[3], next[2]];
        }
        let g = st;
        let mut v = [0i32; 4];
        for i in 0..4 {
            let mut acc = u32le(ctx, 0xa0 + 4 * i) ^ u32le(consts16(0x1a3a40), 4 * i);
            for k in 0..4 {
                let src = g[P[(i + 4 - k) % 4]];
                acc ^= u32le(ctx, FINAL_TABS[k] + 4 * byte_of(src, k));
            }
            v[i] = acc;
        }
        for j in 0..4 {
            let w = v[j];
            out.push(byte_table(0x2575c0)[(usize::from(ctx[0x24f0 + byte_of(w, 3)]) ^ OUT_X[0]) & 0xff]);
            out.push(byte_table(0x2574c0)[(usize::from(ctx[0x25f0 + byte_of(w, 2)]) ^ OUT_X[1]) & 0xff]);
            out.push(byte_table(0x2573c0)[(usize::from(ctx[0x26f0 + byte_of(w, 1)]) ^ OUT_X[2]) & 0xff]);
            out.push(byte_table(0x2572c0)[(usize::from(ctx[0x27f0 + byte_of(w, 0)]) ^ OUT_X[3]) & 0xff]);
        }
        state = [v[2] ^ 0x099b2d2c, v[3] ^ 0x0f8e4fcd, v[0] ^ 0x58a1d6b2, v[1] ^ 0x2ea87554];
    }
    out
}

/// Seal the 32-byte client secret for cpim.
pub fn encsec(data: &[u8; 32]) -> [u8; 32] {
    const RC: [usize; 9] = [0x1a2ee0, 0x1a34c0, 0x1a2ef0, 0x1a2c20, 0x1a4a80, 0x1a31a0, 0x1a34d0, 0x1a5560, 0x1a4780];
    const K: [i32; 4] = [0xb55e5ed8u32 as i32, 0x29ed6f36, 0xc6845ce3u32 as i32, 0xeb88ed9au32 as i32];
    let sb0 = byte_table(0x25aac0);
    let sb1 = byte_table(0x25abc0);
    let sb2 = byte_table(0x25adc0);
    let sb3 = byte_table(0x25acc0);
    let g0 = byte_table(0x25b1c0);
    let g1 = byte_table(0x25aec0);
    let g2 = byte_table(0x25b0c0);
    let g3 = byte_table(0x25afc0);
    let mut chain_c = 0x2de7a2a5;
    let mut chain_d = 0xf081a453u32 as i32;
    let mut chain_a = 0x18bec8b9;
    let mut chain_b = 0xe88a4a73u32 as i32;
    let mut out = [0u8; 32];
    for blk in 0..2 {
        let ib = &data[16 * blk..16 * blk + 16];
        let mut w = [0i32; 4];
        for (k, offset) in [(0, 8), (1, 12), (2, 0), (3, 4)] {
            let constant = match offset {
                8 => 0x1a9bd3b4,
                12 => 0xcfbdbc9du32 as i32,
                0 => 0x3c690967,
                _ => 0xe8902ed5u32 as i32,
            };
            let x = be_word(ib, offset) ^ constant;
            w[k] = ((sb3[byte_of(x, 3)] as i32) << 24) | ((sb1[byte_of(x, 1)] as i32) << 8)
                | ((sb2[byte_of(x, 2)] as i32) << 16) | sb0[byte_of(x, 0)] as i32;
        }
        let mut st = [
            w[0] ^ chain_a ^ 0xdd037774u32 as i32,
            w[1] ^ chain_b ^ 0x8279c0e3u32 as i32,
            w[2] ^ chain_c ^ 0x4a4bbc3f,
            w[3] ^ chain_d ^ 0xfc774b32u32 as i32,
        ];
        for r in 0..9 {
            let rcw = words(consts16(RC[r]));
            st = std::array::from_fn(|i| {
                word_table(0x267ec0, byte_of(st[i], 0)) ^ word_table(0x267ac0, byte_of(st[(i + 3) & 3], 1))
                    ^ word_table(0x2676c0, byte_of(st[(i + 2) & 3], 2)) ^ word_table(0x2672c0, byte_of(st[(i + 1) & 3], 3)) ^ rcw[i]
            });
        }
        let t: [i32; 4] = std::array::from_fn(|i| {
            word_table(0x266ec0, byte_of(st[i], 0)) ^ word_table(0x266ac0, byte_of(st[(i + 3) & 3], 1))
                ^ word_table(0x2666c0, byte_of(st[(i + 2) & 3], 2)) ^ word_table(0x2662c0, byte_of(st[(i + 1) & 3], 3))
        });
        chain_a = t[2] ^ 0xd0437ea3u32 as i32;
        chain_b = t[3] ^ 0xd5e72963u32 as i32;
        chain_c = t[0] ^ 0x286b9800;
        chain_d = t[1] ^ 0xd55d8b72u32 as i32;
        let v: [i32; 4] = std::array::from_fn(|i| t[i] ^ u32le(consts16(0x1a1be0), 4 * i));
        for j in 0..4 {
            let x = ((g0[byte_of(v[j], 3)] as i32) << 24) | (g1[byte_of(v[j], 0)] as i32)
                | ((g2[byte_of(v[j], 2)] as i32) << 16) | ((g3[byte_of(v[j], 1)] as i32) << 8);
            put_u32le(&mut out, 16 * blk + 4 * j, (x ^ K[j]).swap_bytes());
        }
    }
    out
}

/// Map the first 16 trailing spim bytes for the cpim tail seal.
pub fn spim_map_signature(block: &[u8; 16]) -> [u8; 16] {
    const C: [i32; 4] = [0x19b25bbd, 0x9eea07d0u32 as i32, 0x5c67cbde, 0xd0f30213u32 as i32];
    const K: [usize; 9] = [0x1a16f0, 0x1a5b30, 0x1a52a0, 0x1a34e0, 0x1a5570, 0x1a1f60, 0x1a2c30, 0x1a4790, 0x1a5820];
    const F: [i32; 4] = [0xe4df5f73u32 as i32, 0x1472a937, 0x6bf137c7, 0x3b7ab732];
    let w0 = words(block);
    let w: [i32; 4] = std::array::from_fn(|j| (w0[j] ^ u32le(consts16(0x1a16e0), 4 * j)).swap_bytes() ^ C[j]);
    let p = [2, 3, 0, 1];
    let mut state: [i32; 4] = std::array::from_fn(|lane| {
        let s = w[p[lane]];
        (((byte_table(0x25a1c0)[byte_of(s, 3)] as i32) << 24)
            | ((byte_table(0x259fc0)[byte_of(s, 2)] as i32) << 16)
            | ((byte_table(0x259ec0)[byte_of(s, 1)] as i32) << 8)
            | byte_table(0x25a0c0)[byte_of(s, 0)] as i32) ^ u32le(consts16(0x1a5810), 4 * lane)
    });
    for r in 0..9 {
        let kw = words(consts16(K[r]));
        state = std::array::from_fn(|j| {
            word_table(0x264ec0, byte_of(state[j], 0)) ^ word_table(0x264ac0, byte_of(state[(j + 1) & 3], 1))
                ^ word_table(0x2646c0, byte_of(state[(j + 2) & 3], 2)) ^ word_table(0x2642c0, byte_of(state[(j + 3) & 3], 3)) ^ kw[j]
        });
    }
    let v: [i32; 4] = std::array::from_fn(|i| {
        let mut acc = u32le(consts16(0x1a31b0), 4 * i);
        for k in 0..4 {
            acc ^= word_table([0x265ec0, 0x265ac0, 0x2656c0, 0x2652c0][k], byte_of(state[(i + k) & 3], k));
        }
        acc
    });
    let mut out = [0u8; 16];
    for j in 0..4 {
        let wj = v[j];
        let x = ((byte_table(0x25a5c0)[byte_of(wj, 3)] as i32) << 24)
            | ((byte_table(0x25a4c0)[byte_of(wj, 2)] as i32) << 16)
            | ((byte_table(0x25a3c0)[byte_of(wj, 1)] as i32) << 8)
            | byte_table(0x25a2c0)[byte_of(wj, 0)] as i32;
        put_u32le(&mut out, 4 * j, (x ^ F[j]).swap_bytes());
    }
    out
}

const IS_SIG: [usize; 64] = [
    22, 62, 13, 59, 48, 25, 6, 8, 29, 23, 4, 12, 7, 47, 37, 38, 63, 49, 27, 18, 34, 31,
    32, 42, 39, 16, 46, 1, 55, 30, 33, 26, 5, 28, 57, 24, 17, 54, 53, 43, 35, 56, 58, 15,
    3, 51, 0, 19, 36, 60, 21, 11, 50, 40, 45, 20, 41, 44, 2, 9, 10, 14, 52, 61,
];

fn hb(x: usize) -> usize {
    (x ^ (x >> 8)) & 0xff
}

fn spim_map(ctx: &[u8], x: i32) -> i32 {
    ((ctx[0x23f0 + byte_of(x, 1)] as i32) << 8) | (ctx[0x22f0 + byte_of(x, 0)] as i32)
        | ((ctx[0x20f0 + byte_of(x, 2)] as i32) << 16) | ((ctx[0x21f0 + byte_of(x, 3)] as i32) << 24)
}

/// Build the 0x28f0-byte session context from a decoded spim payload.
pub fn init_session(spim240: &[u8; 240]) -> [u8; 0x28f0] {
    let mut ctx = [0u8; 0x28f0];
    let dec = decode_spim(spim240);
    ctx[..240].copy_from_slice(&dec);
    let is_ka = [consts16(0x1a4770), consts16(0x1a24b0), consts16(0x1a3780), consts16(0x1a4420)].concat();
    let is_kb = [consts16(0x1a34b0), consts16(0x1a0eb0), consts16(0x1a5800), consts16(0x1a0bd0)].concat();
    let sboxes = [byte_table(0x25a7c0), byte_table(0x25a9c0), byte_table(0x25a8c0), byte_table(0x25a6c0)];
    let mut buf1 = [0u8; 64];
    for j in 0..64 {
        buf1[j] = is_kb[j] ^ sboxes[j & 3][usize::from(dec[0xb0 + j] ^ is_ka[j])];
    }
    let cw: [u8; 64] = std::array::from_fn(|i| buf1[IS_SIG[i]]);
    let (mut b20, mut b21, mut b22, mut b23) = ([0u8; 256], [0u8; 256], [0u8; 256], [0u8; 256]);
    let (mut b24, mut b25, mut b26, mut b27) = ([0u8; 256], [0u8; 256], [0u8; 256], [0u8; 256]);
    for a in 0..256usize {
        let fold = |base: usize| {
            let mut value = 0usize;
            for k in 0..8 {
                value ^= usize::from(cw[base + k]) * (a & (1 << k));
            }
            value & 0xffff
        };
        let mut f1 = 0usize;
        for (w, b) in [(6, 0), (0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (7, 7)] {
            f1 ^= usize::from(cw[w]) * (a & (1 << b));
        }
        f1 &= 0xffff;
        let f2 = fold(8);
        let f3 = fold(16);
        let f4 = fold(24);
        let f5 = fold(40);
        let f6 = fold(32);
        let f7 = fold(48);
        let f8 = fold(56);
        let s8 = byte_table(0x2598c0)[hb(f1) ^ 0xcb];
        let s9 = byte_table(0x2599c0)[hb(f2) ^ 0xe9];
        let sa = byte_table(0x2596c0)[hb(f3) ^ 0x27];
        let sb = byte_table(0x2597c0)[hb(f4) ^ 0x90];
        let sc = byte_table(0x2598c0)[a ^ 0xdf];
        let sd = byte_table(0x2599c0)[a ^ 0xa1];
        let se = byte_table(0x2596c0)[a ^ 0x14];
        let sf = byte_table(0x2597c0)[a ^ 0x08];
        b22[a] = s8 ^ 0x1c;
        b20[a] = sa ^ 0xb8;
        b23[a] = s9 ^ 0xf1;
        b21[a] = sb ^ 0x1e;
        b27[(usize::from(sc) ^ 0x08) & 0xff] = hb(f8) as u8;
        b26[(usize::from(sd) ^ 0x4b) & 0xff] = hb(f7) as u8;
        b25[(usize::from(se) ^ 0x43) & 0xff] = (hb(f6) ^ 0x12) as u8;
        b24[(usize::from(sf) ^ 0x20) & 0xff] = hb(f5) as u8;
    }
    ctx[0x20f0..0x21f0].copy_from_slice(&b20);
    ctx[0x21f0..0x22f0].copy_from_slice(&b21);
    ctx[0x22f0..0x23f0].copy_from_slice(&b22);
    ctx[0x23f0..0x24f0].copy_from_slice(&b23);
    ctx[0x24f0..0x25f0].copy_from_slice(&b24);
    ctx[0x25f0..0x26f0].copy_from_slice(&b25);
    ctx[0x26f0..0x27f0].copy_from_slice(&b26);
    ctx[0x27f0..0x28f0].copy_from_slice(&b27);

    let configs = [
        (0xcd, 0x00f0, 0x22f0, 0x21, 0x3483c86d),
        (0x26, 0x04f0, 0x23f0, 0x8f, 0x82902656u32 as i32),
        (0x91, 0x08f0, 0x20f0, 0x52, 0xf2b7a9e0u32 as i32),
        (0x8a, 0x0cf0, 0x21f0, 0x48, 0x7160fbad),
        (0xfa, 0x10f0, 0x20f0, 0x52, 0x45f49eb1),
        (0x90, 0x14f0, 0x21f0, 0x48, 0x3bd92f65),
        (0xe0, 0x18f0, 0x22f0, 0x21, 0x0fddc438),
        (0x96, 0x1cf0, 0x23f0, 0x8f, 0x4df60cb6),
    ];
    let arg_tables = [0x2592c0, 0x258ec0, 0x258ac0, 0x2586c0, 0x2582c0, 0x257ec0, 0x257ac0, 0x2576c0];
    for (k, (arg_xor, out_base, idx_tab, idx_xor, out_xor)) in configs.iter().enumerate() {
        let args = |index| word_table(arg_tables[k], index);
        let indices: &[u8] = match idx_tab {
            0x20f0 => &b20,
            0x21f0 => &b21,
            0x22f0 => &b22,
            _ => &b23,
        };
        for i in 0..256 {
            let x = if i == 0 && k == 0 {
                0xb17f8dc5u32 as i32
            } else {
                args((i ^ arg_xor) & 0xff)
            };
            let value = spim_map(&ctx, x) ^ out_xor;
            if value != 0 {
                let offset = out_base + 4 * (usize::from(indices[i]) ^ idx_xor);
                put_u32le(&mut ctx, offset, value);
            }
        }
    }
    ctx
}

fn init_mix(key: &[u8; 16]) -> [i32; 4] {
    const C: [i32; 4] = [0xc92bcef6u32 as i32, 0xb3c05bdcu32 as i32, 0x7848e9ec, 0xd1e6f246u32 as i32];
    let kw = words(key);
    let d: [i32; 4] = std::array::from_fn(|j| kw[j].swap_bytes() ^ C[j]);
    std::array::from_fn(|j| {
        let x = d[(6 - j) & 3]; // (2 - j) & 3 without usize underflow
        ((byte_table(0x25fcc0)[byte_of(x, 0)] as i32)
            | ((byte_table(0x25fbc0)[byte_of(x, 1)] as i32) << 8)
            | ((byte_table(0x25fdc0)[byte_of(x, 2)] as i32) << 16)
            | ((byte_table(0x25fac0)[byte_of(x, 3)] as i32).wrapping_shl(24))) ^ u32le(consts16(0x1a5830), 4 * j)
    })
}

fn phase_a(mut state: [i32; 4]) -> [i32; 4] {
    const RC: [usize; 9] = [0x1a1c00, 0x1a2c40, 0x1a1f80, 0x1a2230, 0x1a13d0, 0x1a2790, 0x1a1110, 0x1a5b50, 0x1a13e0];
    for r in 0..9 {
        let rcw = words(consts16(RC[r]));
        state = std::array::from_fn(|i| {
            word_table(0x260ac0, byte_of(state[i], 0)) ^ word_table(0x25fec0, byte_of(state[(i + 1) & 3], 1))
                ^ word_table(0x2602c0, byte_of(state[(i + 2) & 3], 2)) ^ word_table(0x2606c0, byte_of(state[(i + 3) & 3], 3)) ^ rcw[i]
        });
    }
    state
}

fn stage43(dw: [i32; 4]) -> [i32; 4] {
    const K1C: [u8; 16] = [0x66, 0x98, 0x1c, 0x7f, 0x7c, 0xb7, 0x8f, 0x6b, 0xad, 0xe1, 0xc0, 0x29, 0x00, 0x4f, 0xc3, 0x70];
    let e = std::array::from_fn(|j| {
        word_table(0x25dac0, byte_of(dw[j], 0)) ^ word_table(0x25dec0, byte_of(dw[(j + 1) & 3], 1))
            ^ word_table(0x25e2c0, byte_of(dw[(j + 2) & 3], 2)) ^ word_table(0x25e6c0, byte_of(dw[(j + 3) & 3], 3))
            ^ u32le(consts16(0x1a19b0), 4 * j)
    });
    let eb = from_words(&e);
    let s1 = [byte_table(0x25d6c0), byte_table(0x25d7c0), byte_table(0x25d8c0), byte_table(0x25d9c0)];
    let s2 = [byte_table(0x25d2c0), byte_table(0x25d3c0), byte_table(0x25d4c0), byte_table(0x25d5c0)];
    let c2 = consts16(0x1a3e90);
    let l1: [u8; 16] = std::array::from_fn(|q| s1[q & 3][usize::from(eb[q])] ^ K1C[q]);
    let sb: [u8; 16] = std::array::from_fn(|q| s2[q & 3][usize::from(l1[q])] ^ c2[q]);
    words(&sb)
}

fn key_schedule(d: [i32; 4]) -> [i32; 10] {
    let b = words(consts16(0x1a3790)).into_iter().chain(words(consts16(0x1a3210))).chain([0x80237707u32 as i32, 0x89f00877u32 as i32]).collect::<Vec<_>>();
    let w = words(consts16(0x1a47a0)).into_iter().chain(words(consts16(0x1a52b0))).chain([0x4d62ea33, 0x03363763]).collect::<Vec<_>>();
    let mut keys = [0i32; 10];
    let mut acc = d[0];
    for r in 0..10 {
        let mut eax = b[r] ^ d[1];
        if r & 1 == 1 {
            eax ^= d[2];
        }
        if ((r + 3) & 3) <= 1 {
            eax ^= d[3];
        }
        for k in 1..=6 {
            if r >= k && ((r - k) & 3) <= 1 {
                eax ^= keys[k - 1];
            }
        }
        if r >= 7 && ((r - 7) & 3) != 2 {
            eax ^= keys[6];
        }
        if r >= 8 {
            eax ^= keys[7];
        }
        if r == 9 {
            eax ^= keys[8];
        }
        let mix = word_table(0x25cac0, byte_of(eax, 0)) ^ word_table(0x25c6c0, byte_of(eax, 3))
            ^ w[r] ^ word_table(0x25cec0, byte_of(eax, 2)) ^ word_table(0x25c2c0, byte_of(eax, 1));
        acc ^= mix;
        keys[r] = acc;
    }
    keys
}

fn derive_k0(keys: &[i32; 10], d: [i32; 4]) -> [i32; 10] {
    let constants = words(consts16(0x1a4ce0)).into_iter().chain(words(consts16(0x1a47b0))).chain([0x600672ac, 0x77d810cd]).collect::<Vec<_>>();
    let folds: [&[usize]; 10] = [&[1, 2, 3], &[2, 3], &[3], &[], &[4], &[4, 5], &[4, 5, 6], &[], &[8], &[8, 9]];
    let fold_a = keys[0] ^ keys[1] ^ keys[2] ^ keys[3];
    let fold_b = fold_a ^ keys[4] ^ keys[5] ^ keys[6] ^ keys[7];
    std::array::from_fn(|i| {
        let mut x = (if i >= 7 { fold_b } else { fold_a }) ^ d[3] ^ constants[i];
        for j in folds[i] {
            x ^= keys[*j];
        }
        x
    })
}

fn derive_k1(keys: &[i32; 10], d: [i32; 4]) -> [i32; 10] {
    let k = keys;
    let d2 = d[2];
    let d3 = d[3];
    let pre_a = [k[0] ^ d2 ^ d3, k[1] ^ d2, k[0] ^ k[2] ^ d2 ^ d3, k[1] ^ k[3] ^ d2];
    let pre_b = [
        k[0] ^ k[2] ^ k[4] ^ d2 ^ d3,
        k[1] ^ k[3] ^ k[5] ^ d2,
        k[0] ^ k[2] ^ k[4] ^ k[6] ^ d2 ^ d3,
        k[1] ^ k[3] ^ k[5] ^ k[7] ^ d2,
    ];
    let mut out = [0i32; 10];
    for i in 0..4 {
        out[i] = pre_a[i] ^ u32le(consts16(0x1a52c0), 4 * i);
        out[4 + i] = pre_b[i] ^ u32le(consts16(0x1a47c0), 4 * i);
    }
    out[8] = (k[0] ^ k[2] ^ k[4] ^ k[6] ^ k[8] ^ d2 ^ d3) ^ 0x98564777u32 as i32;
    out[9] = (k[1] ^ k[3] ^ k[5] ^ k[7] ^ k[9] ^ d2) ^ 0xb1e6e0bcu32 as i32;
    out
}

fn derive_k2(keys: &[i32; 10], d: [i32; 4]) -> [i32; 10] {
    let constants = words(consts16(0x1a13f0)).into_iter().chain(words(consts16(0x1a1120))).chain([0xbba29590u32 as i32, 0xe3ab739fu32 as i32]).collect::<Vec<_>>();
    let dpart = [d[1] ^ d[2] ^ d[3], d[1] ^ d[3], d[1] ^ d[2], d[1]];
    std::array::from_fn(|i| {
        let mut chain = dpart[i & 3];
        for kk in 0..=i {
            if ((i - kk) & 3) <= 1 {
                chain ^= keys[kk];
            }
        }
        chain ^ constants[i]
    })
}

fn derive_k3(keys: &[i32; 10]) -> [i32; 10] {
    std::array::from_fn(|i| {
        if i < 4 {
            keys[i] ^ u32le(consts16(0x1a5840), 4 * i)
        } else if i < 8 {
            keys[i] ^ u32le(consts16(0x1a2f00), 4 * (i - 4))
        } else if i == 8 {
            keys[8] ^ 0x8f438ee4u32 as i32
        } else {
            keys[9] ^ 0x1d1474bf
        }
    })
}

fn derive_k4(d: [i32; 4]) -> [i32; 4] {
    std::array::from_fn(|i| outgen(d[i] ^ u32le(consts16(0x1a1c10), 4 * i)))
}

fn key_buf(values: &[i32; 10]) -> [u8; 48] {
    let mut out = [0u8; 48];
    for i in 0..10 {
        put_u32le(&mut out, 4 * i, values[i]);
    }
    out
}

/// Decrypt a PTM payload with the session key and embedded seed.
pub fn decrypt_ptm(key: &[u8; 16], data: &[u8], seed: &[u8; 16]) -> crate::error::Result<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(crate::error::IMessageError::Crypto(
            "ptm payload empty or not block-aligned".into(),
        ));
    }
    let d = stage43(phase_a(init_mix(key)));
    let keys = key_schedule(d);
    let k0 = key_buf(&derive_k0(&keys, d));
    let k1 = key_buf(&derive_k1(&keys, d));
    let k2 = key_buf(&derive_k2(&keys, d));
    let k3 = key_buf(&derive_k3(&keys));
    let k4 = from_words(&derive_k4(d));
    let key_buffers = [k0, k1, k2, k3];
    let t = ingest(seed);
    let mut io = [
        t[2] ^ u32le(consts16(0x1a1bf0), 8), t[3] ^ u32le(consts16(0x1a1bf0), 12),
        t[0] ^ u32le(consts16(0x1a1bf0), 0), t[1] ^ u32le(consts16(0x1a1bf0), 4),
    ];
    let mut out = Vec::with_capacity(data.len());
    for (block_index, block) in data.chunks_exact(16).enumerate() {
        let (words, next) = docrypt(block, &key_buffers, &k4, io);
        for word in words {
            out.extend_from_slice(&word.to_le_bytes());
        }
        io = next;
        let _ = block_index;
    }
    Ok(out)
}

/// Parsed PTM response fields.
pub struct PtmParts<'a> {
    pub field1: u32,
    pub seed: &'a [u8; 16],
    pub payload: &'a [u8],
    pub trailing: &'a [u8],
}

/// Parse `[field1][seed16][payloadLen][payload][trailing]`.
pub fn parse_ptm(data: &[u8]) -> Option<PtmParts<'_>> {
    if data.len() < 24 {
        return None;
    }
    let field1 = u32::from_be_bytes(data[..4].try_into().ok()?);
    let seed: &[u8; 16] = data[4..20].try_into().ok()?;
    let payload_len = u32::from_be_bytes(data[20..24].try_into().ok()?) as usize;
    if data.len() < 24 + payload_len {
        return None;
    }
    Some(PtmParts {
        field1,
        seed,
        payload: &data[24..24 + payload_len],
        trailing: &data[24 + payload_len..],
    })
}

/// Metadata and secret material recovered from a completed provisioning.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ProvisionedData {
    pub metadata: Vec<u8>,
    pub client_secret: [u8; 32],
    pub mid: [u8; 60],
}

impl ProvisionedData {
    pub fn from_decrypt(out: &[u8], draw1: &[u8; 32], draw2: &[u8; 32], draw3: &[u8; 60]) -> Option<Self> {
        if out.len() < 4 {
            return None;
        }
        let metadata_len = u32::from_be_bytes(out[..4].try_into().ok()?) as usize;
        let gate_at = metadata_len.checked_add(8)?;
        let gate_end = gate_at.checked_add(32)?;
        if out.len() < gate_end || out[gate_at..gate_end] != draw1[..] {
            return None;
        }
        Some(Self {
            metadata: out[4..4 + metadata_len].to_vec(),
            client_secret: *draw2,
            mid: *draw3,
        })
    }
}

/// Inputs whose random values are chosen by the caller or test fixture.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CpimRandom {
    pub draw1: [u8; 32],
    pub draw2: [u8; 32],
    pub draw3: [u8; 60],
    pub iv: [u8; 16],
    pub tail12: [u8; 12],
}

impl CpimRandom {
    pub fn random() -> Self {
        use rand::RngCore;
        let mut out = Self {
            draw1: [0; 32], draw2: [0; 32], draw3: [0; 60], iv: [0; 16], tail12: [0; 12],
        };
        rand::rngs::OsRng.fill_bytes(&mut out.draw1);
        rand::rngs::OsRng.fill_bytes(&mut out.draw2);
        rand::rngs::OsRng.fill_bytes(&mut out.draw3);
        rand::rngs::OsRng.fill_bytes(&mut out.iv);
        rand::rngs::OsRng.fill_bytes(&mut out.tail12);
        out
    }
}

/// Build the 276-byte cpim request.
pub fn build_cpim(
    session: &[u8],
    payload240: &[u8; 240],
    spim_trailing: &[u8],
    gsa_arg: i64,
    now_seconds: i64,
    random: &CpimRandom,
) -> crate::error::Result<Vec<u8>> {
    if spim_trailing.len() < 76 {
        return Err(crate::error::IMessageError::Crypto(format!(
            "spim trailing {} bytes, need at least 76",
            spim_trailing.len()
        )));
    }
    let vec1 = encsec(&random.draw2);
    let mut plain = Vec::with_capacity(160);
    plain.extend_from_slice(&32u32.to_be_bytes());
    plain.extend_from_slice(&vec1);
    plain.extend_from_slice(&32u32.to_be_bytes());
    plain.extend_from_slice(&random.draw1);
    plain.extend_from_slice(&random.draw3);
    plain.extend_from_slice(&gsa_arg.to_be_bytes());
    plain.extend_from_slice(&(now_seconds as u32).to_be_bytes());
    plain.extend_from_slice(&1u32.to_be_bytes());
    plain.extend_from_slice(&random.tail12);
    assert_eq!(plain.len(), 160);
    let encrypted = encrypt(session, Some(&random.iv), &plain);
    assert_eq!(encrypted.len(), 160);
    let mut seal = Sha256::new();
    seal.update(&encrypted);
    seal.update(spim_map_signature(&spim_trailing[..16].try_into().expect("trailing16")));
    seal.update([0x37, 0x95, 0x02, 0x0c, 0x05, 0xf7, 0x70, 0x09, 0xcb, 0xfe, 0xaa, 0x78, 0xa5, 0xbc, 0xb3, 0x17, 0x5b, 0xad, 0x60, 0xb9, 0xde, 0xaa, 0xaa, 0x8d]);
    let tail = seal.finalize();
    let mut wire = Vec::with_capacity(276);
    wire.extend_from_slice(&5u32.to_be_bytes());
    wire.extend_from_slice(&random.iv);
    wire.extend_from_slice(&(encrypted.len() as u32).to_be_bytes());
    wire.extend_from_slice(&encrypted);
    wire.extend_from_slice(&tail);
    wire.extend_from_slice(&spim_trailing[16..76]);
    debug_assert_eq!(wire.len(), 276);
    let _ = payload240;
    Ok(wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpim_shape_is_live_sized() {
        let session = init_session(&[0u8; 240]);
        let random = CpimRandom {
            draw1: [0x10; 32], draw2: [0x20; 32], draw3: [0x30; 60], iv: [0x40; 16], tail12: [0x50; 12],
        };
        let wire = build_cpim(&session, &[0u8; 240], &[0x55; 99], -2, 1_700_000_000, &random).unwrap();
        assert_eq!(wire.len(), 276);
        assert_eq!(&wire[..4], &5u32.to_be_bytes());
        assert_eq!(&wire[4..20], &random.iv);
    }

    #[test]
    fn provisioned_data_accepts_genuine_ptm_layout() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/adi_provision");
        let flow: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{root}/provision_flow.json")).unwrap(),
        )
        .unwrap();
        let spim_bytes = std::fs::read(format!("{root}/spim.bin")).unwrap();
        let spim = parse_spim(&spim_bytes).unwrap();
        let session = init_session(spim.payload);
        let ptm_bytes = hex::decode(flow["ptm"].as_str().unwrap()).unwrap();
        let ptm = parse_ptm(&ptm_bytes).unwrap();
        let tk = hex::decode(flow["tk"].as_str().unwrap()).unwrap();
        let key = encrypt(&session, None, &tk);
        let out = decrypt_ptm(key.as_slice().try_into().unwrap(), ptm.payload, ptm.seed).unwrap();
        assert_eq!(out.len(), 432);
        let metadata_len = u32::from_be_bytes(out[..4].try_into().unwrap()) as usize;
        let gate_at = metadata_len + 8;
        assert_eq!(gate_at, 392);
        let draw1: &[u8; 32] = out[gate_at..gate_at + 32].try_into().unwrap();
        let data = ProvisionedData::from_decrypt(&out, draw1, &[0x20; 32], &[0x30; 60]);
        assert!(data.is_some(), "genuine PTM gate was rejected");
        assert_eq!(data.unwrap().metadata.len(), 384);
    }
}
