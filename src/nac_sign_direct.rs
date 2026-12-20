//! Direct NAC signature and validation-stamp assembly.
//!
//! Pure-Rust implementation verified against genuine full-mint fixtures in
//! `tests/fixtures/nac/direct_sign.json`, covering body-derived masks, tables,
//! and the 30-run tail.

use crate::error::{IMessageError, Result};
use num_bigint::BigUint;

fn sign_err(msg: impl Into<String>) -> IMessageError {
    IMessageError::Crypto(format!("nac sign: {}", msg.into()))
}

const IMG0: &[u8] = include_bytes!("nacclean/nac_sign_tables0.bin");
const IMG1: &[u8] = include_bytes!("nacclean/nac_sign_tables1.bin");
const P_PROG: &[u8] = include_bytes!("nacclean/nac_p_prog.bin");
const P_CONSTS: &[u8] = include_bytes!("nacclean/nac_p_consts.bin");
const NAC_INIT_TABLES: &[u8] = include_bytes!("nacclean/nac_init_tables.bin");
const FMASK: [i32; 4] = [0xec, 0xed, 0xee, 0xff];
const XR14: [usize; 9] = [0, 1, 1, 2, 2, 2, 5, 3, 3];
const LOOP: [[usize; 3]; 12] = [
    [4, 13, 16], [1, 7, 11], [14, 14, 13], [11, 1, 14], [8, 11, 9], [5, 4, 0],
    [2, 10, 5], [15, 0, 12], [12, 15, 8], [9, 12, 3], [6, 2, 10], [3, 3, 2],
];
const SINGLES: [[usize; 4]; 4] = [[1, 0, 5, 0], [4, 13, 6, 1], [6, 10, 9, 2], [15, 7, 8, 3]];
const UTAB_OFFS: [usize; 72] = [
    83556, 107108, 56932, 80484, 104036, 53860, 77412, 100964, 116324, 66148, 89700, 113252,
    63076, 86628, 110180, 60004, 75364, 98916, 122468, 72292, 95844, 119396, 69220, 92772,
    108132, 57956, 81508, 105060, 54884, 78436, 101988, 51812, 67172, 90724, 114276, 64100,
    87652, 111204, 61028, 84580, 99940, 123492, 73316, 96868, 120420, 70244, 93796, 117348,
    58980, 82532, 106084, 55908, 79460, 103012, 52836, 76388, 91748, 115300, 65124, 88676,
    112228, 62052, 85604, 109156, 50788, 74340, 97892, 121444, 71268, 94820, 118372, 68196,
];
const BT_PTRS: [usize; 128] = [
    0x22b9f8, 0x22bef8, 0x22c3f8, 0x22c8f8, 0x22cdf8, 0x22d2f8, 0x22d7f8, 0x22dcf8,
    0x22e1f8, 0x22e6f8, 0x22ebf8, 0x22f0f8, 0x22f5f8, 0x22faf8, 0x22fff8, 0x2304f8,
    0x22f9f8, 0x22fef8, 0x2303f8, 0x2308f8, 0x227df8, 0x2282f8, 0x2287f8, 0x228cf8,
    0x2291f8, 0x2296f8, 0x229bf8, 0x22a0f8, 0x22a5f8, 0x22aaf8, 0x22aff8, 0x22b4f8,
    0x22a9f8, 0x22aef8, 0x22b3f8, 0x22b8f8, 0x22bdf8, 0x22c2f8, 0x22c7f8, 0x22ccf8,
    0x22d1f8, 0x22d6f8, 0x22dbf8, 0x22e0f8, 0x22e5f8, 0x22eaf8, 0x22eff8, 0x22f4f8,
    0x22e9f8, 0x22eef8, 0x22f3f8, 0x22f8f8, 0x22fdf8, 0x2302f8, 0x2307f8, 0x227cf8,
    0x2281f8, 0x2286f8, 0x228bf8, 0x2290f8, 0x2295f8, 0x229af8, 0x229ff8, 0x22a4f8,
    0x2299f8, 0x229ef8, 0x22a3f8, 0x22a8f8, 0x22adf8, 0x22b2f8, 0x22b7f8, 0x22bcf8,
    0x22c1f8, 0x22c6f8, 0x22cbf8, 0x22d0f8, 0x22d5f8, 0x22daf8, 0x22dff8, 0x22e4f8,
    0x22d9f8, 0x22def8, 0x22e3f8, 0x22e8f8, 0x22edf8, 0x22f2f8, 0x22f7f8, 0x22fcf8,
    0x2301f8, 0x2306f8, 0x227bf8, 0x2280f8, 0x2285f8, 0x228af8, 0x228ff8, 0x2294f8,
    0x2289f8, 0x228ef8, 0x2293f8, 0x2298f8, 0x229df8, 0x22a2f8, 0x22a7f8, 0x22acf8,
    0x22b1f8, 0x22b6f8, 0x22bbf8, 0x22c0f8, 0x22c5f8, 0x22caf8, 0x22cff8, 0x22d4f8,
    0x22c9f8, 0x22cef8, 0x22d3f8, 0x22d8f8, 0x22ddf8, 0x22e2f8, 0x22e7f8, 0x22ecf8,
    0x22f1f8, 0x22f6f8, 0x22fbf8, 0x2300f8, 0x2305f8, 0x227af8, 0x227ff8, 0x2284f8,
];

fn byte(state: &[u8], offset: usize) -> i32 {
    i32::from(state[offset])
}

fn set_byte(state: &mut [u8], offset: usize, value: i32) {
    state[offset] = value as u8;
}

fn u32_at(state: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(state[offset..offset + 4].try_into().expect("u32 state"))
}

fn put_u32le(state: &mut [u8], offset: usize, value: i32) {
    state[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64le(state: &mut [u8], offset: usize, value: u64) {
    state[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn long_at(offset: usize, index: usize) -> usize {
    usize::from_le_bytes(IMG1[offset + 8 * index..offset + 8 * index + 8].try_into().expect("u64 table"))
}

fn u16_at(offset: usize, index: usize) -> usize {
    u16::from_le_bytes(IMG1[offset + 2 * index..offset + 2 * index + 2].try_into().expect("u16 table")) as usize
}

fn word_at(offset: usize, index: usize) -> i32 {
    i32::from_le_bytes(IMG1[offset + 4 * index..offset + 4 * index + 4].try_into().expect("u32 table"))
}

fn bytes_at(offset: usize, len: usize) -> &'static [u8] {
    &IMG1[offset..offset + len]
}

fn init_table_at(offset: usize) -> &'static [u8] {
    &NAC_INIT_TABLES[offset..offset + 256]
}

fn fold_step(previous: i32, value: i32) -> i32 {
    if previous == 0 {
        value
    } else if value == 0 {
        previous
    } else if previous == value {
        0
    } else {
        keygen_common1(value, previous)
    }
}

fn keygen_common1(a: i32, b: i32) -> i32 {
    let a = a as usize;
    let b = b as usize;
    let v1 = (bytes_at(1832, 512)[a] ^ 0xa4) as usize;
    let v2 = (bytes_at(1832, 512)[b] ^ 0xa4) as usize;
    let t1 = if v1 < 0x1b { 0x100i32 } else { 0 };
    let t2 = if v2 < 0x1b { 0x100i32 } else { 0 };
    let r8 = ((if v1 >= 0x1b { 0x100i32 } else { 0 }).wrapping_add(v1 as i32).wrapping_sub(0x100)) ^ 0xff;
    let i1 = (v2 as i32).wrapping_add(t2).wrapping_add(r8);
    // Genuine inputs keep i1/i2 inside the 512-entry tables; a corrupt
    // validation body must not panic, so clamp instead of asserting. The
    // resulting signature simply will not verify.
    let v3 = (bytes_at(2344, 512)[i1.rem_euclid(0x200) as usize] ^ 0xa4) as usize;
    let t3 = if v3 < 0x49 { 0x100i32 } else { 0 };
    let i2 = t3.wrapping_add(v1 as i32).wrapping_add(t1).wrapping_add(v3 as i32).wrapping_sub(0x64);
    i32::from(bytes_at(2856, 512)[i2.rem_euclid(0x200) as usize])
}

fn barrett(x: u64) -> u64 {
    let modulus = BigUint::from(0xffffffff00000005u64);
    let multiplier = BigUint::from(0x800000028000000du128);
    let value = BigUint::from(x);
    let quotient = (&value * multiplier) >> 95;
    let reduced: BigUint = value + quotient * modulus;
    reduced.to_u64_digits().first().copied().unwrap_or(0)
}

fn chain_seq(body: &[u8]) -> [u64; 13] {
    let seed = (((byte(body, 0xea) ^ byte(body, 0xfa)) as u64) << 24)
        | (((byte(body, 0xe4) ^ byte(body, 0xf4)) as u64) << 16)
        | (((byte(body, 0xed) ^ byte(body, 0xfd)) as u64) << 8)
        | ((byte(body, 0xe6) ^ byte(body, 0xf6)) as u64);
    let mut out = [0u64; 13];
    out[0] = seed;
    for i in 1..13 {
        out[i] = barrett(out[i - 1].wrapping_mul(out[i - 1]).wrapping_add(1));
    }
    out
}

fn masks_from_chain(xs: &[u64; 13]) -> u32 {
    (((1u32 << (xs[3] & 7)) << 24)
        | ((1u32 << (xs[2] & 7)) << 16)
        | ((1u32 << (xs[1] & 7)) << 8)
        | (1u32 << (xs[0] & 7))) as u32
}

fn u32tab(body: &[u8]) -> [i32; 256] {
    let xs = chain_seq(body);
    let base = masks_from_chain(&xs) ^ (xs[12] as u32);
    let mut table = [0i32; 256];
    for b in 0..256usize {
        let mut value = base;
        for i in 0..8 {
            if b & (1 << i) != 0 {
                value ^= xs[4 + i] as u32;
            }
        }
        table[b] = value as i32;
    }
    table
}

fn scatter(body: &[u8]) -> (usize, Vec<u8>) {
    let n = (((byte(body, 202) ^ byte(body, 250)) as usize) << 8)
        | ((byte(body, 195) ^ byte(body, 243)) as usize);
    let mut buf = vec![0u8; n];
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = body[(3 * (body[i % 576] as usize) + i + 2) % 576];
    }
    (n, buf)
}

fn divisor(body: &[u8]) -> [u8; 176] {
    const B4: [usize; 4] = [0x00, 0x14, 0x28, 0x46];
    let mut out = [0u8; 176];
    for i in 0..16 {
        let q = i >> 2;
        let b = B4[i & 3];
        for c in 0..4 {
            let x = (byte(body, 0x30 + 4 * c + q) ^ byte(body, 0xe0 + 4 * c + q)) as usize;
            out[11 * i + c] = ((x % (b + 7)) & 3) as u8;
            let x = (byte(body, 0xf0 + 4 * c + q) ^ byte(body, 0x30 + 4 * c + q)) as usize;
            out[11 * i + 4 + c] = ((x % (b + 9)) & 3) as u8;
        }
        for c in 0..3 {
            let x = (byte(body, 0xc0 + 4 * c + q) ^ byte(body, 0x30 + 4 * c + q)) as usize;
            out[11 * i + 8 + c] = ((x % (b + 5)) & 3) as u8;
        }
    }
    out
}

fn step(kb: i32) -> usize {
    match kb {
        1 => 5,
        0x18 => 3,
        0x24 => 1,
        _ => panic!("bad key byte {kb:x}"),
    }
}

fn map_key(div: &[u8; 176], cursor: usize) -> [u8; 176] {
    let mut out = *div;
    for c in 0..11 {
        let mut acc = 0i32;
        for r in 0..16 {
            let at = 11 * r + c;
            match out[at] {
                0 | 1 => { out[at] = 0x18; acc += 3; }
                2 => { out[at] = 0x01; acc += 5; }
                _ => { out[at] = 0x24; acc += 1; }
            }
        }
        let mut k = 0usize;
        while acc > 32 {
            let row = (cursor + 5 * k) & 0xf;
            match out[11 * row + c] {
                0x01 => { acc -= 4; out[11 * row + c] = 0x24; }
                0x18 => { acc -= 2; out[11 * row + c] = 0x24; }
                _ => {}
            }
            k += 1;
        }
    }
    out
}

fn perms(table: &[i32; 256]) -> ([i32; 256], [i32; 256]) {
    let ta = bytes_at(328, 256);
    let tb = bytes_at(72, 256);
    let tc = bytes_at(584, 256);
    let mut first = [0i32; 256];
    let mut second = [0i32; 256];
    for i in 0..256 {
        let value = table[i];
        let s = (tb[(ta[i] ^ 0xa4) as usize]) as usize;
        first[s] = value;
        let u = (tc[i] ^ tb[i]) as usize;
        second[u] = value;
    }
    (first, second)
}

fn keygen(body: &[u8], kbmap: &[u8; 176]) -> [u8; 544] {
    let mut out = [0u8; 544];
    let mut acc = 0usize;
    for o in 0..9 {
        let chunk = u16_at(9536, o);
        let skip = u16_at(9554, o);
        let row_off = 0x200 * o;
        let mut cum = 0usize;
        for c in 0..16 {
            let kb = i32::from(kbmap[1 + o + 11 * c]);
            let stp = step(kb);
            let rbp = skip + cum;
            let i1 = (acc + rbp) % 576;
            let i2 = (skip + 1 + cum + i1) % 576;
            let sum = (byte(body, i1) + byte(body, i2)) & 0xff;
            let gi = (IMG0[c] as usize) + chunk;
            out[gi] = sum as u8;
            let mut p1 = 0i32;
            let mut p2 = 0i32;
            for k in 0..stp {
                p1 ^= i32::from(bytes_at(4704, 4608)[row_off + 0x20 * c + ((cum + k) & 0xf)]);
                p2 ^= byte(body, rbp + k);
            }
            out[gi + 1] = ((p1 ^ p2) - sum) as u8;
            acc = i2;
            cum += stp;
        }
    }
    out
}

fn phase_bcde(body: &[u8], kbmap: &[u8; 176], table: &[i32; 256], flags: i32, state: &mut [u8]) {
    for j in 0..14 {
        let src = 16 * long_at(9312, j);
        let dst = long_at(9424, j);
        state[0x2678 + dst..0x2678 + dst + 16].copy_from_slice(&body[src..src + 16]);
    }
    let mut pos = 0usize;
    for j in 0..16 {
        let kb = i32::from(kbmap[0x0a + 11 * j]);
        let count = step(kb);
        if kb != 0x24 {
            let mut x = 0i32;
            for k in 0..count {
                x ^= byte(body, 0x1a0 + pos + k) ^ i32::from(bytes_at(3496, 512)[0x20 * j + ((pos + k) & 0xf)]);
            }
            put_u32le(state, 0x1d98 + 4 * long_at(3368, j), flags ^ table[x as usize]);
        }
        pos += count;
    }
    for j in 0..16 {
        let kb = i32::from(kbmap[0x0a + 11 * j]);
        if kb == 0x24 {
            let dst = 0x1d98 + 4 * long_at(3368, j);
            for b in 0..4 {
                set_byte(state, dst + b, byte(state, 0x27b8 + 4 * j + b) ^ byte(state, 0x2758 + ((4 * j) & 0xc) + b));
            }
        }
    }
    pos = 0;
    for j in 0..16 {
        let kb = i32::from(kbmap[11 * j]);
        let count = step(kb);
        if kb != 0x24 {
            let mut x = 0i32;
            for k in 0..count {
                x ^= byte(body, 0x40 + pos + k) ^ i32::from(bytes_at(4064, 512)[0x20 * j + ((pos + k) & 0xf)]);
            }
            put_u32le(state, 0x1c98 + 4 * long_at(4576, j), table[x as usize]);
        }
        pos += count;
    }
    for j in 0..16 {
        let kb = i32::from(kbmap[11 * j]);
        if kb == 0x24 {
            let off = j + if j < 5 { 0 } else if j < 13 { 1 } else { 2 };
            let dst = 0x1c98 + 4 * long_at(4576, j);
            for b in 0..4 {
                set_byte(state, dst + b, byte(state, 0x2768 + 4 * off + b) ^ byte(state, 0x2758 + 4 * (off & 3) + b));
            }
        }
    }
    fn f(x: usize, b: usize) -> usize {
        ((x | 0xf0) + 0xf0) & FMASK[b] as usize
    }
    for a in (0..0x24).step_by(4) {
        for k in 0..4 {
            let mut value = 0i32;
            for b in 0..4 {
                let part = byte(state, 0x2678 + f(a + 0x24 * k + b, b)) ^ byte(state, 0x2768 + 0x24 * k + a + b);
                value |= part << (8 * b);
            }
            put_u32le(state, 0x25d8 + 4 * (a + k), value);
        }
    }
    let mut rcx = 7usize;
    let mut rdx = 0usize;
    let mut rsi = 2usize;
    for i in 0..16 {
        let r8 = 2 * i;
        let r9 = (rcx & 0xf) + 0xa1 - ((!r8) & 2);
        let idx1 = (r9 & 0x2f) ^ 0x231;
        let idx2 = (((rsi & 0xf) + ((rdx & 6) ^ 2) + 0x1d) & 0xef) ^ 0x23;
        let bl = byte(state, 0x2678 + idx1) ^ byte(state, 0x2678 + (r9 ^ 0xa1));
        let b2 = byte(state, 0x2678 + (idx2 | 0x210)) ^ byte(state, 0x2748 + idx2);
        set_byte(state, 0x2668 + i, bl - b2);
        rcx += 3;
        rdx += 6;
        rsi += 0xb;
    }
}

fn scatter_mutated(body: &[u8], table: &[i32; 256], masks: i32) -> (usize, Vec<u8>) {
    let (n, mut buf) = scatter(body);
    let mut d = 0xb0i32;
    for (i, value) in table.iter().enumerate() {
        let index = (((*value as u32) ^ (masks as u32)) & !(masks as u32)) % n as u32;
        buf[index as usize] = (d ^ 0xb0) as u8;
        let r10 = (2 * (i + 1)) & 0xff;
        d = ((((0xa0 - (r10 & 0x60)) | 0x11) as i32 + i as i32) & 0xff) as i32;
    }
    (n, buf)
}

fn vec_ab_mut(body: &[u8], table: &[i32; 256], masks: i32) -> (usize, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (n, scattered) = scatter_mutated(body, table, masks);
    let mut vec_a = vec![0u8; n];
    let mut vec_b = vec![0u8; n];
    for i in 0..n {
        let s = scattered[i] as usize;
        vec_a[i] = (bytes_at(125044, 256)[s] ^ bytes_at(125300, 256)[s]) as u8;
        let pre = (((!i) >> 1) & 0xe6) + (i >> 2) + 0xd;
        vec_b[i] = ((pre & 0xff) ^ ((bytes_at(72, 256)[(bytes_at(124788, 256)[s] ^ 0xa4) as usize]) as usize) ^ 0x82) as u8;
    }
    (n, scattered, vec_a, vec_b)
}

fn rounds(state: &mut [u8]) {
    let big = bytes_at(9828, 40960);
    let perm: Vec<i32> = (0..256).map(|i| u32_at(state, 0x21d8 + 4 * i)).collect();
    for p in 0..16 {
        let r13 = (4 * (p & 3)) | (p >> 2);
        let seed = (((byte(state, 0x2888 + r13) ^ byte(state, 0x2878 + r13)) as usize
            + (byte(state, 0x2888 + r13) ^ byte(state, 0x2748 + r13)) as usize) & 0xff) ^ 0x38;
        let mut r8 = 0xa71f8a3bu32;
        let base = 0x2898 + 0x1000 * (p & 3) + 0x400 * (p >> 2);
        let table_base = 0x1400 * (p & 3) + 0x500 * (p >> 2);
        for j in 0..128 {
            let x1 = big[table_base + 2 * j] as usize ^ seed;
            put_u32le(state, base + 8 * j, (r8.wrapping_add(0x4fd1152d) ^ perm[x1] as u32 ^ 0x12501000) as i32);
            let x2 = big[table_base + 2 * j + 1] as usize ^ seed;
            put_u32le(state, base + 8 * j + 4, (r8 ^ perm[x2] as u32 ^ 0x12501000) as i32);
            r8 = r8.wrapping_add(0x605dd5a6);
        }
    }
}

fn region6f98(state: &[u8]) -> [u8; 16] {
    let selectors = bytes_at(840, 992);
    let mut out = [0u8; 16];
    for j in 0..4 {
        let value = u32_at(state, 0x2628 + 4 * j) as u32;
        out[4 * j] = selectors[(value % 0xe9) as usize];
        out[4 * j + 1] = selectors[0xf0 + (value % 0xef) as usize];
        out[4 * j + 2] = selectors[0x1e0 + (value % 0xf1) as usize];
        out[4 * j + 3] = selectors[0x2e0 + (value % 0xfb) as usize];
    }
    for i in 0..16 {
        out[i] ^= state[0x2668 + i];
    }
    out
}

fn gen_bufs(kg: &[u8; 544], vec_a: &[u8]) -> [Vec<u8>; 16] {
    let big = bytes_at(9828, 40960);
    let mut out: [Vec<u8>; 16] = std::array::from_fn(|_| Vec::new());
    for iter in 0..16 {
        let q = iter >> 2;
        let r = iter & 3;
        let rbx = 13 * q + 4 * r;
        let sel = rbx & 0xf;
        let rax_pre = (rbx & 0xf) + (0x1eusize.wrapping_sub(2 * rbx) & 0x16) + 0x15;
        let i1 = rax_pre ^ 0x2b;
        let i2 = (rax_pre & 0x2f) ^ 0xfb;
        let seed = (((kg[i1] ^ kg[0x140 + i2]) as usize).wrapping_sub((kg[0x140 + i2] ^ kg[i2]) as usize) & 0xff) ^ 0x59;
        let entry = q + 4 * r;
        let table_offset = 0x9000 + sel * 256;
        out[entry] = vec_a.iter().enumerate().map(|(i, value)| {
            (((i ^ 0x73).wrapping_add(0xc5) & 0xff) ^ (big[table_offset + ((*value as usize) ^ seed)] as usize) ^ 0x89) as u8
        }).collect();
    }
    out
}

fn rs_idx_val(c: usize, k: usize, state: &[u8], buf: &[u8]) -> i32 {
    let value = u32_at(state, 0x1dd8 + 4 * c) ^ u32_at(state, 0x1d98 + 4 * k);
    let masks = u32_at(state, 0x6fe8);
    let mut index = ((value as u32) & !(masks as u32)) as usize;
    if index >= buf.len() {
        index %= buf.len();
    }
    (((((index & 0xff) ^ 0xf3) + 0x45) & 0xff) as i32 ^ i32::from(buf[index]) ^ 0x89) as i32
}

fn rec0_of(chain: &[i32; 16]) -> [u8; 17] {
    std::array::from_fn(|j| (((chain[(3 + 7 * j) % 16] + j as i32) & 0xff) ^ 0x58) as u8)
}

fn rs_init(state: &[u8], bufs: &[Vec<u8>; 16], chain: &[i32; 16]) -> ([i32; 32], [u8; 17], i32) {
    let mut rs = [0i32; 32];
    for (r8, row) in LOOP.iter().enumerate() {
        rs[row[2]] = rs_idx_val(chain[row[0]] as usize, row[1], state, &bufs[r8 + 4]);
    }
    for row in SINGLES {
        rs[row[0]] = rs_idx_val(chain[row[1]] as usize, row[2], state, &bufs[row[3]]);
    }
    let r0 = rec0_of(chain);
    let mut al = ((chain[0] ^ 0xf2) + byte(state, 0x2668 + 2) - byte(state, 0x2668)) & 0xff;
    al ^= chain[1];
    let mut cl = (chain[2] - byte(state, 0x2668 + 11)) & 0xff;
    cl = (cl + al) & 0xff;
    cl ^= byte(state, 0x2668 + 12);
    cl = (cl - chain[3]) & 0xff;
    (rs, r0, cl ^ 0x9b)
}

fn soup(state: &[u8], chain: &[i32; 16], sp80: i32, r10b: i32, r11b: i32) -> (i32, i32) {
    let dl = ((chain[8] ^ 5) + !byte(state, 0x6f98 + 9) + byte(state, 0x6f98 + 8)) & 0xff;
    let mut cl = (((dl * 2 + 2) & 0xff).wrapping_neg() & 0xcc) + dl + 0x9b;
    cl = (cl ^ chain[9] ^ 0x99) & 0xff;
    let mut r8 = (sp80 - byte(state, 0x6f98 + 13)) & 0xff;
    r8 = (r8 + cl) & 0xff;
    r8 ^= byte(state, 0x6f98 + 15);
    r8 = (r8 + (chain[11] ^ 0x7f) + 0x81) & 0xff;
    let mut r11 = ((r11b ^ 0xf4) - byte(state, 0x6f98 + 6) + byte(state, 0x6f98 + 1)) & 0xff;
    r11 ^= chain[5];
    let mut r9 = (chain[6] + 0x80 - byte(state, 0x6f98 + 3)) & 0xff;
    r9 = (r9 + r11) & 0xff;
    r9 ^= byte(state, 0x6f98 + 14);
    r9 = (r9 + 0x80 - r10b) & 0xff;
    (r9, r8)
}

#[derive(Default)]
struct Mix {
    dl1: i32,
    dil1: i32,
    dil1x: i32,
    r8b: i32,
    al: i32,
    b6: i32,
    bl: i32,
    r12b: i32,
    r11b: i32,
    cl3: i32,
    edi2: i32,
    r10b: i32,
    r13mid: i32,
    dl2: i32,
    bpl: i32,
    sp1f8: i32,
    sp48: i32,
}

fn mix(state: &[u8], rbp: usize, rs: &[i32; 32], al: i32, bl: i32) -> Mix {
    let g = |offset: usize| byte(state, 0x2678 + rbp + offset);
    let x = |a: i32, b: i32| (a ^ b) & 0xff;
    Mix {
        dl1: x(x(g(0x0e) + g(0x0f), rs[0x0b]), 0x38),
        dil1: x(g(0x0c) + g(0x0d), rs[0x0a]),
        dil1x: x(g(0x0c) + g(0x0d), rs[0x0a]) ^ 0x38,
        r8b: x(x(g(0x06) + g(0x07), rs[0x10]), 0x38),
        al: x(x(g(0x04) + g(0x05), rs[0x00]), 0x38),
        b6: x(x(g(0x00) + g(0x01), rs[0x08]), 0x38),
        bl: x(x(bl, al), g(0x14) + g(0x15)),
        r12b: x(x(g(0x1a) + g(0x1b), rs[0x04]), 0x38),
        r11b: x(x(g(0x12) + g(0x13), rs[0x09]), 0x38),
        cl3: x(x(g(0x18) + g(0x19), rs[0x0d]), 0x38),
        edi2: x(x(g(0x08) + g(0x09), rs[0x06]), 0x38),
        r10b: x(x(g(0x16) + g(0x17), rs[0x05]), 0x38),
        r13mid: x(x(g(0x10) + g(0x11), rs[0x02]), 0x38),
        dl2: x(x(g(0x1e) + g(0x1f), rs[0x0f]), 0x38),
        bpl: x(x(g(0x1c) + g(0x1d), rs[0x0c]), 0x38),
        sp1f8: x(x(g(0x0a) + g(0x0b), rs[0x01]), 0x38),
        sp48: x(x(g(0x02) + g(0x03), rs[0x0e]), 0x38),
    }
}

struct TailState {
    rs: [i32; 32],
    rec: [i32; 153],
    r70ab: i32,
    c97c: i32,
    c97d: i32,
    c97f: i32,
    c9a2: i32,
}

impl TailState {
    fn new(rs: [i32; 32], rec0: &[u8; 17], r70ab: i32, constants: [i32; 4]) -> Self {
        let mut rec = [0i32; 153];
        for i in 0..17 {
            rec[i] = i32::from(rec0[i]);
        }
        Self { rs, rec, r70ab, c97c: constants[0], c97d: constants[1], c97f: constants[2], c9a2: constants[3] }
    }

    fn runstart_feedback(&mut self, a: i32, b: i32) {
        let value = a ^ b ^ self.rs[1];
        self.rs[7] = value;
        self.rs[3] ^= value ^ 0x38;
    }
}

fn utab(round: usize, slot: usize, index: i32) -> i32 {
    word_at(UTAB_OFFS[round * 8 + slot], index as usize)
}

fn cipher_round(ts: &mut TailState, state: &[u8], round: usize) -> i32 {
    let rbp = long_at(0, round);
    let rs = ts.rs;
    let m = mix(state, rbp, &rs, rs[3], rs[7]);
    let ebp = utab(round, 1, m.r12b) ^ utab(round, 0, m.sp1f8);
    let mut eax = utab(round, 1, m.al) ^ utab(round, 0, m.r11b) ^ utab(round, 2, m.r10b) ^ utab(round, 3, m.bpl);
    let mut ecx = utab(round, 3, m.dl2) ^ utab(round, 2, m.edi2);
    let edi = utab(round, 5, m.dl1) ^ utab(round, 4, m.r8b);
    let r10 = utab(round, 5, m.bl) ^ utab(round, 4, m.b6);
    let mut ebx = utab(round, 7, m.sp48) ^ utab(round, 6, m.cl3);
    let mut edx = utab(round, 7, m.r13mid) ^ utab(round, 6, m.dil1x);
    let rc = 0x25d8 + 16 * (8 - round);
    ecx ^= ebp ^ u32_at(state, rc);
    ebx ^= edi ^ u32_at(state, rc + 4);
    eax ^= u32_at(state, rc + 8);
    edx ^= r10 ^ u32_at(state, rc + 12);
    let x14 = XR14[round];
    let d = ts.r70ab ^ ts.rec[17 * x14 + 16] ^ ts.rec[17 * x14 + 8] ^ m.dil1 ^ ((ebx >> 16) & 0xff) ^ 0x5c;
    let mut exp = [0i32; 17];
    exp[0] = ((ecx >> 16) & 0xff) ^ d;
    exp[1] = ebx & 0xff;
    exp[2] = (ecx >> 8) & 0xff;
    exp[3] = (eax >> 24) & 0xff;
    exp[4] = (edx >> 8) & 0xff;
    exp[5] = (ebx >> 8) & 0xff;
    exp[6] = (ebx >> 16) & 0xff;
    exp[7] = (edx >> 16) & 0xff;
    exp[8] = d;
    exp[9] = (eax >> 8) & 0xff;
    exp[10] = eax & 0xff;
    exp[11] = (ecx >> 24) & 0xff;
    exp[12] = edx & 0xff;
    exp[13] = (edx >> 24) & 0xff;
    exp[14] = (ebx >> 24) & 0xff;
    exp[15] = (eax >> 16) & 0xff;
    exp[16] = ecx & 0xff;
    ts.rs[17..32].copy_from_slice(&exp[..15]);
    let mut sp20 = 0;
    if round < 8 {
        ts.rec[17 * (round + 1)..17 * (round + 2)].copy_from_slice(&exp);
        let big = bytes_at(9828, 40960);
        for i in 0..17 {
            if i == 8 {
                continue;
            }
            let ptr = BT_PTRS[round * 16 + long_at(124516, i)] - 0x2279f8;
            let mut value = i32::from(big[ptr + (exp[i] ^ if i == 0 { d } else { 0 }) as usize]);
            let mode = long_at(124652, i);
            if mode == 3 {
                value ^= 0x38;
            }
            ts.rs[mode] = value;
        }
        let bl2 = ts.rs[11] ^ ts.rs[4] ^ ts.r70ab ^ ts.rs[1] ^ 0x64;
        ts.rs[7] = bl2;
        ts.rs[3] ^= bl2;
    } else {
        let mut value = exp[12] ^ 0x1c;
        value = (value - ts.c97c + ts.c9a2) & 0xff;
        value ^= exp[13];
        value = (value + ts.c97f - exp[14]) & 0xff;
        value ^= ts.c97d;
        value = (value + exp[15]) & 0xff;
        sp20 = value;
    }
    ts.rec[..17].copy_from_slice(&exp);
    sp20
}

fn staging_from_soup(state: &[u8], vec_b: &[u8], n: usize, sp20: i32) -> [u8; 16] {
    let masks = u32_at(state, 0x6fe8) as u32;
    let mut staging = [0u8; 16];
    for i in 0..16 {
        let index_p = long_at(9700, i) >> 2;
        let mut ebx = byte(state, 0x7001 + long_at(9572, i));
        if i == 10 {
            ebx ^= byte(state, 0x7009);
        }
        let rdx = (0x100 * (i & 3)) | ebx as usize;
        let r9 = (ebx as u32).wrapping_mul(0x4fd1152d).wrapping_add(0x890f6097);
        let r10 = u32_at(state, 0x1c98 + 4 * index_p) as u32;
        let p2u = u32_at(state, 0x21d8 + 4 * byte(state, 0x6f98 + i) as usize) as u32;
        let (edi, ebp) = match i {
            0..=3 => (u32_at(state, 0x2898 + 4 * rdx) as u32, p2u),
            4 | 5 => (u32_at(state, 0x3898 + 4 * rdx) as u32, p2u),
            6 | 7 => (p2u, u32_at(state, 0x3898 + 4 * rdx) as u32),
            8 | 9 => (u32_at(state, 0x4898 + 4 * rdx) as u32, p2u),
            10 => (u32_at(state, 0x21d8 + 4 * ebx as usize) as u32, u32_at(state, 0x21d8) as u32),
            11 => (p2u, u32_at(state, 0x4898 + 4 * rdx) as u32),
            _ => (u32_at(state, 0x5898 + 4 * rdx) as u32, p2u),
        };
        let ecx = r10 ^ 0x4b2270b0;
        let b0 = masks & edi;
        let r12v = ecx & masks;
        let r8v = masks & ebp;
        let out = if i == 10 {
            let mut al = byte(state, 0x7009) ^ byte(state, 0x7001 + long_at(9572, 10));
            al = (al ^ sp20) & 0xff;
            let r10x = u32_at(state, 0x5098 + 4 * ebx as usize) as u32;
            let eax = u32_at(state, 0x21d8 + 4 * al as usize) as u32 ^ r10x
                ^ u32_at(state, 0x21d8 + 4 * (sp20 & 0xff) as usize) as u32 ^ r9 ^ 0x6dafefff;
            let ecx2 = u32_at(state, 0x21d8 + 4 * byte(state, 0x6fa2) as usize) as u32;
            let value = edi ^ ebp ^ r10 ^ b0 ^ r8v ^ r12v ^ ecx2 ^ eax;
            value ^ (((eax ^ ecx2) ^ 0x4b2270b0) & masks)
        } else {
            let r15n = masks & (r9 ^ 0x268d9f4f);
            let edi2 = edi ^ r15n;
            let ebp2 = ebp ^ r9 ^ ecx ^ edi2;
            (b0 ^ r12v ^ ebp2 ^ r8v) ^ 0x268d9f4f
        };
        let value = out % n as u32;
        staging[i] = (((value >> 2) ^ u32::from(vec_b[value as usize]) ^ 0x71) & 0xff) as u8;
    }
    staging
}

fn final_formula(staging: &[u8; 16], state: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        let selector = state[0x6fd8 + i] as usize;
        let b = long_at(4008, selector) as i32;
        let a = i32::from(staging[i]);
        let value = if a == 0 {
            b & 0xff
        } else if b == a {
            0
        } else {
            keygen_common1(a, b)
        };
        out[i] = (((value - byte(state, 0x6898 + 0x100 * selector + a as usize) + 0xeb) & 0xff) ^ 0x7f) as u8;
    }
    out
}

fn p_table(state: &[u8]) -> [u8; 0x700] {
    let prog: Vec<i32> = P_PROG.chunks_exact(4).map(|b| i32::from_le_bytes(b.try_into().unwrap())).collect();
    let mut out = [0u8; 0x700];
    let mut gpr = [0i32; 6];
    let mut xmm = [[0i32; 16]; 16];
    fn gr(gpr: &[i32; 6], register: i32) -> i32 {
        let index = register as usize;
        if index & 8 != 0 { gpr[index & 7] & 0xff } else { gpr[index & 7] }
    }
    fn sr(gpr: &mut [i32; 6], register: i32, value: i32) {
        let index = register as usize;
        if index & 8 != 0 {
            gpr[index & 7] = (gpr[index & 7] & !0xff) | (value & 0xff);
        } else {
            gpr[index & 7] = value;
        }
    }
    fn lane(kind: i32, x: i32, y: i32) -> i32 {
        match kind {
            0 => x & y,
            1 => x | y,
            2 => x ^ y,
            3 => (x + y) & 0xff,
            _ => (x - y) & 0xff,
        }
    }
    let mut pc = 0usize;
    while pc < prog.len() {
        let op = prog[pc];
        let a = prog[pc + 1];
        let b = prog[pc + 2];
        match op {
            0 => { sr(&mut gpr, b, byte(state, a as usize)); pc += 3; }
            1 => { let value = gr(&gpr, a); sr(&mut gpr, b, value); pc += 3; }
            2 => { let value = gr(&gpr, b) ^ a; sr(&mut gpr, b, value); pc += 3; }
            3 => { let value = gr(&gpr, b) ^ byte(state, a as usize); sr(&mut gpr, b, value); pc += 3; }
            4 => { let value = if a == b { 0 } else { gr(&gpr, b) ^ gr(&gpr, a) }; sr(&mut gpr, b, value); pc += 3; }
            5 => { let value = gr(&gpr, b) + a; sr(&mut gpr, b, value); pc += 3; }
            6 => { let value = gr(&gpr, b) & a; sr(&mut gpr, b, value); pc += 3; }
            7 => {
                let value = gr(&gpr, a) & 0xff;
                xmm[b as usize] = [0; 16];
                xmm[b as usize][0] = value;
                pc += 3;
            }
            8 => {
                for i in 0..8 {
                    let value = xmm[a as usize][i];
                    xmm[b as usize][2 * i] = value;
                    xmm[b as usize][2 * i + 1] = value;
                }
                pc += 3;
            }
            9 => {
                let source = xmm[b as usize];
                let dest = prog[pc + 3] as usize;
                let mut value = source;
                for i in 0..4 {
                    let w = ((a >> (2 * i)) & 3) as usize;
                    value[4 * i] = source[2 * w];
                    value[4 * i + 1] = source[2 * w + 1];
                }
                xmm[dest] = value;
                pc += 4;
            }
            10 => {
                let source = xmm[b as usize];
                let dest = prog[pc + 3] as usize;
                let mut value = [0i32; 16];
                for i in 0..4 {
                    let w = ((a >> (2 * i)) & 3) as usize;
                    value[4 * i..4 * i + 4].copy_from_slice(&source[4 * w..4 * w + 4]);
                }
                xmm[dest] = value;
                pc += 4;
            }
            11 => { xmm[b as usize] = xmm[a as usize]; pc += 3; }
            12 => {
                for i in 0..16 {
                    xmm[b as usize][i] = i32::from(P_CONSTS[16 * a as usize + i]);
                }
                pc += 3;
            }
            13..=17 => {
                for i in 0..16 {
                    xmm[b as usize][i] = lane(op - 13, xmm[b as usize][i], xmm[a as usize][i]);
                }
                pc += 3;
            }
            18..=22 => {
                for i in 0..16 {
                    xmm[b as usize][i] = lane(op - 18, xmm[b as usize][i], i32::from(P_CONSTS[16 * a as usize + i]));
                }
                pc += 3;
            }
            23 => {
                for i in 0..16 {
                    out[a as usize + i] = xmm[b as usize][i] as u8;
                }
                pc += 3;
            }
            24 => {
                let offset = a + gpr[4];
                if (0x6898..0x6f98).contains(&offset) {
                    for i in 0..16 {
                        out[(offset - 0x6898) as usize + i] = xmm[b as usize][i] as u8;
                    }
                }
                pc += 3;
            }
            25 => { pc = if gpr[4] != 0x100 { a as usize } else { pc + 2 }; }
            _ => panic!("bad P-builder op {op} at {pc}"),
        }
    }
    out
}

struct BuiltState {
    state: [u8; 0x7888],
    bufs: [Vec<u8>; 16],
    vec_b: Vec<u8>,
    n: usize,
}

fn build_state(body: &[u8], rand16: &[u8; 16], blob: &[u8]) -> Result<BuiltState> {
    // The blob is staged at 0x1600, directly below the kbmap at 0x1be8;
    // anything longer would silently corrupt the key state.
    const MAX_BLOB: usize = 0x1be8 - 0x1600;
    if blob.len() > MAX_BLOB {
        return Err(sign_err(format!(
            "blob {} bytes exceeds {} byte staging limit",
            blob.len(), MAX_BLOB
        )));
    }
    let mut state = [0u8; 0x7888];
    let table = u32tab(body);
    let (perm1, perm2) = perms(&table);
    for i in 0..256 {
        put_u32le(&mut state, 0x21d8 + 4 * i, perm2[i]);
        put_u32le(&mut state, 0x1dd8 + 4 * i, perm1[i]);
    }
    let (n, _) = scatter(body);
    if n == 0 {
        // Degenerate body: every downstream index is modulo n.
        return Err(sign_err("body scatters to zero slots"));
    }
    // 0x17e0 mirrors the native layout but is never read by this port;
    // v7 blobs (>0x1e0 bytes staged at 0x1600) overwrite it harmlessly.
    put_u64le(&mut state, 0x17e0, n as u64);
    let divisor = divisor(body);
    let kbmap = map_key(&divisor, (byte(body, 0x31) ^ byte(body, 0xc1)) as usize);
    state[0x1be8..0x1be8 + 176].copy_from_slice(&kbmap);
    let kg = keygen(body, &kbmap);
    state[0x2678..0x2678 + 544].copy_from_slice(&kg);
    let masks = masks_from_chain(&chain_seq(body)) as i32;
    let flags = chain_seq(body)[12] as i32;
    phase_bcde(body, &kbmap, &table, flags, &mut state);
    let (_, _, vec_a, vec_b) = vec_ab_mut(body, &table, masks);
    rounds(&mut state);
    let region = region6f98(&state);
    state[0x6f98..0x6f98 + 16].copy_from_slice(&region);
    for i in 0..8 {
        let value = (byte(body, 0xe0 + i) ^ byte(body, 0xf0 + i)) as usize;
        state[0x6fd8 + 2 * i] = (value % 7) as u8;
        state[0x6fd8 + 2 * i + 1] = (value / 7 % 7) as u8;
    }
    put_u32le(&mut state, 0x6fe8, masks);
    put_u32le(&mut state, 0x6fec, flags);
    let p = p_table(&state);
    state[0x6898..0x6898 + 0x700].copy_from_slice(&p);
    state[0x15f0..0x1600].copy_from_slice(rand16);
    state[0x1600..0x1600 + blob.len()].copy_from_slice(blob);
    let kg_copy: [u8; 544] = state[0x2678..0x2678 + 544].try_into().expect("key schedule");
    let bufs = gen_bufs(&kg_copy, &vec_a);
    Ok(BuiltState { state, bufs, vec_b, n })
}

/// Compute the 16-byte NAC signature over one validation body.
///
/// The run count scales with the blob size (one run per 16 bytes): 30 runs
/// for the 480-byte version-5 body, 35 for the 560-byte version-7 body.
pub fn sign(body576: &[u8], rand16: &[u8; 16], blob: &[u8]) -> Result<[u8; 16]> {
    if body576.len() != 576 {
        return Err(sign_err(format!("body {} bytes, need 576", body576.len())));
    }
    if blob.is_empty() {
        return Err(sign_err("empty blob"));
    }
    if blob.len() % 16 != 0 {
        return Err(sign_err("blob not block-aligned"));
    }
    let built = build_state(body576, rand16, blob)?;
    let mut state = built.state;
    let mut chain = std::array::from_fn(|i| fold_step(i32::from(rand16[i]), i32::from(blob[i])));
    let mut result = [0u8; 16];
    let runs = blob.len() / 16;
    for run in 0..runs {
        let (rs, rec0, r70ab) = rs_init(&state, &built.bufs, &chain);
        let constants = [byte(&state, 0x6f98 + 4), byte(&state, 0x6f98 + 5), byte(&state, 0x6f98 + 7), byte(&state, 0x6f98 + 10)];
        let mut tail = TailState::new(rs, &rec0, r70ab, constants);
        tail.runstart_feedback(rs[16], rs[12]);
        let (sp80, sp81) = soup(&state, &chain, chain[10], chain[7], chain[4]);
        let mut sp20 = 0;
        for round in 0..9 {
            let value = cipher_round(&mut tail, &state, round);
            if round == 3 {
                tail.r70ab = sp80 ^ 0x9b;
            } else if round == 7 {
                tail.r70ab = sp81 ^ 0x9b;
            }
            if round == 8 {
                sp20 = value;
            }
        }
        for i in 0..32 {
            set_byte(&mut state, 0x6ff0 + i, rs[i]);
        }
        for i in 0..153 {
            set_byte(&mut state, 0x7001 + i, tail.rec[i]);
        }
        set_byte(&mut state, 0x70ab, tail.r70ab);
        let staging = staging_from_soup(&state, &built.vec_b, built.n, sp20);
        result = final_formula(&staging, &state);
        if run + 1 < runs {
            chain = std::array::from_fn(|i| fold_step(i32::from(result[i]), i32::from(blob[16 * (run + 1) + i])));
        }
    }
    Ok(result)
}

fn domerge_step2(in1: &[u8], in2: &[u8]) -> [u8; 64] {
    const CC: [usize; 16] = [1, 2, 3, 4, 0x52, 0x53, 0x54, 0x55, 0xa3, 0xa4, 0xa5, 0xa6, 0xf4, 0xf5, 0xf6, 0xf7];
    let dma = init_table_at(784);
    let dmb = init_table_at(1040);
    let dmc = init_table_at(528);
    let kp = init_table_at(1296);
    let mut state = [0u8; 80];
    state[..64].copy_from_slice(&in2[..64]);
    state[64..].copy_from_slice(&NAC_INIT_TABLES[..16]);
    for a in 0..80 {
        state[a] = (kp[(state[a] as usize + a) & 0xff] as usize + a) as u8;
    }
    for m in 0..4 {
        let x0 = (dmb[state[0x37] as usize] as usize + dma[state[0x4b] as usize] as usize + 0x51 * m) & 0xff;
        state[0] ^= x0 as u8;
        for j in 0..4 {
            let x = (dmb[state[0x38 + j] as usize] as usize + dma[state[0x4c + j] as usize] as usize + CC[4 * m + j]) & 0xff;
            state[1 + j] ^= x as u8;
        }
        for i in 5..80 {
            let p = (i + 80 - 0x19) % 80;
            let x = (dma[state[i - 5] as usize] as usize + dmb[state[p] as usize] as usize + i + 0x51 * m) & 0xff;
            state[i] ^= x as u8;
        }
    }
    for k in 0..80 {
        state[k] = (dmc[state[k] as usize] as usize + k) as u8;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = state[i] ^ in1[i];
    }
    out
}

fn ungroup7(out: &[u8]) -> [u8; 128] {
    let t6 = &out[..64];
    let t7 = &out[64..];
    let zero = [0u8; 64];
    let t5: [u8; 64] = std::array::from_fn(|i| t7[i] ^ domerge_step2(&zero, t6)[i]);
    let t4: [u8; 64] = std::array::from_fn(|i| t6[i] ^ domerge_step2(&zero, &t5)[i]);
    let t3: [u8; 64] = std::array::from_fn(|i| t5[i] ^ domerge_step2(&zero, &t4)[i]);
    let t2: [u8; 64] = std::array::from_fn(|i| t4[i] ^ domerge_step2(&zero, &t3)[i]);
    let t1: [u8; 64] = std::array::from_fn(|i| t3[i] ^ domerge_step2(&zero, &t2)[i]);
    let b: [u8; 64] = std::array::from_fn(|i| t2[i] ^ domerge_step2(&zero, &t1)[i]);
    let a: [u8; 64] = std::array::from_fn(|i| t1[i] ^ domerge_step2(&zero, &b)[i]);
    let mut result = [0u8; 128];
    result[..64].copy_from_slice(&a);
    result[64..].copy_from_slice(&b);
    result
}

/// Recover the length-prefixed hardware session and random padding.
pub fn unscramble_body(data: &[u8; 384]) -> [u8; 384] {
    let mut out = [0u8; 384];
    for (group, start) in [0usize, 128, 256].iter().enumerate() {
        let plain = ungroup7(&data[*start..*start + 128]);
        out[128 * group..128 * (group + 1)].copy_from_slice(&plain);
    }
    out
}

fn group7(buf: &[u8], a0: usize, b0: usize) -> [u8; 128] {
    let a = &buf[a0..a0 + 64];
    let b = &buf[b0..b0 + 64];
    let t1 = domerge_step2(a, b);
    let t2 = domerge_step2(b, &t1);
    let t3 = domerge_step2(&t1, &t2);
    let t4 = domerge_step2(&t2, &t3);
    let t5 = domerge_step2(&t3, &t4);
    let t6 = domerge_step2(&t4, &t5);
    let t7 = domerge_step2(&t5, &t6);
    let mut out = [0u8; 128];
    out[..64].copy_from_slice(&t6);
    out[64..].copy_from_slice(&t7);
    out
}

/// Whiten 1..=380 bytes of hardware session material into the 384-byte body.
pub fn scramble_body(data: &[u8], rng_pad: &[u8]) -> Result<[u8; 384]> {
    if data.is_empty() || data.len() > 0x17c {
        return Err(sign_err(format!(
            "scramble body {} bytes, need 1..=380",
            data.len()
        )));
    }
    if data.len() + rng_pad.len() != 0x17c {
        return Err(sign_err(format!(
            "scramble inputs {} + {} != 380",
            data.len(),
            rng_pad.len()
        )));
    }
    let mut buf = [0u8; 0x180];
    buf[..4].copy_from_slice(&(data.len() as u32).to_be_bytes());
    buf[4..4 + data.len()].copy_from_slice(data);
    buf[4 + data.len()..].copy_from_slice(rng_pad);
    let mut out = [0u8; 384];
    for (group, start) in [0usize, 128, 256].iter().enumerate() {
        let mixed = group7(&buf, *start, *start + 64);
        out[128 * group..128 * (group + 1)].copy_from_slice(&mixed);
    }
    Ok(out)
}

/// Assemble and sign a version-7 validation stamp (597 bytes with the
/// 79-byte client-info string). `attestation` is the server-issued block from
/// the session-info tail: 20-byte identifier || u32be 54 || 54-byte signature
/// (78 bytes total). `client_info` must equal the X-MMe-Client-Info header
/// sent with the request the stamp authenticates.
pub fn mint_v7(
    attestation: &[u8],
    client_info: &[u8],
    session: &[u8],
    rng_pad: &[u8],
    rand16: &[u8; 16],
    body576: &[u8],
) -> Result<Vec<u8>> {
    if attestation.len() != 78 {
        return Err(sign_err(format!(
            "attestation {} bytes, need 78 (id(20) + len(4) + sig(54))",
            attestation.len()
        )));
    }
    let scrambled = scramble_body(session, rng_pad)?;
    let mut blob = Vec::new();
    blob.push(0x07);
    blob.extend_from_slice(&1u32.to_be_bytes());
    blob.extend_from_slice(&0x180u32.to_be_bytes());
    blob.extend_from_slice(&scrambled);
    blob.extend_from_slice(&(client_info.len() as u32).to_be_bytes());
    blob.extend_from_slice(client_info);
    let mut att = vec![0x01u8];
    att.extend_from_slice(attestation);
    blob.extend_from_slice(&(att.len() as u32).to_be_bytes());
    blob.extend_from_slice(&att);
    while blob.len() % 16 != 0 {
        blob.push(0);
    }
    let signature = sign(body576, rand16, &blob)?;
    let mut out = Vec::new();
    out.push(0x02);
    out.extend_from_slice(rand16);
    out.extend_from_slice(&signature);
    out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    out.extend_from_slice(&blob);
    Ok(out)
}

/// Assemble and sign a complete 517-byte validation stamp.
pub fn mint(cert79: &[u8; 79], session: &[u8], rng_pad: &[u8], rand16: &[u8; 16], body576: &[u8]) -> Result<[u8; 517]> {
    let scrambled = scramble_body(session, rng_pad)?;
    let mut blob = [0u8; 480];
    blob[0] = 0x05;
    blob[1..5].copy_from_slice(&1u32.to_be_bytes());
    blob[5..9].copy_from_slice(&0x180u32.to_be_bytes());
    blob[9..393].copy_from_slice(&scrambled);
    blob[393..401].copy_from_slice(&0x4fu64.to_be_bytes());
    blob[401..480].copy_from_slice(cert79);
    let signature = sign(body576, rand16, &blob)?;
    let mut out = [0u8; 517];
    out[0] = 0x02;
    out[1..17].copy_from_slice(rand16);
    out[17..33].copy_from_slice(&signature);
    out[33..37].copy_from_slice(&480u32.to_be_bytes());
    out[37..].copy_from_slice(&blob);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genuine_full_mint_matches() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/nac/direct_sign.json")).unwrap();
        let decode = |name: &str| hex::decode(fixture[name].as_str().unwrap()).unwrap();
        let body = decode("body576");
        let rand: [u8; 16] = decode("rand16").try_into().unwrap();
        let blob: [u8; 480] = decode("blob480").try_into().unwrap();
        let expected_sig = decode("sig16");
        assert_eq!(sign(&body, &rand, &blob).unwrap().as_slice(), expected_sig);

        let cert: [u8; 79] = decode("cert79").try_into().unwrap();
        let session = decode("session250");
        let pad = decode("rngPad130");
        let expected = decode("expected");
        assert_eq!(mint(&cert, &session, &pad, &rand, &body).unwrap().as_slice(), expected);
    }

    #[test]
    fn v7_mint_roundtrips_through_parser() {
        let body: [u8; 576] = std::array::from_fn(|i| (i % 251) as u8);
        let rand = [0x5Au8; 16];
        let session = vec![0x3C; 265];
        let pad = vec![0xC3; 0x17c - 265];
        let mut attestation = vec![0xA1; 20];
        attestation.extend_from_slice(&54u32.to_be_bytes());
        attestation.extend((0..54).map(|i| (0x30 + i % 64) as u8));
        let client = b"<Mac16,9> <macOS;26.5.2;25F84> <com.apple.AOSKit/282 (com.apple.accountsd/113)>";
        let vd = mint_v7(&attestation, client, &session, &pad, &rand, &body).unwrap();
        assert_eq!(vd.len(), 597);
        assert_eq!(vd[0], 2);
        let parsed = crate::nac_v7::parse_validation_v7(&vd).unwrap();
        assert_eq!(parsed.random, rand);
        assert_eq!(parsed.client_info, std::str::from_utf8(client).unwrap());
        assert_eq!(parsed.attestation.identifier, &attestation[..20]);
        assert_eq!(parsed.attestation.signature, &attestation[24..]);
    }

    #[test]
    fn unscramble_roundtrip() {
        let input: [u8; 384] = std::array::from_fn(|index| (index % 251) as u8);
        let session = &input[..260];
        let pad = &input[260..380];
        let scrambled = scramble_body(session, pad);
        let recovered = unscramble_body(&scrambled.unwrap());
        assert_eq!(recovered[..4], 260u32.to_be_bytes());
        assert_eq!(recovered[4..], input[..380]);
    }

}
