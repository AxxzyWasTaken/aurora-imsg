//! Direct ClearADI one-time-password generation.
//!
//! Pure-Rust implementation verified against live Apple GSA vectors.
//! Table assets are data only; no Apple binary or interpreter runs here.

use crate::adi_tables::{byte_of, byte_table, consts16, put_u32le, rotl, rotr, u32le, word_table};

fn expand_schedule(words: &mut [i32; 64]) {
    for i in 16..64 {
        let c = words[i - 2];
        let s1 = rotr(c, 19) ^ rotr(c, 17);
        let t = words[i - 7] ^ ((c as u32 >> 10) as i32);
        let v = words[i - 15];
        let s0 = (rotr(v, 7) ^ rotr(v, 18)).wrapping_sub((v as u32 >> 3) as i32);
        words[i] = words[i - 16].wrapping_add(s1 ^ t ^ s0);
    }
}

#[derive(Default)]
struct ArxResult {
    out1: i32,
    out2: i32,
    s1: i32,
    s2: i32,
    s3: i32,
    s4: i32,
    s5: i32,
    s6: i32,
}

const ARX_STD_INIT: [i32; 8] = [
    0x16a4e72b, 0x42b9ab8c, 0x95a2bd45u32 as i32, 0xcc9f011eu32 as i32,
    0x460b9fe5, 0x0364e21c, 0x5e7aa279, 0x499b3b76,
];

fn arx(words: &[i32; 64], mix_table: &[i32; 64], init: [i32; 8]) -> ArxResult {
    let (mut s0, mut s1, mut s2, mut s3, mut s4, mut s5, mut s6, mut d) =
        (init[0], init[1], init[2], init[3], init[4], init[5], init[6], init[7]);
    let mut out1 = 0;
    let mut out2 = 0;
    for i in 0..64 {
        let x = s3;
        let t = rotr(x, 13) ^ rotr(x, 2) ^ rotl(x, 10);
        let m2 = (((s2 ^ s1) & s3) ^ s2).wrapping_sub(s1).wrapping_mul(2);
        let o1 = m2 ^ t;
        let e = rotl(s6, 7).wrapping_add(rotr(s6, 6)).wrapping_sub(rotr(s6, 11));
        let o2 = words[i]
            .wrapping_sub(s6)
            .wrapping_add(s4.wrapping_mul(2))
            .wrapping_add(0x6f5d3d27)
            .wrapping_sub(mix_table[i])
            .wrapping_add(s6 ^ s5)
            .wrapping_sub(d ^ e);
        out1 = o1.wrapping_add(o2);
        out2 = o2.wrapping_add(s0);
        if i == 63 {
            break;
        }
        let old_s1 = s1;
        let old_s2 = s2;
        let old_s3 = s3;
        let old_s4 = s4;
        let old_s5 = s5;
        let old_s6 = s6;
        s0 = old_s1;
        s1 = old_s2;
        s2 = old_s3;
        s3 = out1;
        s4 = old_s5;
        s5 = old_s6;
        s6 = out2;
        d = old_s4;
    }
    ArxResult { out1, out2, s1, s2, s3, s4, s5, s6 }
}

fn put_ctx_xor(ctx: &mut [u8], offset: usize, values: [i32; 4], constant: Option<&[u8]>) {
    for i in 0..4 {
        let value = match constant {
            Some(c) => values[i] ^ u32le(c, 4 * i),
            None => values[i],
        };
        put_u32le(ctx, offset + 4 * i, value);
    }
}

fn put_xor4(target: &mut [i32], at: usize, values: [i32; 4], constant: &[u8]) {
    for i in 0..4 {
        target[at + i] = values[i] ^ u32le(constant, 4 * i);
    }
}

fn gen_table(ctx: &mut [u8], one: &[u8]) {
    let s_a = byte_table(0x2551c0);
    let s_b = byte_table(0x254ec0);
    let s_c = byte_table(0x2550c0);
    let s_d = byte_table(0x254fc0);
    let g0 = |index| word_table(0x254ac0, index);
    let g3 = |index| word_table(0x253ec0, index);
    let g1 = |index| word_table(0x2546c0, index);
    let g2 = |index| word_table(0x2542c0, index);
    let f0 = |index| word_table(0x2532c0, index);
    let f3 = |index| word_table(0x253ac0, index);
    let f1 = |index| word_table(0x2536c0, index);
    let f2 = |index| word_table(0x252ec0, index);
    let b_a = byte_table(0x252ac0);
    let b_b = byte_table(0x252bc0);
    let b_c = byte_table(0x252cc0);
    let b_d = byte_table(0x252dc0);
    let rc = [
        0x1a1bc0, 0x1a2200, 0x1a29d0, 0x1a29e0, 0x1a4a70,
        0x1a1f20, 0x1a4190, 0x1a2ec0, 0x1a5af0,
    ];
    let c_final = consts16(0x1a5d80);
    let c_out = consts16(0x1a3170);
    let blob = &crate::adi_tables::TABLES[..0xc00];
    let mut buf = [0u8; 0x190];
    let mut cv0 = 0x303d36a2;
    let mut cv1 = 0xeee34595u32 as i32;
    let mut cv2 = 0x94edc694u32 as i32;
    let mut cv3 = 0x93de8db0u32 as i32;
    for chunk in 0..25 {
        let o = chunk * 16;
        let lane = |offset: usize, a: u8, b: u8, c: u8, d: u8| -> i32 {
            ((s_a[(one[o + offset] ^ a) as usize] as i32) << 24)
                ^ ((s_c[(one[o + offset + 1] ^ b) as usize] as i32) << 16)
                ^ ((s_d[(one[o + offset + 2] ^ c) as usize] as i32) << 8)
                ^ (s_b[(one[o + offset + 3] ^ d) as usize] as i32)
        };
        let l1 = lane(0, 0xfc, 0x30, 0x19, 0x9f);
        let l2 = lane(4, 0xd4, 0x10, 0x0d, 0x3a);
        let l3 = lane(8, 0x48, 0x30, 0x89, 0x6b);
        let l4 = lane(12, 0x12, 0xc5, 0x6d, 0x89);
        let mut a = l4 ^ 0x5fdff073;
        let mut b = l1 ^ 0x948c2d71u32 as i32;
        let mut c = l2 ^ 0x5f1a4c6e;
        let mut d = l3 ^ 0xb026a63du32 as i32;
        for r in 0..9 {
            let n0 = g0(byte_of(a, 0)) ^ g3(byte_of(d, 3)) ^ g1(byte_of(b, 1)) ^ g2(byte_of(c, 2));
            let n1 = g0(byte_of(b, 0)) ^ g3(byte_of(a, 3)) ^ g1(byte_of(c, 1)) ^ g2(byte_of(d, 2));
            let n2 = g0(byte_of(c, 0)) ^ g3(byte_of(b, 3)) ^ g1(byte_of(d, 1)) ^ g2(byte_of(a, 2));
            let n3 = g0(byte_of(d, 0)) ^ g3(byte_of(c, 3)) ^ g1(byte_of(a, 1)) ^ g2(byte_of(b, 2));
            let k = consts16(rc[r]);
            a = n0 ^ u32le(k, 0);
            b = n1 ^ u32le(k, 4);
            c = n2 ^ u32le(k, 8);
            d = n3 ^ u32le(k, 12);
        }
        let v0 = f0(byte_of(a, 0)) ^ f1(byte_of(b, 1)) ^ f2(byte_of(c, 2)) ^ f3(byte_of(d, 3)) ^ cv0;
        let v1 = f0(byte_of(b, 0)) ^ f1(byte_of(c, 1)) ^ f2(byte_of(d, 2)) ^ f3(byte_of(a, 3)) ^ cv1;
        let v2 = f0(byte_of(c, 0)) ^ f1(byte_of(d, 1)) ^ f2(byte_of(a, 2)) ^ f3(byte_of(b, 3)) ^ cv2;
        let v3 = f0(byte_of(d, 0)) ^ f1(byte_of(a, 1)) ^ f2(byte_of(b, 2)) ^ f3(byte_of(c, 3)) ^ cv3;
        let u0 = v0 ^ u32le(c_final, 0);
        let u1 = v1 ^ u32le(c_final, 4);
        let u2 = v2 ^ u32le(c_final, 8);
        let u3 = v3 ^ u32le(c_final, 12);
        let c1 = [
            b_a[byte_of(u0, 0)], b_b[byte_of(u0, 1)], b_c[byte_of(u0, 2)], b_d[byte_of(u0, 3)],
            b_a[byte_of(u3, 0)], b_b[byte_of(u3, 1)], b_c[byte_of(u3, 2)], b_d[byte_of(u3, 3)],
        ];
        let c2 = [
            b_a[byte_of(u2, 0)], b_b[byte_of(u2, 1)], b_c[byte_of(u2, 2)], b_d[byte_of(u2, 3)],
            b_a[byte_of(u1, 0)], b_b[byte_of(u1, 1)], b_c[byte_of(u1, 2)], b_d[byte_of(u1, 3)],
        ];
        for i in 0..8 {
            buf[o + i] = c1[7 - i] ^ c_out[i];
            buf[o + 8 + i] = c2[7 - i] ^ c_out[8 + i];
        }
        cv0 = l2 ^ 0x8baea5ecu32 as i32;
        cv1 = l3 ^ 0x8af594deu32 as i32;
        cv2 = l4 ^ 0x19bfc026;
        cv3 = l1 ^ 0x60a97028;
    }
    let mut acc = (u32::from(buf[0x122]) + u32::from(buf[0x13f]) + u32::from(buf[0x0e]) + u32::from(buf[0x124])) as i32;
    for i in 0..0x180 {
        let index = u32le(blob, 8 * i) as usize;
        let value = i32::from(buf[index]);
        if acc & 6 == 2 {
            ctx[0x130 + i] = (acc ^ value) as u8;
            acc = value.wrapping_add(0x12);
        } else {
            let bb = match acc & 7 {
                0 => value.wrapping_sub(acc),
                1 => (acc & !0xff) | (acc.wrapping_add(value) & 0xff),
                _ => value,
            };
            ctx[0x130 + i] = bb as u8;
            acc = (acc ^ bb).wrapping_add(0x12);
        }
    }
}

fn gen_source(ctx: &mut [u8], two: &[u8], gen: u32) {
    const SHIFT_BYTES: [u32; 8] = [0x10, 0x00, 0x08, 0x18, 0x10, 0x10, 0x08, 0x08];
    let c44 = consts16(0x1a3180);
    let mut src = [0u8; 64];
    for i in 0..32 {
        src[i] = two[i] ^ c44[i & 15];
    }
    src[32..48].copy_from_slice(consts16(0x1a4730));
    src[48..64].copy_from_slice(consts16(0x1a1f30));
    let mut a = [0i32; 64];
    for j in 0..16 {
        a[j] = u32le(&src, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule(&mut a);
    let mix: [i32; 64] = std::array::from_fn(|i| word_table(0x24e8c0, i));
    let r1 = arx(&a, &mix, ARX_STD_INIT);

    let p = (0xcc9f011eu32 as i32).wrapping_sub(r1.out1);
    let q = r1.s3;
    let r = 0x42b9ab8ci32.wrapping_sub(r1.s2);
    let s = r1.s1;
    let tv = (0xa1855d85u32 as i32).wrapping_sub(r1.out2);
    let u = r1.s6;
    let v = 0x460b9fe5i32.wrapping_sub(r1.s5);
    let w = 0x499b3b76i32.wrapping_sub(r1.s4);
    put_ctx_xor(ctx, 0x2c0, [p, q, r, s], Some(consts16(0x1a1bd0)));
    put_ctx_xor(ctx, 0x2d0, [tv, u, v, w], Some(consts16(0x1a2ed0)));

    let c43f0 = consts16(0x1a43f0);
    let c0980 = consts16(0x1a0980);
    let c5b00 = consts16(0x1a5b00);
    let c0bb0 = consts16(0x1a0bb0);
    let c2ed0 = consts16(0x1a2ed0);
    let c3e40 = consts16(0x1a3e40);
    let c1f40 = consts16(0x1a1f40);
    let c3c40 = consts16(0x1a3c40);
    let c2480 = consts16(0x1a2480);
    let c3750 = consts16(0x1a3750);
    let c13b0 = consts16(0x1a13b0);
    let c3e50 = consts16(0x1a3e50);
    let c13c0 = consts16(0x1a13c0);
    let c2740 = consts16(0x1a2740);
    let c0bc0 = consts16(0x1a0bc0);
    let mut dreg = [0i32; 64];
    put_xor4(&mut dreg, 2, [s, s, w, tv], c43f0);
    put_xor4(&mut dreg, 6, [u, u, v, v], c0980);
    put_xor4(&mut dreg, 10, [q, p, w, q], c5b00);
    put_xor4(&mut dreg, 14, [w, r, r, s], c0bb0);
    put_xor4(&mut dreg, 18, [w, u, w, v], c2ed0);
    put_xor4(&mut dreg, 22, [q, w, v, p], c3e40);
    put_xor4(&mut dreg, 26, [u, r, w, s], c1f40);
    put_xor4(&mut dreg, 30, [s, tv, r, u], c3c40);
    put_xor4(&mut dreg, 34, [s, w, w, p], c2480);
    put_xor4(&mut dreg, 38, [u, q, v, r], c3750);
    put_xor4(&mut dreg, 42, [q, tv, w, u], c13b0);
    put_xor4(&mut dreg, 46, [w, v, r, w], c3e50);
    put_xor4(&mut dreg, 50, [w, q, w, r], c13c0);
    put_xor4(&mut dreg, 54, [q, s, v, tv], c2740);
    put_xor4(&mut dreg, 58, [u, v, w, w], c0bc0);
    dreg[62] = s ^ 0x22585f05;
    dreg[63] = p ^ 0x34fcb82e;

    let mut buf32 = [0u8; 32];
    buf32[0] = ((((r as u32 >> 16) + 0x2a) as i32 ^ (q ^ u32le(c5b00, 0))) ^ 0x59) as u8;
    let sc0 = s ^ u32le(c43f0, 0);
    let sc1 = s ^ u32le(c43f0, 4);
    buf32[1] = ((((sc0 ^ 0x34fcb82e) as u32 >> 8) + 0x2a) as i32 ^ (sc1 as u32 >> 24) as i32 ^ 0x43) as u8;
    for j in 2..32 {
        let sh = 2 * (j & 3);
        let hi = dreg[2 * j] ^ 0x34fcb82e;
        let lo = dreg[2 * j + 1] ^ 0x34fcb82e;
        buf32[j] = ((((hi as u32 >> SHIFT_BYTES[sh]) + 0x2a) as i32) ^ ((lo as u32 >> SHIFT_BYTES[sh + 1]) as i32) ^ 0x77) as u8;
    }

    let mut buf_b = [0u8; 64];
    buf_b[..32].copy_from_slice(&buf32);
    buf_b[32..].copy_from_slice(&buf32);
    let mut b = [0i32; 64];
    for j in 0..16 {
        b[j] = u32le(&buf_b, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule(&mut b);
    let r2 = arx(&b, &mix, ARX_STD_INIT);
    let slot30 = r2.s3 ^ u32le(consts16(0x1a1bd0), 4);
    let slot34 = r2.s1 ^ u32le(consts16(0x1a1bd0), 12);
    let slot38 = r2.s6 ^ u32le(consts16(0x1a2ed0), 4);
    let s42 = r2.s4;
    let s52 = r2.s5;

    let mut cbuf = [0u8; 0x100];
    cbuf[..16].copy_from_slice(consts16(0x1a3c50));
    cbuf[16..32].copy_from_slice(consts16(0x1a4740));
    cbuf[32..48].copy_from_slice(consts16(0x1a4740));
    cbuf[48..64].copy_from_slice(consts16(0x1a5d90));
    let mut c = [0i32; 64];
    c[0] = u32le(&cbuf, 0);
    for j in 1..16 {
        c[j] = u32le(&cbuf, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule(&mut c);
    let init = [
        r2.s1 ^ u32le(consts16(0x1a4cc0), 12),
        0x42b9ab8ci32.wrapping_sub(r2.s2) ^ u32le(consts16(0x1a4cc0), 8),
        r2.s3 ^ u32le(consts16(0x1a4cc0), 4),
        (0xcc9f011eu32 as i32).wrapping_sub(r2.out1) ^ u32le(consts16(0x1a4cc0), 0),
        0x460b9fe5i32.wrapping_sub(r2.s5) ^ u32le(consts16(0x1a34a0), 8),
        r2.s6 ^ u32le(consts16(0x1a34a0), 4),
        (0xa1855d85u32 as i32).wrapping_sub(r2.out2) ^ u32le(consts16(0x1a34a0), 0),
        0x499b3b76i32.wrapping_sub(r2.s4) ^ u32le(consts16(0x1a34a0), 12),
    ];
    let r4 = arx(&c, &mix, init);

    let n1 = !(r4.s3 ^ slot30);
    let n2c = !(r4.s1 ^ slot34);
    let n2 = !(r4.s6 ^ slot38);
    let rq = (r2.s2.wrapping_sub(0x42b9ab8d)).wrapping_sub(r4.s2) ^ 0x34fcb82e;
    let gq = (s52.wrapping_sub(0x460b9fe6)).wrapping_sub(r4.s5) ^ 0x34fcb82e;
    let hq = (s42.wrapping_sub(0x499b3b77)).wrapping_sub(r4.s4) ^ 0x34fcb82e;
    let e1 = (r2.out1.wrapping_add(0x3360fee1)).wrapping_sub(r4.out1) ^ 0x34fcb82e;
    let e2v = ((0xa1855d84u32 as i32).wrapping_sub(r2.out2)).wrapping_sub(r4.out2) ^ 0x34fcb82e;
    put_ctx_xor(ctx, 0x2e0, [e1, n1, rq, n2c], None);
    put_ctx_xor(ctx, 0x2f0, [e2v, n2, gq, hq], None);

    let g = gen as i32;
    let h1v = ((g as u64 * 0x12e0a56b) >> 32) as i32;
    let t1 = (g - h1v) as u32;
    let r14v = ((t1 >> 1) + h1v as u32) as i32;
    let r14w2 = ((r14v as u32 >> 29) & 0xffff) as i32;
    let h3v = ((g as u64 * 0x1b39aeb3) >> 60) as i32;
    let dx16 = (h3v & 0xffff) as i32;
    let h4v = ((g as u64 * 0x7b85ee89) >> 57) as i32;
    let cx16 = (h4v & 0xffff) as i32;
    let r13w = (((g as u64 * 0x9c715473) >> 61) & 0xffff) as i32;

    let mut ebpv = (r4.s1 & !0xffff) | ((r14w2 * 0x308f) & 0xffff);
    ebpv = ebpv.wrapping_add(g);
    ebpv = (ebpv & !0xffff) | ((ebpv & 0xffff) ^ 0x7777);
    let ebpb0 = ebpv & 0xff;
    let ebpb1 = (ebpv as u32 >> 8) & 0xff;
    let mut esiv = (e1 & !0xffff) | (cx16.wrapping_mul(0xe329) & 0xffff);
    esiv = esiv.wrapping_add(g);
    esiv = (esiv & !0xffff) | ((esiv & 0xffff) ^ 0x7777);
    let rdx_byte = esiv & 0xff;
    let rcx_byte = (esiv as u32 >> 8) & 0xff;
    let mut r15dv = (hq & !0xffff) | (dx16.wrapping_mul(0x4467) & 0xffff);
    r15dv = r15dv.wrapping_add(g);
    r15dv = (r15dv & !0xffff) | ((r15dv & 0xffff) ^ 0x7777);
    let r15_byte = r15dv & 0xff;
    let rsi_byte = (r15dv as u32 >> 8) & 0xff;
    let mval = r13w.wrapping_mul(0xc259) & 0xffff;
    let mut r11dv = (e2v & !0xffff) | mval;
    r11dv = r11dv.wrapping_add(g);
    r11dv = (r11dv & !0xffff) | ((r11dv & 0xffff) ^ 0x7777);
    let r14_byte = ((r11dv & 0xffff) >> 8) & 0xff;
    let two1 = i32::from(two[1]);
    let ebx32 = ((two1 ^ 0x33) - 0x6d) ^ r11dv;
    let eax_byte = ebx32 & 0xff;
    let mut chain = ((ebx32 ^ 0x77).wrapping_mul(0x44)) ^ -0x68;

    let mut shuf = [0u8; 64];
    shuf[0] = ebpb1 as u8;
    shuf[1] = ebpb0 as u8;
    shuf[2] = rsi_byte as u8;
    shuf[3] = r15_byte as u8;
    shuf[4] = rcx_byte as u8;
    shuf[5] = rdx_byte as u8;
    shuf[6] = r14_byte as u8;
    shuf[7] = eax_byte as u8;
    shuf[8..24].copy_from_slice(consts16(0x1a4740));
    shuf[24..40].copy_from_slice(consts16(0x1a4740));
    shuf[40..56].copy_from_slice(consts16(0x1a4740));
    shuf[55] = 0xf7;
    for i in 56..62 {
        shuf[i] = 0x77;
    }
    shuf[62] = 0x76;
    shuf[63] = 0xcf;
    for k in 0..19 {
        let base = 8 + 5 * k;
        let ti = 3 + 10 * k;
        for mm in 0..5 {
            let n = base + mm;
            let qn = ((n as u64 * 156180629) >> 33) as usize;
            let pos = n - 55 * qn;
            let two_byte = i32::from(two[(ti + 2 * mm) & 0x1f]);
            let value = (two_byte ^ 0x33) + (chain ^ 0xb);
            let new_byte = (value & 0xff) ^ i32::from(shuf[pos]);
            shuf[pos] = new_byte as u8;
            chain ^= (((value & !0xff) | new_byte) ^ 0x77).wrapping_mul(0x44);
        }
    }
    let mut dd = [0i32; 64];
    for j in 0..16 {
        dd[j] = u32le(&shuf, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule(&mut dd);
    let r3 = arx(&dd, &mix, ARX_STD_INIT);
    put_ctx_xor(ctx, 0x300, [(0xcc9f011eu32 as i32).wrapping_sub(r3.out1), r3.s3, 0x42b9ab8ci32.wrapping_sub(r3.s2), r3.s1], Some(consts16(0x1a1bd0)));
    put_ctx_xor(ctx, 0x310, [(0xa1855d85u32 as i32).wrapping_sub(r3.out2), r3.s6, 0x460b9fe5i32.wrapping_sub(r3.s5), 0x499b3b76i32.wrapping_sub(r3.s4)], Some(consts16(0x1a2ed0)));
}

fn gen_otp(gen: u32, one: &[u8], two: &[u8]) -> [u8; 16] {
    let mut ctx = [0u8; 0x320];
    gen_source(&mut ctx, two, gen);
    gen_table(&mut ctx, one);
    for m in 0..40 {
        let value = (u32le(&ctx, 0x210 + 4 * m) ^ u32le(&ctx, 0x160 + 4 * m)).swap_bytes();
        put_u32le(&mut ctx, 0x70 + 4 * m, value);
    }
    let h: [i32; 8] = std::array::from_fn(|i| u32le(&ctx, 0x130 + 4 * i).swap_bytes());
    for i in 0..4 {
        put_u32le(&mut ctx, 0x120 + 4 * i, h[4 + i]);
        put_u32le(&mut ctx, 0x110 + 4 * i, h[3 - i]);
    }
    let hi0 = |index| word_table(0x251ac0, index);
    let hi1 = |index| word_table(0x251ec0, index);
    let hi2 = |index| word_table(0x2522c0, index);
    let hi3 = |index| word_table(0x2526c0, index);
    let lo0 = |index| word_table(0x250ac0, index);
    let lo1 = |index| word_table(0x250ec0, index);
    let lo2 = |index| word_table(0x2512c0, index);
    let lo3 = |index| word_table(0x2516c0, index);
    let rc_a = consts16(0x1a41a0);
    let rc_b = consts16(0x1a2750);
    for i in 0..24 {
        let mut x = u32le(&ctx, 0x2c0 + 4 * i);
        if i < 4 {
            x ^= u32le(&ctx, 0x120 + 4 * i);
        }
        let hi_mix = hi0(byte_of(x, 3)) ^ hi1(byte_of(x, 0)) ^ hi2(byte_of(x, 2)) ^ hi3(byte_of(x, 1));
        let lo_mix = lo0(byte_of(hi_mix, 0)) ^ lo1(byte_of(hi_mix, 1)) ^ lo2(byte_of(hi_mix, 2)) ^ lo3(byte_of(hi_mix, 3));
        let mut k = lo_mix ^ if i < 4 { u32le(rc_a, 4 * i) } else { u32le(rc_b, 4 * (i & 3)) };
        if i < 4 {
            k ^= u32le(&ctx, 0x70 + 4 * i) ^ 0xd247337cu32 as i32;
        }
        put_u32le(&mut ctx, 0x10 + 4 * i, k);
    }
    let tail_const = [0x1a4cd0, 0x1a2770, 0x1a3190, 0x1a1f50, 0x1a2490, 0x1a2210, 0x1a3e60, 0x1a29f0, 0x1a2760];
    let tail: [[i32; 4]; 9] = std::array::from_fn(|tt| {
        let src: [i32; 4] = std::array::from_fn(|i| u32le(&ctx, 0x80 + 0x10 * tt + 4 * i));
        let c = consts16(tail_const[tt]);
        [src[0] ^ u32le(c, 12), src[1] ^ u32le(c, 8), src[2] ^ u32le(c, 4), src[3] ^ u32le(c, 0)]
    });
    let sieve_const = [0x1a3e70, 0x1a24a0, 0x1a3760, 0x1a3a20, 0x1a4400, 0x1a1990, 0x1a16d0, 0x1a5010, 0x1a0990];
    let sieve: [&[u8]; 9] = std::array::from_fn(|i| consts16(sieve_const[i]));
    let tf5 = |index| word_table(0x24f5c0, index);
    let tf1 = |index| word_table(0x24f1c0, index);
    let ted = |index| word_table(0x24edc0, index);
    let te9 = |index| word_table(0x24e9c0, index);
    let tfa = |index| word_table(0x24fac0, index);
    let tfe = |index| word_table(0x24fec0, index);
    let t02 = |index| word_table(0x2502c0, index);
    let t06 = |index| word_table(0x2506c0, index);
    let stage2 = |x: i32| tfa(byte_of(x, 3)) ^ tfe(byte_of(x, 0)) ^ t02(byte_of(x, 1)) ^ t06(byte_of(x, 2));
    let mut dword_a = 0;
    let mut dword_b = 0;
    let mut dword_c = 0;
    let mut dword_d = 0;
    let mut s0 = 0x25e22f28;
    let mut s1 = 0x58cff744;
    let mut s2 = 0x36ac60aa;
    let mut s3 = 0x2906000b;
    let mut n0 = 0;
    let mut n1 = 0;
    let mut n2 = 0;
    let mut n3 = 0;
    for round in 0..6 {
        s0 ^= u32le(&ctx, 0x10 + 0x10 * round);
        s3 ^= u32le(&ctx, 0x14 + 0x10 * round);
        s1 ^= u32le(&ctx, 0x18 + 0x10 * round);
        s2 ^= u32le(&ctx, 0x1c + 0x10 * round);
        for tt in 0..9 {
            let sv = sieve[tt];
            let tl = tail[tt];
            n0 = tf5(byte_of(s3, 2) ^ usize::from(sv[0])) ^ tf1(byte_of(s1, 1) ^ usize::from(sv[1]))
                ^ tl[0] ^ ted(byte_of(s2, 0) ^ usize::from(sv[2])) ^ te9(byte_of(s0, 3) ^ usize::from(sv[3]));
            n1 = tf5(byte_of(s1, 2) ^ usize::from(sv[4])) ^ tf1(byte_of(s2, 1) ^ usize::from(sv[5]))
                ^ tl[1] ^ ted(byte_of(s0, 0) ^ usize::from(sv[6])) ^ te9(byte_of(s3, 3) ^ usize::from(sv[7]));
            n2 = tf5(byte_of(s2, 2) ^ usize::from(sv[8])) ^ tf1(byte_of(s0, 1) ^ usize::from(sv[9]))
                ^ tl[2] ^ ted(byte_of(s3, 0) ^ usize::from(sv[10])) ^ te9(byte_of(s1, 3) ^ usize::from(sv[11]));
            n3 = tf5(byte_of(s0, 2) ^ usize::from(sv[12])) ^ tf1(byte_of(s3, 1) ^ usize::from(sv[13]))
                ^ tl[3] ^ ted(byte_of(s1, 0) ^ usize::from(sv[14])) ^ te9(byte_of(s2, 3) ^ usize::from(sv[15]));
            s0 = n0;
            s1 = n2;
            s2 = n3;
            s3 = n1;
        }
        let w0 = ted(byte_of(n3, 0) ^ 0x8f) ^ te9(byte_of(n0, 3) ^ 0x10)
            ^ tf5(byte_of(n1, 2) ^ 0x66) ^ tf1(byte_of(n2, 1) ^ 0x46) ^ 0x397d8245;
        let w1 = ted(byte_of(n0, 0) ^ 0xb0) ^ te9(byte_of(n1, 3) ^ 0x68)
            ^ tf5(byte_of(n2, 2) ^ 0xcb) ^ tf1(byte_of(n3, 1) ^ 0x5e) ^ 0x18f62871;
        let w2 = ted(byte_of(n1, 0) ^ 0x9b) ^ te9(byte_of(n2, 3) ^ 0xc7)
            ^ tf5(byte_of(n3, 2) ^ 0x29) ^ tf1(byte_of(n0, 1) ^ 0x12) ^ 0xa06b8293u32 as i32;
        let w3 = ted(byte_of(n2, 0) ^ 0xfd) ^ te9(byte_of(n3, 3) ^ 0x31)
            ^ tf5(byte_of(n0, 2) ^ 0xce) ^ tf1(byte_of(n1, 1) ^ 0xcf) ^ 0xdbc67afbu32 as i32;
        dword_a = stage2(w3) ^ h[3] ^ 0xeb34c2c2u32 as i32;
        dword_b = stage2(w1) ^ h[1] ^ 0x1d59f5dd;
        dword_c = stage2(w0) ^ h[0] ^ 0x0ba16ca6;
        dword_d = stage2(w2) ^ h[2] ^ 0x13278ca7;
        if round < 5 {
            s0 = (dword_c ^ 0x0ba16ca6) ^ 0xc665f28bu32 as i32;
            s1 = (dword_d ^ 0x13278ca7) ^ 0xcf8d9037u32 as i32;
            s2 = dword_a;
            s3 = (dword_b ^ 0x1d59f5dd) ^ 0x2c0a2959;
        }
    }
    let et = byte_table(0x24f9c0);
    let byte_mix = |x: i32| {
        (et[byte_of(x, 0)] as i32)
            | ((et[byte_of(x, 1)] as i32) << 8)
            | ((et[byte_of(x, 2)] as i32) << 16)
            | ((et[byte_of(x, 3)] as i32) << 24)
    };
    let o0 = (byte_mix(u32le(&ctx, 0x70) ^ dword_c ^ 0x1507bed6) ^ h[4] ^ 0xb7e2a921u32 as i32).swap_bytes();
    let o1 = (byte_mix(dword_b ^ u32le(&ctx, 0x74) ^ 0xa947bc24u32 as i32) ^ h[5] ^ 0x4367382c).swap_bytes();
    let o2 = (byte_mix(dword_d ^ u32le(&ctx, 0x78) ^ 0xafb8d200u32 as i32) ^ h[6] ^ 0x78fe9e63).swap_bytes();
    let o3 = (byte_mix(dword_a ^ u32le(&ctx, 0x7c) ^ 0x4471a6d1) ^ h[7] ^ 0x6a81f99f).swap_bytes();
    let mut out = [0u8; 16];
    put_u32le(&mut out, 0, o0);
    put_u32le(&mut out, 4, o1);
    put_u32le(&mut out, 8, o2);
    put_u32le(&mut out, 12, o3);
    out
}

fn expand_schedule_ios(words: &mut [i32; 64]) {
    for i in 16..64 {
        let x = words[i - 2];
        let v = words[i - 15];
        let s1 = rotr(v, 18).wrapping_add(rotr(v, 7)).wrapping_sub((v as u32 >> 3) as i32);
        let s2 = (rotr(x, 19).wrapping_add(rotr(x, 17))) ^ ((x as u32 >> 10) as i32);
        words[i] = (s1 ^ s2)
            .wrapping_sub(words[i - 7])
            .wrapping_sub(words[i - 16]);
    }
}

struct ArxIosResult {
    state: [i32; 8],
    out1: i32,
    out2: i32,
}

fn arx_ios(words: &[i32; 64], mix: &[i32; 64], init: [i32; 8], rot2: bool) -> ArxIosResult {
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
        (init[0], init[1], init[2], init[3], init[4], init[5], init[6], init[7]);
    let mut out1 = 0;
    let mut out2 = 0;
    for i in 0..64 {
        let eax = mix[i]
            .wrapping_sub(0x076fd9aa)
            .wrapping_sub(words[i])
            .wrapping_add(rotl(g, 7))
            .wrapping_sub((g.wrapping_mul(2).wrapping_sub(e).wrapping_sub(f)) ^ f)
            .wrapping_sub(rotr(g, 11) ^ rotr(g, 6))
            .wrapping_add(d);
        let o1 = ((rotr(c, 13) ^ rotr(c, 2)).wrapping_sub(rotl(c, 10)))
            .wrapping_add(a ^ b)
            .wrapping_sub((b.wrapping_add(c)) ^ (a.wrapping_add(c)))
            .wrapping_add(eax);
        let o2 = eax.wrapping_add(h);
        out1 = o1;
        out2 = o2;
        if i == 63 {
            break;
        }
        let (oa, ob, oc, oe, og) = (a, b, c, e, g);
        if rot2 {
            a = oc;
            b = oa;
        } else {
            a = ob;
            b = oc;
        }
        c = out1;
        d = f;
        e = og;
        f = oe;
        g = out2;
        h = if rot2 { ob } else { oa };
    }
    ArxIosResult { state: [a, b, c, d, e, f, g, h], out1, out2 }
}

const IOS_S1_INIT: [i32; 8] = [
    0x7c5f6289, 0x593b6cce, -0x3927d65a, -0x338f9db7,
    0x7882d6f2, 0x6f4be3be, 0x750bbed9, -0x06e8dcee,
];
const IOS_S2_INIT: [i32; 8] = [
    0x593b6cce, 0x7c5f6289, -0x3927d65a, -0x338f9db7,
    0x7882d6f2, 0x6f4be3be, 0x750bbed9, -0x06e8dcee,
];
const SG_CONST: [usize; 4] = [0, 1, 3, 2];
const PSH: [usize; 4] = [2, 1, 0, 3];

fn mix4(value: i32, tables: [usize; 4]) -> i32 {
    word_table(tables[0], byte_of(value, 0)) ^ word_table(tables[1], byte_of(value, 1))
        ^ word_table(tables[2], byte_of(value, 2)) ^ word_table(tables[3], byte_of(value, 3))
}

fn gen_otp_ios(gen: u32, one: &[u8], two: &[u8]) -> [u8; 16] {
    let mix: [i32; 64] = std::array::from_fn(|i| word_table(0x2689e0, i));
    let c44 = consts16(0x1a3180);
    let mut src = [0u8; 64];
    for i in 0..16 {
        src[i] = two[i] ^ c44[i];
        src[16 + i] = two[16 + i] ^ c44[i];
    }
    src[32..48].copy_from_slice(consts16(0x1a4730));
    src[48..64].copy_from_slice(consts16(0x1a1f30));
    let mut w1 = [0i32; 64];
    for j in 0..16 {
        w1[j] = u32le(&src, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule_ios(&mut w1);
    let r1 = arx_ios(&w1, &mix, IOS_S1_INIT, false);
    let a = r1.state[0];
    let b = r1.state[1];
    let cp = r1.state[2].wrapping_add(0x593b6cce);
    let e = r1.state[4];
    let f = r1.state[5];
    let g1 = r1.state[6];
    let o1 = r1.out1;
    let o2p = r1.out2.wrapping_add(0x750bbed9);
    let rr = [a, b, cp, e, f, g1, o1, o2p];
    let spec: [(usize, [usize; 4]); 15] = [
        (0x1a2250, [0, 0, 4, 7]), (0x1a1c20, [5, 5, 3, 3]),
        (0x1a2c50, [2, 6, 4, 2]), (0x1a5850, [4, 1, 1, 0]),
        (0x1a3c70, [4, 5, 4, 3]), (0x1a1130, [2, 4, 3, 6]),
        (0x1a4cf0, [5, 1, 4, 0]), (0x1a41c0, [0, 7, 1, 5]),
        (0x1a2f10, [0, 4, 4, 6]), (0x1a3220, [5, 2, 3, 1]),
        (0x1a37a0, [2, 7, 4, 5]), (0x1a4430, [4, 3, 1, 4]),
        (0x1a4d00, [4, 2, 4, 1]), (0x1a09b0, [2, 0, 3, 7]),
        (0x1a0bf0, [5, 3, 4, 4]),
    ];
    let mut dws = [0i32; 64];
    let mut di = 2;
    for (vaddr, pattern) in spec {
        let cv = consts16(vaddr);
        for i in 0..4 {
            dws[di] = rr[pattern[i]] ^ u32le(cv, 4 * i);
            di += 1;
        }
    }
    dws[62] = a ^ 0xbaf1f4bfu32 as i32;
    dws[63] = o1 ^ 0x853efe0bu32 as i32;
    let x = 0x43e6d7adu32 as i32;
    let c2250 = consts16(0x1a2250);
    let c5850 = consts16(0x1a5850);
    let sh = [0x10, 0x00, 0x08, 0x18, 0x10, 0x10, 0x08, 0x08];
    let mut buf32 = [0u8; 32];
    buf32[0] = (((((b ^ u32le(c5850, 4)) as u32 >> 16) ^ 0x43e6) + 0x2a) as i32 ^ cp ^ 0x77) as u8;
    buf32[1] = (((((a ^ u32le(c2250, 0)) ^ x) as u32 >> 8) + 0x2a) as i32 ^ ((a ^ u32le(c2250, 4)) as u32 >> 24) as i32 ^ 0x34) as u8;
    for j in 2..32 {
        let index = 2 * (j & 3);
        let lo = ((dws[2 * j] ^ x) as u32 >> sh[index]) as i32;
        let hi = ((dws[2 * j + 1] ^ x) as u32 >> sh[index + 1]) as i32;
        buf32[j] = ((lo + 0x2a) ^ hi ^ 0x77) as u8;
    }
    let mut buf_b = [0u8; 64];
    buf_b[..32].copy_from_slice(&buf32);
    buf_b[32..].copy_from_slice(&buf32);
    let mut w2 = [0i32; 64];
    for j in 0..16 {
        w2[j] = u32le(&buf_b, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule_ios(&mut w2);
    let r2 = arx_ios(&w2, &mix, IOS_S2_INIT, true);
    let a2 = r2.state[0];
    let b2 = r2.state[1];
    let c2p = r2.state[2].wrapping_add(0x593b6cce);
    let e2 = r2.state[4];
    let f2 = r2.state[5];
    let g2 = r2.state[6];
    let o2p2 = r2.out2.wrapping_add(0x750bbed9);
    let c1a0ed0 = consts16(0x1a0ed0);
    let c1a4a90 = consts16(0x1a4a90);
    let init = [
        a2 ^ u32le(c1a0ed0, 8), c2p ^ u32le(c1a0ed0, 4), r2.out1 ^ u32le(c1a0ed0, 0),
        f2 ^ u32le(c1a4a90, 12), g2 ^ u32le(c1a4a90, 4), e2 ^ u32le(c1a4a90, 8),
        o2p2 ^ u32le(c1a4a90, 0), b2 ^ u32le(c1a0ed0, 12),
    ];
    let mut bc = [0u8; 64];
    bc[..16].copy_from_slice(consts16(0x1a3c50));
    bc[16..32].copy_from_slice(consts16(0x1a4740));
    bc[32..48].copy_from_slice(consts16(0x1a4740));
    bc[48..64].copy_from_slice(consts16(0x1a5d90));
    let mut w3 = [0i32; 64];
    w3[0] = u32le(&bc, 0);
    for j in 1..16 {
        w3[j] = u32le(&bc, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule_ios(&mut w3);
    let r3 = arx_ios(&w3, &mix, init, false);
    let a3 = r3.state[0];
    let b3 = r3.state[1];
    let c3 = r3.state[2];
    let e3 = r3.state[4];
    let f3 = r3.state[5];
    let g3 = r3.state[6];
    let ea0 = consts16(0x1a3ea0);
    let be0 = consts16(0x1a0be0);
    let s20 = r2.out1 ^ u32le(ea0, 0);
    let s30 = a2 ^ u32le(ea0, 8);
    let s70 = b2 ^ u32le(ea0, 12);
    let s38 = g2 ^ u32le(be0, 4);
    let s40 = e2 ^ u32le(be0, 8);
    let s50 = f2 ^ u32le(be0, 12);
    let a0 = r3.out1 ^ s20;
    let e0 = e3 ^ s40;
    let h0 = c2p.wrapping_add(c3) ^ 0x43e6d7adu32 as i32;
    let b0 = b3 ^ s30;
    let a3s70 = a3 ^ s70;
    let g0 = g3 ^ s38;
    let f0 = f3 ^ s50;
    let o23p = r3.out2.wrapping_add(o2p2) ^ 0x43e6d7adu32 as i32;
    let ctx220 = [a0, h0, b0, a3s70];
    let ctx230 = [o23p, g0, e0, f0];

    let g = gen as i32;
    let h1v = ((g as u64 * 0x12e0a56b) >> 32) as i32;
    let t1 = (g - h1v) as u32;
    let r14v = ((t1 >> 1) + h1v as u32) as i32;
    let r14w2 = ((r14v as u32 >> 29) & 0xffff) as i32;
    let dx16 = (((g as u64 * 0x1b39aeb3) >> 60) & 0xffff) as i32;
    let cx16 = (((g as u64 * 0x7b85ee89) >> 57) & 0xffff) as i32;
    let r13w = (((g as u64 * 0x9c715473) >> 61) & 0xffff) as i32;
    let lane16 = |mult: i32| (mult.wrapping_add(g) & 0xffff) ^ 0x7777;
    let e0b = lane16(r14w2.wrapping_mul(0x308f));
    let h0b = lane16(dx16.wrapping_mul(0x4467));
    let b0b = lane16(cx16.wrapping_mul(0xe329));
    let mval = r13w.wrapping_mul(0xc259) & 0xffff;
    let mut r9full = (0xffff0000u32 as i32 | mval).wrapping_add(g);
    r9full = (r9full & !0xffff) | ((r9full & 0xffff) ^ 0x7777);
    let mut shuf = [0u8; 64];
    shuf[0] = ((e0b as u32 >> 8) & 0xff) as u8;
    shuf[1] = (e0b & 0xff) as u8;
    shuf[2] = ((h0b as u32 >> 8) & 0xff) as u8;
    shuf[3] = (h0b & 0xff) as u8;
    shuf[4] = ((b0b as u32 >> 8) & 0xff) as u8;
    shuf[5] = (b0b & 0xff) as u8;
    shuf[6] = ((r9full as u32 >> 8) & 0xff) as u8;
    let two1 = i32::from(two[1]);
    let ebx32 = ((two1 ^ 0x33) - 0x6d) ^ r9full;
    shuf[7] = (ebx32 & 0xff) as u8;
    let mut chain = ((ebx32 ^ 0x77).wrapping_mul(0x44)) ^ -0x68;
    shuf[8..24].copy_from_slice(consts16(0x1a4740));
    shuf[24..40].copy_from_slice(consts16(0x1a4740));
    shuf[40..56].copy_from_slice(consts16(0x1a4740));
    shuf[55] = 0xf7;
    for i in 56..62 {
        shuf[i] = 0x77;
    }
    shuf[62] = 0x76;
    shuf[63] = 0xcf;
    for k in 0..19 {
        let base = 8 + 5 * k;
        let ti = 3 + 10 * k;
        for mm in 0..5 {
            let n = base + mm;
            let qn = ((n as u64 * 156180629) >> 33) as usize;
            let pos = n - 55 * qn;
            let tb = i32::from(two[(ti + 2 * mm) & 0x1f]);
            let value = (tb ^ 0x33) + (chain ^ 0xb);
            let nb = (value & 0xff) ^ i32::from(shuf[pos]);
            shuf[pos] = nb as u8;
            chain ^= (((value & !0xff) | nb) ^ 0x77).wrapping_mul(0x44);
        }
    }
    let mut w4 = [0i32; 64];
    for j in 0..16 {
        w4[j] = u32le(&shuf, 4 * j).swap_bytes() ^ 0x77777777;
    }
    expand_schedule_ios(&mut w4);
    let r4 = arx_ios(&w4, &mix, IOS_S2_INIT, true);
    let c4p = r4.state[2].wrapping_add(0x593b6cce);
    let o2p4 = r4.out2.wrapping_add(0x750bbed9);
    let ctx240 = [
        r4.out1 ^ u32le(ea0, 0), c4p ^ 0x43e6d7adu32 as i32,
        r4.state[0] ^ u32le(ea0, 8), r4.state[1] ^ u32le(ea0, 12),
        o2p4 ^ 0x43e6d7adu32 as i32, r4.state[6] ^ u32le(be0, 4),
        r4.state[4] ^ u32le(be0, 8), r4.state[5] ^ u32le(be0, 12),
    ];

    let key_tables = [byte_table(0x26cfe0), byte_table(0x26cee0), byte_table(0x26cce0), byte_table(0x26cde0)];
    let tl20 = [0x26d0e0, 0x26d4e0, 0x26d8e0, 0x26dce0];
    let tl30 = [0x26e8e0, 0x26e4e0, 0x26ece0, 0x26e0e0];
    let tl40 = byte_table(0x26f4e0);
    let tl41 = byte_table(0x26cbe0);
    let tl42 = byte_table(0x26f5e0);
    let tl43 = 0x26f0e0;
    let diag = |key: &[u8], tables: [usize; 4], tdw: [i32; 4]| {
        let mut out = [0i32; 4];
        for i in 0..4 {
            let v = word_table(tables[0], usize::from(key[4 * i]))
                ^ word_table(tables[1], usize::from(key[4 * ((i + 1) & 3) + 1]))
                ^ word_table(tables[2], usize::from(key[4 * ((i + 2) & 3) + 2]))
                ^ word_table(tables[3], usize::from(key[4 * ((i + 3) & 3) + 3]));
            out[i] = v ^ tdw[i];
        }
        out
    };
    let c24f0 = consts16(0x1a24f0);
    let c4d10 = consts16(0x1a4d10);
    let tail_c = [0x1a2a30, 0x1a2c60, 0x1a3a50, 0x1a47d0, 0x1a09c0, 0x1a2f30, 0x1a3500, 0x1a27a0, 0x1a0ee0];
    let c1140 = consts16(0x1a1140);
    let c1700 = consts16(0x1a1700);
    let hi_const: [u8; 16] = [0, 0, 0, 0, 0x0b, 6, 0xef, 0x07, 0xc6, 0x56, 0x56, 0x97, 0xd1, 0x1b, 0x18, 0x62];
    let mut stream = [0u8; 208];
    let mut l3dw: [i32; 4] = std::array::from_fn(|i| u32le(consts16(0x1a2f20), 4 * i));
    for ch in 0..13 {
        let o = ch * 16;
        let mut key16 = [0u8; 16];
        for i in 0..4 {
            let b = [
                usize::from(one[o + 4 * i] ^ c4d10[4 * i]),
                usize::from(one[o + 4 * i + 1] ^ c4d10[4 * i + 1]),
                usize::from(one[o + 4 * i + 2] ^ c4d10[4 * i + 2]),
                usize::from(one[o + 4 * i + 3] ^ c4d10[4 * i + 3]),
            ];
            let value = ((key_tables[0][b[0]] as i32) << 24) ^ ((key_tables[1][b[1]] as i32) << 16)
                ^ ((key_tables[2][b[2]] as i32) << 8) ^ (key_tables[3][b[3]] as i32) ^ u32le(c24f0, 4 * i);
            put_u32le(&mut key16, 4 * i, value);
        }
        let mut k2 = [0u8; 16];
        k2[..8].copy_from_slice(&key16[8..]);
        k2[8..].copy_from_slice(&key16[..8]);
        for c in 0..9 {
            let td: [i32; 4] = std::array::from_fn(|i| u32le(consts16(tail_c[c]), 4 * i));
            let nv = diag(&k2, tl20, td);
            for i in 0..4 {
                put_u32le(&mut k2, 4 * i, nv[i]);
            }
        }
        let td: [i32; 4] = std::array::from_fn(|i| l3dw[i] ^ u32le(c1140, 4 * i));
        let x16 = diag(&k2, tl30, td);
        let mut x16b = [0u8; 16];
        for i in 0..4 {
            put_u32le(&mut x16b, 4 * i, x16[i]);
        }
        let mut mixed = [0u8; 16];
        for i in 0..4 {
            let d = u32le(&x16b, 4 * i);
            mixed[4 * i] = tl40[byte_of(d, 3)];
            mixed[4 * i + 1] = tl41[byte_of(d, 2)];
            mixed[4 * i + 2] = tl42[byte_of(d, 1)];
            mixed[4 * i + 3] = (word_table(tl43, byte_of(d, 0)) & 0xff) as u8;
        }
        for i in 0..16 {
            stream[o + i] = hi_const[i] ^ mixed[i];
        }
        let previous: [i32; 4] = std::array::from_fn(|i| u32le(&key16, 4 * i));
        l3dw = std::array::from_fn(|i| previous[i] ^ u32le(c1700, 4 * i));
    }

    let vb = crate::adi_tables::raw(0x2682c0, 0x600);
    let c4440 = consts16(0x1a4440);
    let mut sadj = [0u8; 208];
    for i in 0..208 {
        sadj[i] = stream[i] ^ c4440[i & 15];
    }
    let s0seed = (usize::from(sadj[0xcd]) + usize::from(sadj[0x99]) + usize::from(sadj[0x6b]) + u32le(&sadj, 0x80) as usize) as i32;
    let mut s = s0seed;
    let mut vm = [0u8; 192];
    for i in 0..192 {
        let b = i32::from(sadj[u32le(vb, 8 * i) as usize]);
        let out_b;
        match s & 5 {
            4 => { out_b = (s + b) & 0xff; s = (out_b ^ (s & 0xff)) - 0x66; }
            1 => { out_b = (b - s) & 0xff; s = ((b - s) ^ s) - 0x66; }
            0 => { out_b = (b ^ s) & 0xff; s = b - 0x66; }
            _ => { out_b = b & 0xff; s = (b ^ s) - 0x66; }
        }
        vm[i] = out_b as u8;
    }
    let mut ctx = [0u8; 0x270];
    for i in 0..4 {
        put_u32le(&mut ctx, 0x220 + 4 * i, ctx220[i]);
        put_u32le(&mut ctx, 0x230 + 4 * i, ctx230[i]);
        put_u32le(&mut ctx, 0x240 + 4 * i, ctx240[i]);
        put_u32le(&mut ctx, 0x250 + 4 * i, ctx240[4 + i]);
    }
    ctx[0x130..0x130 + 192].copy_from_slice(&vm);
    let c24e0 = consts16(0x1a24e0);
    let c2240 = consts16(0x1a2240);
    let gd = [
        o1 ^ u32le(c24e0, 0), cp ^ u32le(c24e0, 4), b ^ u32le(c24e0, 8), a ^ u32le(c24e0, 12),
        o2p ^ u32le(c2240, 0), g1 ^ u32le(c2240, 4), e ^ u32le(c2240, 8), f ^ u32le(c2240, 12),
    ];
    for i in 0..8 {
        put_u32le(&mut ctx, 0x200 + 4 * i, gd[i]);
    }
    for j in 0..4 {
        for k in 0..4 {
            ctx[0x120 + 4 * j + k] = vm[4 * j + 3 - k];
        }
    }
    for i in 0..40 {
        for k in 0..4 {
            ctx[0x70 + 4 * i + k] = vm[0x10 + 4 * i + 3 - k];
        }
    }

    let ks1 = [0x26bbe0, 0x26c7e0, 0x26c3e0, 0x26bfe0];
    let ks2 = [0x26abe0, 0x26afe0, 0x26b3e0, 0x26b7e0];
    let first_mask = crate::adi_tables::raw(0x268980, 96);
    let second_mask = crate::adi_tables::raw(0x268920, 96);
    let final_mask = crate::adi_tables::raw(0x2688c0, 96);
    let mut keys = [0i32; 24];
    for i in 0..24 {
        let mut x = u32le(&ctx, 0x200 + 4 * i) ^ u32le(first_mask, 4 * i);
        if i < 4 {
            x ^= u32le(&ctx, 0x120 + 4 * i);
        }
        let t1v = mix4(x, ks1) ^ u32le(second_mask, 4 * i);
        let t2v = mix4(t1v, ks2);
        let mut k = t2v ^ u32le(final_mask, 4 * i);
        if i < 4 {
            k ^= u32le(&ctx, 0x70 + 4 * i);
        }
        keys[i] = k;
    }

    let rta = 0x26a7e0;
    let rtb = 0x269be0;
    let rtc = 0x26a3e0;
    let rtd = 0x269fe0;
    let m40 = 0x2693e0;
    let m41 = 0x268be0;
    let m42 = 0x2697e0;
    let m43 = 0x268fe0;
    let ks_consts = [0x1a5590, 0x1a5da0, 0x1a5db0, 0x1a47e0, 0x1a2a40, 0x1a2c70, 0x1a19c0, 0x1a5860, 0x1a1c30];
    let s0seed_low = (i32::from(sadj[0x8a]) - s0seed) & 0xff;
    let wa = ((sadj[0x49] as i32) << 24) | ((sadj[0x00] as i32) << 16) | ((sadj[0x20] as i32) << 8) | sadj[0x90] as i32;
    let wb = (s0seed_low << 24) | ((sadj[0x1c] as i32) << 16) | ((sadj[0x7b] as i32) << 8) | sadj[0x9a] as i32;
    let wc = ((sadj[0xba] as i32) << 24) | ((sadj[0x38] as i32) << 16) | ((sadj[0x9e] as i32) << 8) | sadj[0x25] as i32;
    let wd = ((sadj[0xcd] as i32) << 24) | ((sadj[0x99] as i32) << 16) | ((sadj[0x80] as i32) << 8) | sadj[0x6b] as i32;
    let wv = [wa, wc, wd, wb];
    let yv: [i32; 4] = std::array::from_fn(|i| wv[i] ^ u32le(consts16(0x1a5030), 4 * i));
    let c0f00 = consts16(0x1a0f00);
    let mut prev = [0x28c8ecaf, 0x2cf27d71, 0x18affa28, 0x499e4844];
    let mut mem = [0i32; 4];
    for r in 0..6 {
        let d0 = prev[0] ^ keys[4 * r] ^ 0xad69d16au32 as i32;
        let d1 = prev[1] ^ keys[4 * r + 1] ^ 0xa95340b4u32 as i32;
        let d2 = prev[2] ^ keys[4 * r + 2] ^ 0x9d0ec7edu32 as i32;
        let d3 = prev[3] ^ keys[4 * r + 3] ^ 0xcc3f7581u32 as i32;
        let mut eb = d1;
        let mut ec = d0;
        let mut ed = d2;
        let mut ea = d3;
        let mut o = [0i32; 4];
        for k in 0..9 {
            o = [
                word_table(rta, byte_of(eb, 0)) ^ word_table(rtb, byte_of(ed, 3)) ^ word_table(rtc, byte_of(ec, 1)) ^ word_table(rtd, byte_of(ea, 2)),
                word_table(rta, byte_of(ec, 0)) ^ word_table(rtb, byte_of(eb, 3)) ^ word_table(rtc, byte_of(ea, 1)) ^ word_table(rtd, byte_of(ed, 2)),
                word_table(rta, byte_of(ea, 0)) ^ word_table(rtb, byte_of(ec, 3)) ^ word_table(rtc, byte_of(ed, 1)) ^ word_table(rtd, byte_of(eb, 2)),
                word_table(rta, byte_of(ed, 0)) ^ word_table(rtb, byte_of(ea, 3)) ^ word_table(rtc, byte_of(eb, 1)) ^ word_table(rtd, byte_of(ec, 2)),
            ];
            let px = o;
            for j in 0..4 {
                let xk = u32le(&vm, 0x20 + 0x10 * k + 4 * PSH[j]).swap_bytes();
                o[j] = px[j] ^ xk ^ u32le(consts16(ks_consts[k]), 4 * j);
            }
            let t0 = o[1];
            let t1v = o[2];
            let t2v = o[0];
            let t3v = o[3];
            eb = t0;
            ec = t1v;
            ed = t2v;
            ea = t3v;
        }
        let stv: [i32; 4] = std::array::from_fn(|j| {
            word_table(rta, byte_of(o[j], 0)) ^ word_table(rtb, byte_of(o[(j + 3) & 3], 3))
                ^ word_table(rtc, byte_of(o[(j + 1) & 3], 1)) ^ word_table(rtd, byte_of(o[(j + 2) & 3], 2))
        });
        let state: [i32; 4] = std::array::from_fn(|i| stv[i] ^ u32le(consts16(0x1a1150), 4 * i));
        for j in 0..4 {
            let kk = SG_CONST[j];
            let value = word_table(m40, byte_of(state[j], 0)) ^ word_table(m41, byte_of(state[j], 1))
                ^ word_table(m42, byte_of(state[j], 2)) ^ word_table(m43, byte_of(state[j], 3));
            mem[j] = value ^ u32le(c0f00, 4 * kk) ^ yv[kk];
        }
        prev = [mem[3], mem[2], mem[1], mem[0]];
    }
    let preout = [mem[3], mem[2], mem[1], mem[0] ^ 0x6145cbf9];
    let c5040 = consts16(0x1a5040);
    let c2500 = consts16(0x1a2500);
    let feist = byte_table(0x268ae0);
    let mut out = [0u8; 16];
    for j in 0..4 {
        let tv = preout[j] ^ u32le(c5040, 4 * j) ^ u32le(&ctx, 0x70 + 4 * j);
        let mut ft = [0u8; 16];
        for i in 0..4 {
            ft[i] = feist[byte_of(tv, i)];
        }
        let value = u32le(c2500, 4 * j) ^ u32le(&ctx, 0x120 + 4 * j) ^ u32le(&ft, 0);
        put_u32le(&mut out, 4 * j, value.swap_bytes());
    }
    out
}

/// Build the 28-byte X-Apple-I-MD payload.
pub fn anisette_otp(flavor: i32, metadata: &[u8], client_secret: &[u8], unix_seconds: i64) -> [u8; 28] {
    assert_eq!(client_secret.len(), 32);
    let gen = (unix_seconds / 30) as u32;
    let need = if flavor == 1 { 0x190 } else { 0xd0 };
    let mut one = metadata.to_vec();
    one.resize(one.len().max(need), 0);
    let signature = if flavor == 1 {
        gen_otp(gen, &one, client_secret)
    } else {
        gen_otp_ios(gen, &one, client_secret)
    };
    let mut out = [0u8; 28];
    out[3] = 5;
    out[7] = 16;
    out[8..24].copy_from_slice(&signature);
    out[26] = (flavor >> 8) as u8;
    out[27] = flavor as u8;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn live_direct_otp_matches() {
        let fixture: serde_json::Value = serde_json::from_str(
            include_str!("../tests/fixtures/adi_direct/otp_live.json"),
        )
        .unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        let metadata = b64.decode(fixture["metadata"].as_str().unwrap()).unwrap();
        let secret = b64.decode(fixture["clientSecret"].as_str().unwrap()).unwrap();
        let now = fixture["nowSeconds"].as_i64().unwrap();
        let actual = anisette_otp(1, &metadata, &secret, now);
        assert_eq!(b64.encode(actual), fixture["otp"].as_str().unwrap());
    }

    fn stream(seed: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut x = seed;
        while out.len() < len {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            out.push(x as u8);
            out.push((x >> 8) as u8);
            out.push((x >> 16) as u8);
            out.push((x >> 24) as u8);
        }
        out
    }

    #[test]
    fn gen_otp_ios_matches_vectors() {
        let one = stream(2, 0xd0);
        let two = stream(3, 32);
        let expected = [
            (0, "7dfb116f698533c668332b936158feb5"),
            (1, "3cd08c5ff781a4778cd971933b12a658"),
            (12345, "1b971539b155d6da131dab2c237374f7"),
            (1467106968, "2fbf0ad480a1c05716725c7146c0ae17"),
            (375889, "404ff1905e7fab582b19a6ed77d168a7"),
        ];
        for (gen, expected) in expected {
            assert_eq!(hex::encode(gen_otp_ios(gen, &one, &two)), expected, "gen={gen}");
        }
    }
}
