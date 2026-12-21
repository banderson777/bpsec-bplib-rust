// AES-256 GCTR for 96-bit IVs (FIPS 197 and SP 800-38D, section 7).
// One thread per 16-byte block. Each word packs a column, row zero in the
// low byte. No secret-indexed tables. clang device-only, no CUDA headers.
using u8 = unsigned char;
using u32 = unsigned int;
#define DEVICE __attribute__((device)) inline

DEVICE u32 xtime(u32 a) {
    return ((a & 0x7f7f7f7fu) << 1) ^ (((a >> 7) & 0x01010101u) * 0x1bu);
}

// Boyar, Peralta and Calik circuit adapted from RustCrypto aes 0.8.4,
// src/soft/fixslice32.rs (see ../LICENSE-RustCrypto-MIT). Each bit
// plane holds one bit of all 16 bytes, four adjacent bits per byte lane.
DEVICE void substitute(u32 words[4]) {
    u32 state[8];
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        u32 plane = 0;
        #pragma unroll
        for (int j = 0; j < 4; ++j) plane |= ((words[j] >> i) & 0x01010101u) << j;
        state[i] = plane;
    }
    const u32 u7 = state[0];
    const u32 u6 = state[1];
    const u32 u5 = state[2];
    const u32 u4 = state[3];
    const u32 u3 = state[4];
    const u32 u2 = state[5];
    const u32 u1 = state[6];
    const u32 u0 = state[7];
    const u32 y14 = u3 ^ u5;
    const u32 y13 = u0 ^ u6;
    const u32 y12 = y13 ^ y14;
    const u32 t1 = u4 ^ y12;
    const u32 y15 = t1 ^ u5;
    const u32 t2 = y12 & y15;
    const u32 y6 = y15 ^ u7;
    const u32 y20 = t1 ^ u1;
    const u32 y9 = u0 ^ u3;
    const u32 y11 = y20 ^ y9;
    const u32 t12 = y9 & y11;
    const u32 y7 = u7 ^ y11;
    const u32 y8 = u0 ^ u5;
    const u32 t0 = u1 ^ u2;
    const u32 y10 = y15 ^ t0;
    const u32 y17 = y10 ^ y11;
    const u32 t13 = y14 & y17;
    const u32 t14 = t13 ^ t12;
    const u32 y19 = y10 ^ y8;
    const u32 t15 = y8 & y10;
    const u32 t16 = t15 ^ t12;
    const u32 y16 = t0 ^ y11;
    const u32 y21 = y13 ^ y16;
    const u32 t7 = y13 & y16;
    const u32 y18 = u0 ^ y16;
    const u32 y1 = t0 ^ u7;
    const u32 y4 = y1 ^ u3;
    const u32 t5 = y4 & u7;
    const u32 t6 = t5 ^ t2;
    const u32 t18 = t6 ^ t16;
    const u32 t22 = t18 ^ y19;
    const u32 y2 = y1 ^ u0;
    const u32 t10 = y2 & y7;
    const u32 t11 = t10 ^ t7;
    const u32 t20 = t11 ^ t16;
    const u32 t24 = t20 ^ y18;
    const u32 y5 = y1 ^ u6;
    const u32 t8 = y5 & y1;
    const u32 t9 = t8 ^ t7;
    const u32 t19 = t9 ^ t14;
    const u32 t23 = t19 ^ y21;
    const u32 y3 = y5 ^ y8;
    const u32 t3 = y3 & y6;
    const u32 t4 = t3 ^ t2;
    const u32 t17 = t4 ^ y20;
    const u32 t21 = t17 ^ t14;
    const u32 t26 = t21 & t23;
    const u32 t27 = t24 ^ t26;
    const u32 t31 = t22 ^ t26;
    const u32 t25 = t21 ^ t22;
    const u32 t28 = t25 & t27;
    const u32 t29 = t28 ^ t22;
    const u32 z14 = t29 & y2;
    const u32 z5 = t29 & y7;
    const u32 t30 = t23 ^ t24;
    const u32 t32 = t31 & t30;
    const u32 t33 = t32 ^ t24;
    const u32 t35 = t27 ^ t33;
    const u32 t36 = t24 & t35;
    const u32 t38 = t27 ^ t36;
    const u32 t39 = t29 & t38;
    const u32 t40 = t25 ^ t39;
    const u32 t43 = t29 ^ t40;
    const u32 z3 = t43 & y16;
    const u32 tc12 = z3 ^ z5;
    const u32 z12 = t43 & y13;
    const u32 z13 = t40 & y5;
    const u32 z4 = t40 & y1;
    const u32 tc6 = z3 ^ z4;
    const u32 t34 = t23 ^ t33;
    const u32 t37 = t36 ^ t34;
    const u32 t41 = t40 ^ t37;
    const u32 z8 = t41 & y10;
    const u32 z17 = t41 & y8;
    const u32 t44 = t33 ^ t37;
    const u32 z0 = t44 & y15;
    const u32 z9 = t44 & y12;
    const u32 z10 = t37 & y3;
    const u32 z1 = t37 & y6;
    const u32 tc5 = z1 ^ z0;
    const u32 tc11 = tc6 ^ tc5;
    const u32 z11 = t33 & y4;
    const u32 t42 = t29 ^ t33;
    const u32 t45 = t42 ^ t41;
    const u32 z7 = t45 & y17;
    const u32 tc8 = z7 ^ tc6;
    const u32 z16 = t45 & y14;
    const u32 z6 = t42 & y11;
    const u32 tc16 = z6 ^ tc8;
    const u32 z15 = t42 & y9;
    const u32 tc20 = z15 ^ tc16;
    const u32 tc1 = z15 ^ z16;
    const u32 tc2 = z10 ^ tc1;
    const u32 tc21 = tc2 ^ z11;
    const u32 tc3 = z9 ^ tc2;
    const u32 s0 = tc3 ^ tc16;
    const u32 s3 = tc3 ^ tc11;
    const u32 s1 = s3 ^ tc16;
    const u32 tc13 = z13 ^ tc1;
    const u32 z2 = t33 & u7;
    const u32 tc4 = z0 ^ z2;
    const u32 tc7 = z12 ^ tc4;
    const u32 tc9 = z8 ^ tc7;
    const u32 tc10 = tc8 ^ tc9;
    const u32 tc17 = z14 ^ tc10;
    const u32 s5 = tc21 ^ tc17;
    const u32 tc26 = tc17 ^ tc20;
    const u32 s2 = tc26 ^ z17;
    const u32 tc14 = tc4 ^ tc12;
    const u32 tc18 = tc13 ^ tc14;
    const u32 s6 = tc10 ^ tc18;
    const u32 s7 = z12 ^ tc18;
    const u32 s4 = tc14 ^ s3;
    u32 out[8] = {s7, s6, s5, s4, s3, s2, s1, s0};
    #pragma unroll
    for (int j = 0; j < 4; ++j) {
        // Restore the four complements omitted in the circuit.
        u32 word = 0x63636363u;
        #pragma unroll
        for (int i = 0; i < 8; ++i) word ^= ((out[i] >> j) & 0x01010101u) << i;
        words[j] = word;
    }
}

DEVICE u32 rotate(u32 a) { return (a >> 8) | (a << 24); }

DEVICE u32 mix(u32 a) {
    u32 pairs = a ^ rotate(a);
    return a ^ xtime(pairs) ^ pairs ^ rotate(rotate(pairs));
}

DEVICE u32 load(const u8 *p) {
    return u32(p[0]) | u32(p[1]) << 8 | u32(p[2]) << 16 | u32(p[3]) << 24;
}

extern "C" __attribute__((global)) void gctr(u8 *params, u32 count, u32 first_block) {
    // The same 60 expanded words serve every tile. The header is 16-byte aligned.
    const u32 *keys = reinterpret_cast<const u32 *>(params);
    u8 *data = params + 240 + 32 * 24;
    const u32 thread = __nvvm_read_ptx_sreg_tid_x();
    // Each nonempty target owns a contiguous run of 2 KiB tiles. Selection
    // uses only public lengths. Empty targets have no descriptor.
    const u32 tile = __nvvm_read_ptx_sreg_ctaid_x();
    const u8 *desc = params + 240;
    for (u32 i = 1; i < count && load(desc+24+20) <= tile; ++i) desc += 24;
    data += load(desc+12);
    const u32 size = load(desc+16);
    const u32 index = (tile - load(desc+20)) * __nvvm_read_ptx_sreg_ntid_x() + thread;
    if (16 * index < size) {
        // Counter 1 masks the tag on the host. Payload counters start at 2.
        // Only the first descriptor can begin inside a split target.
        const u32 skip = desc == params + 240 ? first_block : 0;
        u32 state[4] = {load(desc), load(desc+4), load(desc+8),
                        __builtin_bswap32(skip+index+2)};
        #pragma unroll
        for (int j = 0; j < 4; ++j) state[j] ^= keys[j];
        #pragma clang loop unroll(disable)
        for (int round = 1; round <= 14; ++round) {
            u32 b[4] = {state[0], state[1], state[2], state[3]};
            substitute(b);
            #pragma unroll
            for (int j = 0; j < 4; ++j) {
                u32 a = (b[j] & 0xffu) | (b[(j+1)%4] & 0xff00u)
                      | (b[(j+2)%4] & 0xff0000u) | (b[(j+3)%4] & 0xff000000u);
                state[j] = (round == 14 ? a : mix(a)) ^ keys[4*round+j];
            }
        }
        #pragma unroll
        for (int j = 0; j < 16; ++j) {
            u32 offset = 16 * index + j;
            if (offset < size) data[offset] ^= u8(state[j/4] >> (8*(j%4)));
        }
    }
}
