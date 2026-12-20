// AES-256 GCTR for 96-bit IVs (FIPS 197 and SP 800-38D, section 7).
// One thread per 16-byte block. Each word packs a column, row zero in the
// low byte. No secret-indexed tables. clang device-only, no CUDA headers.
using u8 = unsigned char;
using u32 = unsigned int;
#define DEVICE __attribute__((device)) inline

DEVICE u32 xtime(u32 a) {
    return ((a & 0x7f7f7f7fu) << 1) ^ (((a >> 7) & 0x01010101u) * 0x1bu);
}

// Four parallel GF(2^8) multiplications with independent byte lanes.
DEVICE u32 mul(u32 a, u32 b) {
    u32 out = 0;
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        out ^= a & ((b & 0x01010101u) * 255u);
        a = xtime(a);
        b >>= 1;
    }
    return out;
}

DEVICE u32 sub(u32 x) {
    // x^254 maps zero to zero. Apply the AES affine map within each byte.
    u32 x2 = mul(x, x), x3 = mul(x2, x), x6 = mul(x3, x3);
    u32 x12 = mul(x6, x6), x15 = mul(x12, x3), x30 = mul(x15, x15);
    u32 x60 = mul(x30, x30), x120 = mul(x60, x60), x240 = mul(x120, x120);
    u32 v = mul(mul(x240, x12), x2);
    u32 y = v ^ 0x63636363u;
    #pragma unroll
    for (int i = 1; i <= 4; ++i) {
        v = ((v & 0x7f7f7f7fu) << 1) | ((v >> 7) & 0x01010101u);
        y ^= v;
    }
    return y;
}

DEVICE u32 rotate(u32 a) { return (a >> 8) | (a << 24); }

DEVICE u32 mix(u32 a) {
    u32 pairs = a ^ rotate(a);
    return a ^ xtime(pairs) ^ pairs ^ rotate(rotate(pairs));
}

DEVICE u32 load(const u8 *p) {
    return u32(p[0]) | u32(p[1]) << 8 | u32(p[2]) << 16 | u32(p[3]) << 24;
}

extern "C" __attribute__((global)) void gctr(const u8 *params, u8 *data, u32 count) {
    __attribute__((shared)) u32 keys[60];
    const u32 thread = __nvvm_read_ptx_sreg_tid_x();
    // Each nonempty target owns a contiguous run of 2 KiB tiles. Selection
    // uses only public lengths. Empty targets have no descriptor.
    const u32 tile = __nvvm_read_ptx_sreg_ctaid_x();
    const u8 *desc = params + 32;
    for (u32 i = 1; i < count && load(desc+24+20) <= tile; ++i) desc += 24;
    data += load(desc+12);
    const u32 size = load(desc+16);
    const u32 index = (tile - load(desc+20)) * __nvvm_read_ptx_sreg_ntid_x() + thread;
    if (thread == 0) {
        for (int i = 0; i < 8; ++i) keys[i] = load(params + 4*i);
        u32 rc = 1;
        #pragma clang loop unroll(disable)
        for (int i = 8; i < 60; ++i) {
            u32 word = keys[i-1];
            if (i % 4 == 0) word = sub(word);
            if (i % 8 == 0) {
                word = rotate(word) ^ rc;
                rc = xtime(rc);
            }
            keys[i] = keys[i-8] ^ word;
        }
    }
    __syncthreads();
    if (16 * index < size) {
        // Counter 1 masks the tag on the host. Payload counters start at 2.
        u32 state[4] = {load(desc), load(desc+4), load(desc+8),
                        __builtin_bswap32(index+2)};
        #pragma unroll
        for (int j = 0; j < 4; ++j) state[j] ^= keys[j];
        #pragma clang loop unroll(disable)
        for (int round = 1; round <= 14; ++round) {
            u32 b[4];
            #pragma unroll
            for (int j = 0; j < 4; ++j) b[j] = sub(state[j]);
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
    __syncthreads();
    if (thread < 60) static_cast<volatile u32 *>(keys)[thread] = 0;
}
