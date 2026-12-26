// sha3.c
// 19-Nov-11  Markku-Juhani O. Saarinen <mjos@iki.fi>

// Revised 07-Aug-15 to match with official release of FIPS PUB 202 "SHA3"
// Revised 03-Sep-15 for portability + OpenSSL - style API

#include <string.h>
#include "sha3.h"

#define KECCAK_ROUND(                                                       \
    in0,  in1,  in2,  in3,  in4,                                            \
    in5,  in6,  in7,  in8,  in9,                                            \
    in10, in11, in12, in13, in14,                                           \
    in15, in16, in17, in18, in19,                                           \
    in20, in21, in22, in23, in24,                                           \
    out0,  out1,  out2,  out3,  out4,                                       \
    out5,  out6,  out7,  out8,  out9,                                       \
    out10, out11, out12, out13, out14,                                      \
    out15, out16, out17, out18, out19,                                      \
    out20, out21, out22, out23, out24,                                      \
    rc)                                                                     \
    do {                                                                    \
        uint64_t c0 = in0 ^ in5 ^ in10 ^ in15 ^ in20;                       \
        uint64_t c1 = in1 ^ in6 ^ in11 ^ in16 ^ in21;                       \
        uint64_t c2 = in2 ^ in7 ^ in12 ^ in17 ^ in22;                       \
        uint64_t c3 = in3 ^ in8 ^ in13 ^ in18 ^ in23;                       \
        uint64_t c4 = in4 ^ in9 ^ in14 ^ in19 ^ in24;                       \
                                                                            \
        uint64_t d0 = c4 ^ ROTL64(c1, 1);                                   \
        uint64_t d1 = c0 ^ ROTL64(c2, 1);                                   \
        uint64_t d2 = c1 ^ ROTL64(c3, 1);                                   \
        uint64_t d3 = c2 ^ ROTL64(c4, 1);                                   \
        uint64_t d4 = c3 ^ ROTL64(c0, 1);                                   \
                                                                            \
        uint64_t b0, b1, b2, b3, b4;                                        \
                                                                            \
        b0 = in0 ^ d0;                                                      \
        b1 = ROTL64(in6 ^ d1, 44);                                          \
        b2 = ROTL64(in12 ^ d2, 43);                                         \
        b3 = ROTL64(in18 ^ d3, 21);                                         \
        b4 = ROTL64(in24 ^ d4, 14);                                         \
        out0 = b0 ^ ((~b1) & b2) ^ (rc);                                    \
        out1 = b1 ^ ((~b2) & b3);                                           \
        out2 = b2 ^ ((~b3) & b4);                                           \
        out3 = b3 ^ ((~b4) & b0);                                           \
        out4 = b4 ^ ((~b0) & b1);                                           \
                                                                            \
        b0 = ROTL64(in3 ^ d3, 28);                                          \
        b1 = ROTL64(in9 ^ d4, 20);                                          \
        b2 = ROTL64(in10 ^ d0, 3);                                          \
        b3 = ROTL64(in16 ^ d1, 45);                                         \
        b4 = ROTL64(in22 ^ d2, 61);                                         \
        out5 = b0 ^ ((~b1) & b2);                                           \
        out6 = b1 ^ ((~b2) & b3);                                           \
        out7 = b2 ^ ((~b3) & b4);                                           \
        out8 = b3 ^ ((~b4) & b0);                                           \
        out9 = b4 ^ ((~b0) & b1);                                           \
                                                                            \
        b0 = ROTL64(in1 ^ d1, 1);                                           \
        b1 = ROTL64(in7 ^ d2, 6);                                           \
        b2 = ROTL64(in13 ^ d3, 25);                                         \
        b3 = ROTL64(in19 ^ d4, 8);                                          \
        b4 = ROTL64(in20 ^ d0, 18);                                         \
        out10 = b0 ^ ((~b1) & b2);                                          \
        out11 = b1 ^ ((~b2) & b3);                                          \
        out12 = b2 ^ ((~b3) & b4);                                          \
        out13 = b3 ^ ((~b4) & b0);                                          \
        out14 = b4 ^ ((~b0) & b1);                                          \
                                                                            \
        b0 = ROTL64(in4 ^ d4, 27);                                          \
        b1 = ROTL64(in5 ^ d0, 36);                                          \
        b2 = ROTL64(in11 ^ d1, 10);                                         \
        b3 = ROTL64(in17 ^ d2, 15);                                         \
        b4 = ROTL64(in23 ^ d3, 56);                                         \
        out15 = b0 ^ ((~b1) & b2);                                          \
        out16 = b1 ^ ((~b2) & b3);                                          \
        out17 = b2 ^ ((~b3) & b4);                                          \
        out18 = b3 ^ ((~b4) & b0);                                          \
        out19 = b4 ^ ((~b0) & b1);                                          \
                                                                            \
        b0 = ROTL64(in2 ^ d2, 62);                                          \
        b1 = ROTL64(in8 ^ d3, 55);                                          \
        b2 = ROTL64(in14 ^ d4, 39);                                         \
        b3 = ROTL64(in15 ^ d0, 41);                                         \
        b4 = ROTL64(in21 ^ d1, 2);                                          \
        out20 = b0 ^ ((~b1) & b2);                                          \
        out21 = b1 ^ ((~b2) & b3);                                          \
        out22 = b2 ^ ((~b3) & b4);                                          \
        out23 = b3 ^ ((~b4) & b0);                                          \
        out24 = b4 ^ ((~b0) & b1);                                          \
    } while (0)

// update the state with given number of rounds

void sha3_keccakf(uint64_t st[25])
{
    static const uint64_t keccakf_rndc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };

    int r;

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    int i;
    uint8_t *v;

    // endianess conversion. this is redundant on little-endian targets
    for (i = 0; i < 25; i++) {
        v = (uint8_t *) &st[i];
        st[i] = ((uint64_t) v[0])     | (((uint64_t) v[1]) << 8) |
            (((uint64_t) v[2]) << 16) | (((uint64_t) v[3]) << 24) |
            (((uint64_t) v[4]) << 32) | (((uint64_t) v[5]) << 40) |
            (((uint64_t) v[6]) << 48) | (((uint64_t) v[7]) << 56);
    }
#endif

    uint64_t a0  = st[0],  a1  = st[1],  a2  = st[2],  a3  = st[3],  a4  = st[4];
    uint64_t a5  = st[5],  a6  = st[6],  a7  = st[7],  a8  = st[8],  a9  = st[9];
    uint64_t a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13], a14 = st[14];
    uint64_t a15 = st[15], a16 = st[16], a17 = st[17], a18 = st[18], a19 = st[19];
    uint64_t a20 = st[20], a21 = st[21], a22 = st[22], a23 = st[23], a24 = st[24];

    uint64_t e0,  e1,  e2,  e3,  e4;
    uint64_t e5,  e6,  e7,  e8,  e9;
    uint64_t e10, e11, e12, e13, e14;
    uint64_t e15, e16, e17, e18, e19;
    uint64_t e20, e21, e22, e23, e24;

    for (r = 0; r + 1 < KECCAKF_ROUNDS; r += 2) {
        KECCAK_ROUND(
            a0,  a1,  a2,  a3,  a4,  a5,  a6,  a7,  a8,  a9,
            a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
            a20, a21, a22, a23, a24,
            e0,  e1,  e2,  e3,  e4,  e5,  e6,  e7,  e8,  e9,
            e10, e11, e12, e13, e14, e15, e16, e17, e18, e19,
            e20, e21, e22, e23, e24,
            keccakf_rndc[r]);

        KECCAK_ROUND(
            e0,  e1,  e2,  e3,  e4,  e5,  e6,  e7,  e8,  e9,
            e10, e11, e12, e13, e14, e15, e16, e17, e18, e19,
            e20, e21, e22, e23, e24,
            a0,  a1,  a2,  a3,  a4,  a5,  a6,  a7,  a8,  a9,
            a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
            a20, a21, a22, a23, a24,
            keccakf_rndc[r + 1]);
    }

    if (r < KECCAKF_ROUNDS) {
        KECCAK_ROUND(
            a0,  a1,  a2,  a3,  a4,  a5,  a6,  a7,  a8,  a9,
            a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
            a20, a21, a22, a23, a24,
            e0,  e1,  e2,  e3,  e4,  e5,  e6,  e7,  e8,  e9,
            e10, e11, e12, e13, e14, e15, e16, e17, e18, e19,
            e20, e21, e22, e23, e24,
            keccakf_rndc[r]);
        st[0]  = e0;  st[1]  = e1;  st[2]  = e2;  st[3]  = e3;  st[4]  = e4;
        st[5]  = e5;  st[6]  = e6;  st[7]  = e7;  st[8]  = e8;  st[9]  = e9;
        st[10] = e10; st[11] = e11; st[12] = e12; st[13] = e13; st[14] = e14;
        st[15] = e15; st[16] = e16; st[17] = e17; st[18] = e18; st[19] = e19;
        st[20] = e20; st[21] = e21; st[22] = e22; st[23] = e23; st[24] = e24;
    } else {
        st[0]  = a0;  st[1]  = a1;  st[2]  = a2;  st[3]  = a3;  st[4]  = a4;
        st[5]  = a5;  st[6]  = a6;  st[7]  = a7;  st[8]  = a8;  st[9]  = a9;
        st[10] = a10; st[11] = a11; st[12] = a12; st[13] = a13; st[14] = a14;
        st[15] = a15; st[16] = a16; st[17] = a17; st[18] = a18; st[19] = a19;
        st[20] = a20; st[21] = a21; st[22] = a22; st[23] = a23; st[24] = a24;
    }

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    // endianess conversion. this is redundant on little-endian targets
    for (i = 0; i < 25; i++) {
        uint64_t t = st[i];
        v = (uint8_t *) &st[i];
        v[0] = t & 0xFF;
        v[1] = (t >> 8) & 0xFF;
        v[2] = (t >> 16) & 0xFF;
        v[3] = (t >> 24) & 0xFF;
        v[4] = (t >> 32) & 0xFF;
        v[5] = (t >> 40) & 0xFF;
        v[6] = (t >> 48) & 0xFF;
        v[7] = (t >> 56) & 0xFF;
    }
#endif
}

#undef KECCAK_ROUND

// Initialize the context for SHA3

int sha3_init(sha3_ctx_t *c, int mdlen)
{
    memset(c->st.q, 0, sizeof(c->st.q));
    c->mdlen = mdlen;
    c->rsiz = 200 - 2 * mdlen;
    c->pt = 0;

    return 1;
}

// update state with more data

int sha3_update(sha3_ctx_t *c, const void *data, size_t len)
{
    const uint8_t *src = (const uint8_t *) data;
    size_t j = (size_t) c->pt;
    size_t rsiz = (size_t) c->rsiz;

    if (j > 0) {
        size_t take = rsiz - j;
        if (len < take)
            take = len;
        for (size_t i = 0; i < take; i++)
            c->st.b[j + i] ^= src[i];
        src += take;
        len -= take;
        j += take;
        if (j == rsiz) {
            sha3_keccakf(c->st.q);
            j = 0;
        }
        if (len == 0) {
            c->pt = (int) j;
            return 1;
        }
    }

    size_t words = rsiz >> 3;
    size_t rem_bytes = rsiz & 7;
    while (len >= rsiz) {
        for (size_t w = 0; w < words; w++) {
            uint64_t v;
            memcpy(&v, src + (w << 3), sizeof(v));
            c->st.q[w] ^= v;
        }
        for (size_t b = words << 3; b < words * 8 + rem_bytes; b++)
            c->st.b[b] ^= src[b];
        sha3_keccakf(c->st.q);
        src += rsiz;
        len -= rsiz;
    }

    size_t tail_words = len >> 3;
    for (size_t w = 0; w < tail_words; w++) {
        uint64_t v;
        memcpy(&v, src + (w << 3), sizeof(v));
        c->st.q[w] ^= v;
    }
    j = tail_words << 3;
    for (; j < len; j++)
        c->st.b[j] ^= src[j];

    c->pt = (int) j;

    return 1;
}

// finalize and output a hash

int sha3_final(void *md, sha3_ctx_t *c)
{
    c->st.b[c->pt] ^= 0x06;
    c->st.b[c->rsiz - 1] ^= 0x80;
    sha3_keccakf(c->st.q);

    memcpy(md, c->st.b, (size_t) c->mdlen);

    return 1;
}

// compute a SHA-3 hash (md) of given byte length from "in"

void *sha3(const void *in, size_t inlen, void *md, int mdlen)
{
    sha3_ctx_t sha3;

    sha3_init(&sha3, mdlen);
    sha3_update(&sha3, in, inlen);
    sha3_final(md, &sha3);

    return md;
}

// SHAKE128 and SHAKE256 extensible-output functionality

void shake_xof(sha3_ctx_t *c)
{
    c->st.b[c->pt] ^= 0x1F;
    c->st.b[c->rsiz - 1] ^= 0x80;
    sha3_keccakf(c->st.q);
    c->pt = 0;
}

void shake_out(sha3_ctx_t *c, void *out, size_t len)
{
    uint8_t *dst = (uint8_t *) out;
    size_t j = (size_t) c->pt;
    size_t rsiz = (size_t) c->rsiz;

    while (len > 0) {
        if (j >= rsiz) {
            sha3_keccakf(c->st.q);
            j = 0;
        }
        size_t take = rsiz - j;
        if (len < take)
            take = len;
        memcpy(dst, c->st.b + j, take);
        dst += take;
        j += take;
        len -= take;
    }

    c->pt = (int) j;
}
