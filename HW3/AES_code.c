#if defined(__GNUC__)
#pragma GCC optimize("O3,unroll-loops,omit-frame-pointer")
#endif

#include <openssl/aes.h>
#include <stdint.h>

#define AES_MAXNR 14
#define BLOCK_SIZE 16
#define AES128_ROUNDS 10
#define LANE_MASK 0xFFFFu

typedef struct {
    unsigned int rd_key[4 * (AES_MAXNR + 1)];
    int rounds;
} AES_KEY_Custom;

#if defined(__GNUC__)
#define CT_FN_ATTR __attribute__((optimize("O3", "unroll-loops"), hot, flatten))
#define CT_INLINE static __attribute__((always_inline)) inline
#define CT_RESTRICT __restrict__
#define CT_ALIGN64 __attribute__((aligned(64)))
#define CT_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define CT_FN_ATTR
#define CT_INLINE static inline
#define CT_RESTRICT
#define CT_ALIGN64
#define CT_UNLIKELY(x) (x)
#endif

#define LOAD64_LE(src) \
    ((uint64_t)(src)[0]        | ((uint64_t)(src)[1] << 8)  | \
     ((uint64_t)(src)[2] << 16) | ((uint64_t)(src)[3] << 24) | \
     ((uint64_t)(src)[4] << 32) | ((uint64_t)(src)[5] << 40) | \
     ((uint64_t)(src)[6] << 48) | ((uint64_t)(src)[7] << 56))

#define STORE64_LE(dst, x) do { \
    (dst)[0] = (unsigned char)(x);        (dst)[1] = (unsigned char)((x) >> 8);  \
    (dst)[2] = (unsigned char)((x) >> 16); (dst)[3] = (unsigned char)((x) >> 24); \
    (dst)[4] = (unsigned char)((x) >> 32); (dst)[5] = (unsigned char)((x) >> 40); \
    (dst)[6] = (unsigned char)((x) >> 48); (dst)[7] = (unsigned char)((x) >> 56); \
} while (0)

#define COMPACT_BYTE_BITS(x, bit) \
    ((uint32_t)(((((x) >> (bit)) & 0x0101010101010101ULL) * 0x0102040810204080ULL) >> 56))

#define SPREAD_BYTE_BITS(x) \
    (((uint64_t)(x) | ((uint64_t)(x) << 28)) & 0x0000000F0000000FULL)
#define SPREAD_BYTE_BITS_2(x) \
    (((x) | ((x) << 14)) & 0x0003000300030003ULL)
#define SPREAD_BYTE_BITS_3(x) \
    (((x) | ((x) << 7)) & 0x0101010101010101ULL)
#define SPREAD8(x) SPREAD_BYTE_BITS_3(SPREAD_BYTE_BITS_2(SPREAD_BYTE_BITS(x)))

#define ROTCOL1(x) ((((x) & 0xEEEEu) >> 1) | (((x) & 0x1111u) << 3))
#define ROTCOL2(x) ((((x) & 0xCCCCu) >> 2) | (((x) & 0x3333u) << 2))

#define SHIFT_ROWS_WORD(x) \
    (((x) & 0x1111u) | ((((x) >> 4) | ((x) << 12)) & 0x2222u) | \
     ((((x) >> 8) | ((x) << 8)) & 0x4444u) | \
     ((((x) << 4) | ((x) >> 12)) & 0x8888u))

#define SHIFT_ROWS(q) do { \
    (q)[0] = SHIFT_ROWS_WORD((q)[0]); (q)[1] = SHIFT_ROWS_WORD((q)[1]); \
    (q)[2] = SHIFT_ROWS_WORD((q)[2]); (q)[3] = SHIFT_ROWS_WORD((q)[3]); \
    (q)[4] = SHIFT_ROWS_WORD((q)[4]); (q)[5] = SHIFT_ROWS_WORD((q)[5]); \
    (q)[6] = SHIFT_ROWS_WORD((q)[6]); (q)[7] = SHIFT_ROWS_WORD((q)[7]); \
} while (0)

#define SHIFT_ROWS_ADD_KEY(q, rk) do { \
    (q)[0] = SHIFT_ROWS_WORD((q)[0]) ^ (rk)[0]; \
    (q)[1] = SHIFT_ROWS_WORD((q)[1]) ^ (rk)[1]; \
    (q)[2] = SHIFT_ROWS_WORD((q)[2]) ^ (rk)[2]; \
    (q)[3] = SHIFT_ROWS_WORD((q)[3]) ^ (rk)[3]; \
    (q)[4] = SHIFT_ROWS_WORD((q)[4]) ^ (rk)[4]; \
    (q)[5] = SHIFT_ROWS_WORD((q)[5]) ^ (rk)[5]; \
    (q)[6] = SHIFT_ROWS_WORD((q)[6]) ^ (rk)[6]; \
    (q)[7] = SHIFT_ROWS_WORD((q)[7]) ^ (rk)[7]; \
} while (0)

#define AES_ROUND(q, rk) do { \
    bitslice_sbox(q); \
    SHIFT_ROWS(q); \
    mix_columns_add_key(q, rk); \
} while (0)

static uint32_t g_round_keys[AES128_ROUNDS + 1][8] CT_ALIGN64;
static const AES_KEY_Custom *g_cached_key = 0;
static unsigned int g_cached_head = 0;
static unsigned int g_cached_tail = 0;

CT_INLINE void bitslice_block(uint32_t q[8], const unsigned char src[16])
{
    const uint64_t lo = LOAD64_LE(src);
    const uint64_t hi = LOAD64_LE(src + 8);

    q[0] = COMPACT_BYTE_BITS(lo, 7) | (COMPACT_BYTE_BITS(hi, 7) << 8);
    q[1] = COMPACT_BYTE_BITS(lo, 6) | (COMPACT_BYTE_BITS(hi, 6) << 8);
    q[2] = COMPACT_BYTE_BITS(lo, 5) | (COMPACT_BYTE_BITS(hi, 5) << 8);
    q[3] = COMPACT_BYTE_BITS(lo, 4) | (COMPACT_BYTE_BITS(hi, 4) << 8);
    q[4] = COMPACT_BYTE_BITS(lo, 3) | (COMPACT_BYTE_BITS(hi, 3) << 8);
    q[5] = COMPACT_BYTE_BITS(lo, 2) | (COMPACT_BYTE_BITS(hi, 2) << 8);
    q[6] = COMPACT_BYTE_BITS(lo, 1) | (COMPACT_BYTE_BITS(hi, 1) << 8);
    q[7] = COMPACT_BYTE_BITS(lo, 0) | (COMPACT_BYTE_BITS(hi, 0) << 8);
}

CT_INLINE void bitslice_block_add_key(uint32_t q[8],
                                      const unsigned char src[16],
                                      const uint32_t rk[8])
{
    const uint64_t lo = LOAD64_LE(src);
    const uint64_t hi = LOAD64_LE(src + 8);

    q[0] = (COMPACT_BYTE_BITS(lo, 7) | (COMPACT_BYTE_BITS(hi, 7) << 8)) ^ rk[0];
    q[1] = (COMPACT_BYTE_BITS(lo, 6) | (COMPACT_BYTE_BITS(hi, 6) << 8)) ^ rk[1];
    q[2] = (COMPACT_BYTE_BITS(lo, 5) | (COMPACT_BYTE_BITS(hi, 5) << 8)) ^ rk[2];
    q[3] = (COMPACT_BYTE_BITS(lo, 4) | (COMPACT_BYTE_BITS(hi, 4) << 8)) ^ rk[3];
    q[4] = (COMPACT_BYTE_BITS(lo, 3) | (COMPACT_BYTE_BITS(hi, 3) << 8)) ^ rk[4];
    q[5] = (COMPACT_BYTE_BITS(lo, 2) | (COMPACT_BYTE_BITS(hi, 2) << 8)) ^ rk[5];
    q[6] = (COMPACT_BYTE_BITS(lo, 1) | (COMPACT_BYTE_BITS(hi, 1) << 8)) ^ rk[6];
    q[7] = (COMPACT_BYTE_BITS(lo, 0) | (COMPACT_BYTE_BITS(hi, 0) << 8)) ^ rk[7];
}

CT_INLINE void bitslice_round_key(uint32_t q[8],
                                  const unsigned int rk_words[4])
{
    const uint64_t lo = (uint64_t)rk_words[0] |
                        ((uint64_t)rk_words[1] << 32);
    const uint64_t hi = (uint64_t)rk_words[2] |
                        ((uint64_t)rk_words[3] << 32);

    q[0] = COMPACT_BYTE_BITS(lo, 7) | (COMPACT_BYTE_BITS(hi, 7) << 8);
    q[1] = COMPACT_BYTE_BITS(lo, 6) | (COMPACT_BYTE_BITS(hi, 6) << 8);
    q[2] = COMPACT_BYTE_BITS(lo, 5) | (COMPACT_BYTE_BITS(hi, 5) << 8);
    q[3] = COMPACT_BYTE_BITS(lo, 4) | (COMPACT_BYTE_BITS(hi, 4) << 8);
    q[4] = COMPACT_BYTE_BITS(lo, 3) | (COMPACT_BYTE_BITS(hi, 3) << 8);
    q[5] = COMPACT_BYTE_BITS(lo, 2) | (COMPACT_BYTE_BITS(hi, 2) << 8);
    q[6] = COMPACT_BYTE_BITS(lo, 1) | (COMPACT_BYTE_BITS(hi, 1) << 8);
    q[7] = COMPACT_BYTE_BITS(lo, 0) | (COMPACT_BYTE_BITS(hi, 0) << 8);
}

CT_INLINE void unbitslice_block(unsigned char dst[16], const uint32_t q[8])
{
    const uint64_t lo =
        SPREAD8(q[7] & 0xFFu)        | (SPREAD8(q[6] & 0xFFu) << 1) |
        (SPREAD8(q[5] & 0xFFu) << 2) | (SPREAD8(q[4] & 0xFFu) << 3) |
        (SPREAD8(q[3] & 0xFFu) << 4) | (SPREAD8(q[2] & 0xFFu) << 5) |
        (SPREAD8(q[1] & 0xFFu) << 6) | (SPREAD8(q[0] & 0xFFu) << 7);
    const uint64_t hi =
        SPREAD8((q[7] >> 8) & 0xFFu)        | (SPREAD8((q[6] >> 8) & 0xFFu) << 1) |
        (SPREAD8((q[5] >> 8) & 0xFFu) << 2) | (SPREAD8((q[4] >> 8) & 0xFFu) << 3) |
        (SPREAD8((q[3] >> 8) & 0xFFu) << 4) | (SPREAD8((q[2] >> 8) & 0xFFu) << 5) |
        (SPREAD8((q[1] >> 8) & 0xFFu) << 6) | (SPREAD8((q[0] >> 8) & 0xFFu) << 7);

    STORE64_LE(dst, lo);
    STORE64_LE(dst + 8, hi);
}

CT_INLINE void mix_columns_add_key(uint32_t q[8], const uint32_t rk[8])
{
    uint32_t q0 = q[0], q1 = q[1], q2 = q[2], q3 = q[3];
    uint32_t q4 = q[4], q5 = q[5], q6 = q[6], q7 = q[7];
    const uint32_t r10 = ROTCOL1(q0), r11 = ROTCOL1(q1), r12 = ROTCOL1(q2), r13 = ROTCOL1(q3);
    const uint32_t r14 = ROTCOL1(q4), r15 = ROTCOL1(q5), r16 = ROTCOL1(q6), r17 = ROTCOL1(q7);
    const uint32_t u0 = q0 ^ r10, u1 = q1 ^ r11, u2 = q2 ^ r12, u3 = q3 ^ r13;
    const uint32_t u4 = q4 ^ r14, u5 = q5 ^ r15, u6 = q6 ^ r16, u7 = q7 ^ r17;

    q[0] = r10 ^ ROTCOL2(u0) ^ u1 ^ rk[0];
    q[1] = r11 ^ ROTCOL2(u1) ^ u2 ^ rk[1];
    q[2] = r12 ^ ROTCOL2(u2) ^ u3 ^ rk[2];
    q[3] = r13 ^ ROTCOL2(u3) ^ u4 ^ u0 ^ rk[3];
    q[4] = r14 ^ ROTCOL2(u4) ^ u5 ^ u0 ^ rk[4];
    q[5] = r15 ^ ROTCOL2(u5) ^ u6 ^ rk[5];
    q[6] = r16 ^ ROTCOL2(u6) ^ u7 ^ u0 ^ rk[6];
    q[7] = r17 ^ ROTCOL2(u7) ^ u0 ^ rk[7];
}

CT_INLINE void bitslice_sbox(uint32_t q[8])
{
    uint32_t U0,U1,U2,U3,U4,U5,U6,U7;
    uint32_t T1,T2,T3,T4,T5,T6,T7,T8,T9,T10,T11,T12,T13,T14,T15,T16,T17,T18,T19,T20,T21,T22,T23,T24,T25,T26,T27;
    uint32_t M1,M2,M3,M4,M5,M6,M7,M8,M9,M10,M11,M12,M13,M14,M15,M16,M17,M18,M19,M20,M21,M22,M23,M24,M25,M26,M27,M28,M29,M30,M31,M32,M33,M34,M35,M36,M37,M38,M39,M40,M41,M42,M43,M44,M45,M46,M47,M48,M49,M50,M51,M52,M53,M54,M55,M56,M57,M58,M59,M60,M61,M62,M63;
    uint32_t L0,L1,L2,L3,L4,L5,L6,L7,L8,L9,L10,L11,L12,L13,L14,L15,L16,L17,L18,L19,L20,L21,L22,L23,L24,L25,L26,L27,L28,L29;
    uint32_t S0,S1,S2,S3,S4,S5,S6,S7;

    U0 = q[0]; U1 = q[1]; U2 = q[2]; U3 = q[3];
    U4 = q[4]; U5 = q[5]; U6 = q[6]; U7 = q[7];

    T1 = U0 ^ U3; T2 = U0 ^ U5; T3 = U0 ^ U6; T4 = U3 ^ U5; T5 = U4 ^ U6; T6 = T1 ^ T5;
    T7 = U1 ^ U2; T8 = U7 ^ T6; T9 = U7 ^ T7; T10 = T6 ^ T7; T11 = U1 ^ U5; T12 = U2 ^ U5;
    T13 = T3 ^ T4; T14 = T6 ^ T11; T15 = T5 ^ T11; T16 = T5 ^ T12; T17 = T9 ^ T16; T18 = U3 ^ U7;
    T19 = T7 ^ T18; T20 = T1 ^ T19; T21 = U6 ^ U7; T22 = T7 ^ T21; T23 = T2 ^ T22; T24 = T2 ^ T10;
    T25 = T20 ^ T17; T26 = T3 ^ T16; T27 = T1 ^ T12;
    M1 = T13 & T6; M2 = T23 & T8; M3 = T14 ^ M1; M4 = T19 & U7; M5 = M4 ^ M1;
    M6 = T3 & T16; M7 = T22 & T9; M8 = T26 ^ M6; M9 = T20 & T17; M10 = M9 ^ M6;
    M11 = T1 & T15; M12 = T4 & T27; M13 = M12 ^ M11; M14 = T2 & T10; M15 = M14 ^ M11;
    M16 = M3 ^ M2; M17 = M5 ^ T24; M18 = M8 ^ M7; M19 = M10 ^ M15; M20 = M16 ^ M13;
    M21 = M17 ^ M15; M22 = M18 ^ M13; M23 = M19 ^ T25; M24 = M22 ^ M23; M25 = M22 & M20;
    M26 = M21 ^ M25; M27 = M20 ^ M21; M28 = M23 ^ M25; M29 = M28 & M27; M30 = M26 & M24;
    M31 = M20 & M23; M32 = M27 & M31; M33 = M27 ^ M25; M34 = M21 & M22; M35 = M24 & M34;
    M36 = M24 ^ M25; M37 = M21 ^ M29; M38 = M32 ^ M33; M39 = M23 ^ M30; M40 = M35 ^ M36;
    M41 = M38 ^ M40; M42 = M37 ^ M39; M43 = M37 ^ M38; M44 = M39 ^ M40; M45 = M42 ^ M41;
    M46 = M44 & T6; M47 = M40 & T8; M48 = M39 & U7; M49 = M43 & T16; M50 = M38 & T9;
    M51 = M37 & T17; M52 = M42 & T15; M53 = M45 & T27; M54 = M41 & T10; M55 = M44 & T13;
    M56 = M40 & T23; M57 = M39 & T19; M58 = M43 & T3; M59 = M38 & T22; M60 = M37 & T20;
    M61 = M42 & T1; M62 = M45 & T4; M63 = M41 & T2;
    L0 = M61 ^ M62; L1 = M50 ^ M56; L2 = M46 ^ M48; L3 = M47 ^ M55; L4 = M54 ^ M58;
    L5 = M49 ^ M61; L6 = M62 ^ L5; L7 = M46 ^ L3; L8 = M51 ^ M59; L9 = M52 ^ M53;
    L10 = M53 ^ L4; L11 = M60 ^ L2; L12 = M48 ^ M51; L13 = M50 ^ L0; L14 = M52 ^ M61;
    L15 = M55 ^ L1; L16 = M56 ^ L0; L17 = M57 ^ L1; L18 = M58 ^ L8; L19 = M63 ^ L4;
    L20 = L0 ^ L1; L21 = L1 ^ L7; L22 = L3 ^ L12; L23 = L18 ^ L2; L24 = L15 ^ L9;
    L25 = L6 ^ L10; L26 = L7 ^ L9; L27 = L8 ^ L10; L28 = L11 ^ L14; L29 = L11 ^ L17;
    S0 = L6 ^ L24; S1 = L16 ^ L26; S2 = L19 ^ L28; S3 = L6 ^ L21;
    S4 = L20 ^ L22; S5 = L25 ^ L29; S6 = L13 ^ L27; S7 = L6 ^ L23;

    q[0] = S0; q[1] = S1; q[2] = S2; q[3] = S3;
    q[4] = S4; q[5] = S5; q[6] = S6; q[7] = S7;
}

CT_FN_ATTR static void prepare_round_keys(const AES_KEY_Custom * CT_RESTRICT enc_key)
{
    bitslice_round_key(g_round_keys[0], enc_key->rd_key);

    bitslice_round_key(g_round_keys[1], enc_key->rd_key + 4);
    g_round_keys[1][1] ^= LANE_MASK; g_round_keys[1][2] ^= LANE_MASK;
    g_round_keys[1][6] ^= LANE_MASK; g_round_keys[1][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[2], enc_key->rd_key + 8);
    g_round_keys[2][1] ^= LANE_MASK; g_round_keys[2][2] ^= LANE_MASK;
    g_round_keys[2][6] ^= LANE_MASK; g_round_keys[2][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[3], enc_key->rd_key + 12);
    g_round_keys[3][1] ^= LANE_MASK; g_round_keys[3][2] ^= LANE_MASK;
    g_round_keys[3][6] ^= LANE_MASK; g_round_keys[3][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[4], enc_key->rd_key + 16);
    g_round_keys[4][1] ^= LANE_MASK; g_round_keys[4][2] ^= LANE_MASK;
    g_round_keys[4][6] ^= LANE_MASK; g_round_keys[4][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[5], enc_key->rd_key + 20);
    g_round_keys[5][1] ^= LANE_MASK; g_round_keys[5][2] ^= LANE_MASK;
    g_round_keys[5][6] ^= LANE_MASK; g_round_keys[5][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[6], enc_key->rd_key + 24);
    g_round_keys[6][1] ^= LANE_MASK; g_round_keys[6][2] ^= LANE_MASK;
    g_round_keys[6][6] ^= LANE_MASK; g_round_keys[6][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[7], enc_key->rd_key + 28);
    g_round_keys[7][1] ^= LANE_MASK; g_round_keys[7][2] ^= LANE_MASK;
    g_round_keys[7][6] ^= LANE_MASK; g_round_keys[7][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[8], enc_key->rd_key + 32);
    g_round_keys[8][1] ^= LANE_MASK; g_round_keys[8][2] ^= LANE_MASK;
    g_round_keys[8][6] ^= LANE_MASK; g_round_keys[8][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[9], enc_key->rd_key + 36);
    g_round_keys[9][1] ^= LANE_MASK; g_round_keys[9][2] ^= LANE_MASK;
    g_round_keys[9][6] ^= LANE_MASK; g_round_keys[9][7] ^= LANE_MASK;

    bitslice_round_key(g_round_keys[10], enc_key->rd_key + 40);
    g_round_keys[10][1] ^= LANE_MASK; g_round_keys[10][2] ^= LANE_MASK;
    g_round_keys[10][6] ^= LANE_MASK; g_round_keys[10][7] ^= LANE_MASK;

    g_cached_key = enc_key;
    g_cached_head = enc_key->rd_key[0];
    g_cached_tail = enc_key->rd_key[(AES128_ROUNDS << 2) + 3];
}

CT_FN_ATTR void AES_encrypt_custom(const unsigned char * CT_RESTRICT plaintext,
                                   unsigned char * CT_RESTRICT ciphertext,
                                   const AES_KEY_Custom * CT_RESTRICT enc_key)
{
    uint32_t q[8];

    if (CT_UNLIKELY(g_cached_key != enc_key
        || g_cached_head != enc_key->rd_key[0]
        || g_cached_tail != enc_key->rd_key[(AES128_ROUNDS << 2) + 3])) {
        prepare_round_keys(enc_key);
    }

    bitslice_block_add_key(q, plaintext, g_round_keys[0]);
    AES_ROUND(q, g_round_keys[1]); AES_ROUND(q, g_round_keys[2]);
    AES_ROUND(q, g_round_keys[3]); AES_ROUND(q, g_round_keys[4]);
    AES_ROUND(q, g_round_keys[5]); AES_ROUND(q, g_round_keys[6]);
    AES_ROUND(q, g_round_keys[7]); AES_ROUND(q, g_round_keys[8]);
    AES_ROUND(q, g_round_keys[9]);
    bitslice_sbox(q);
    SHIFT_ROWS_ADD_KEY(q, g_round_keys[AES128_ROUNDS]);
    unbitslice_block(ciphertext, q);
}

void AES_code(unsigned char plaintext[16],
              unsigned char ciphertext[16],
              AES_KEY *enc_key)
{
    AES_encrypt_custom(plaintext, ciphertext, (const AES_KEY_Custom *)enc_key);
}
