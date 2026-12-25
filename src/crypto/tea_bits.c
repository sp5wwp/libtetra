/* SPDX-License-Identifier: GPL-3.0-or-later */

/*
 * Bit-oriented use of the TEA keystream, and TB6 (EN 300 396-6 A.3.1), for
 * the receiver and for applications that transmit.
 */

#include <string.h>
#include <tetra/tetra_crypto.h>

#define KSS_MAX 432 /* a whole slot */

bool tetra_tb6(const uint8_t sck[TETRA_TEA_KEY_BYTES], uint16_t cn, uint32_t ssi,
               uint8_t eck[TETRA_TEA_KEY_BYTES])
{
    uint8_t mask[TETRA_TEA_KEY_BYTES] = { 0 };
    unsigned pos = 0;
    const uint32_t fields[] = { cn, ssi, cn, ssi, ssi & 0xffu };
    const uint8_t widths[] = { 12, 24, 12, 24, 8 };

    if (!sck || !eck || cn > 0x0fff || ssi > 0xffffff)
        return false;
    /* TB6 mask: CN:12 | SSI:24 | CN:12 | SSI:24 | the 8 low bits of SSI */
    for (unsigned f = 0; f < sizeof(widths) / sizeof(widths[0]); f++) {
        for (unsigned i = 0; i < widths[f]; i++, pos++) {
            if ((fields[f] >> (widths[f] - 1 - i)) & 1u)
                mask[pos >> 3] |= (uint8_t)(0x80u >> (pos & 7));
        }
    }
    for (unsigned i = 0; i < TETRA_TEA_KEY_BYTES; i++)
        eck[i] = sck[i] ^ mask[i];
    return true;
}

bool tetra_tea_xor_bits(enum tetra_tea_algorithm algorithm, uint32_t iv,
                        const uint8_t key[TETRA_TEA_KEY_BYTES], uint8_t *buf,
                        unsigned start, unsigned n, unsigned kss)
{
    uint8_t ks[(KSS_MAX + 7) / 8];

    if (!buf || kss + n > KSS_MAX)
        return false;
    if (!n)
        return true;
    if (!tetra_tea_generate(algorithm, iv, key, (kss + n + 7) / 8, ks))
        return false;
    for (unsigned i = 0; i < n; i++) {
        unsigned k = kss + i, p = start + i;
        if ((ks[k >> 3] >> (7 - (k & 7))) & 1u)
            buf[p >> 3] ^= (uint8_t)(0x80u >> (p & 7));
    }
    memset(ks, 0, sizeof(ks));
    return true;
}

bool tetra_tea_keystream_bits(enum tetra_tea_algorithm algorithm, uint32_t iv,
                              const uint8_t key[TETRA_TEA_KEY_BYTES], unsigned n,
                              uint8_t *bits)
{
    uint8_t ks[(KSS_MAX + 7) / 8];

    if (!bits || n > KSS_MAX)
        return false;
    if (!tetra_tea_generate(algorithm, iv, key, (n + 7) / 8, ks))
        return false;
    for (unsigned i = 0; i < n; i++)
        bits[i] = (uint8_t)((ks[i >> 3] >> (7 - (i & 7))) & 1u);
    memset(ks, 0, sizeof(ks));
    return true;
}
