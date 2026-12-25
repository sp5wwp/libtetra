/* SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef TETRA_TOOLS_WAV_H
#define TETRA_TOOLS_WAV_H

/*
 * The header of a WAV file with complex baseband samples: 16-bit PCM, two
 * channels (I, Q). Both the plain PCM format (tag 1) and
 * WAVE_FORMAT_EXTENSIBLE (tag 0xFFFE with the PCM subformat, as written by
 * many SDR programs) are taken. Header only, for the host tools and their
 * tests.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define WAV_TAG_PCM 0x0001
#define WAV_TAG_EXTENSIBLE 0xFFFE

enum wav_result {
    WAV_OK = 0,
    WAV_BAD = -1,    /* not a WAV file, or a damaged one */
    WAV_FORMAT = -2, /* a WAV file, but not 16-bit stereo PCM */
};

static inline uint32_t wav_le(const uint8_t *b, int n)
{
    uint32_t v = 0;

    for (int i = n - 1; i >= 0; i--)
        v = v << 8 | b[i];
    return v;
}

/*
 * Read the header up to the samples: f is left at the first sample of the
 * data chunk and *fs receives the sample rate.
 */
static inline enum wav_result wav_iq_header(FILE *f, double *fs)
{
    uint8_t h[12], ck[8];
    uint32_t tag = 0, ch = 0, bits = 0, rate = 0;
    int have_fmt = 0;

    if (fread(h, 1, 12, f) != 12 || memcmp(h, "RIFF", 4) || memcmp(h + 8, "WAVE", 4))
        return WAV_BAD;
    while (fread(ck, 1, 8, f) == 8) {
        uint32_t len = wav_le(ck + 4, 4);

        if (!memcmp(ck, "fmt ", 4)) {
            /* 16 bytes, 18 with cbSize, 40 for WAVE_FORMAT_EXTENSIBLE */
            uint8_t b[40];
            uint32_t n = len < sizeof(b) ? len : (uint32_t)sizeof(b);

            if (len < 16 || fread(b, 1, n, f) != n)
                return WAV_BAD;
            tag = wav_le(b, 2);
            ch = wav_le(b + 2, 2);
            rate = wav_le(b + 4, 4);
            bits = wav_le(b + 14, 2);
            if (tag == WAV_TAG_EXTENSIBLE) {
                /* cbSize 22, then valid bits, channel mask and the
                 * subformat GUID, whose first two bytes are the tag */
                if (n < 40 || wav_le(b + 16, 2) < 22)
                    return WAV_FORMAT;
                tag = wav_le(b + 24, 2);
            }
            have_fmt = 1;
            if (fseek(f, (long)(len - n + (len & 1)), SEEK_CUR))
                return WAV_BAD;
        } else if (!memcmp(ck, "data", 4)) {
            if (!have_fmt)
                return WAV_BAD;
            if (tag != WAV_TAG_PCM || ch != 2 || bits != 16)
                return WAV_FORMAT;
            *fs = rate;
            return WAV_OK;
        } else if (fseek(f, (long)(len + (len & 1)), SEEK_CUR)) {
            return WAV_BAD;
        }
    }
    return WAV_BAD;
}

#endif
