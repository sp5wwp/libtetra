/* SPDX-License-Identifier: GPL-3.0-or-later */

/*
 * tetra_demod: the residual-rotation loop keeps to +-pi/4 per symbol.
 *
 * pi/4-DQPSK looks the same when every differential symbol is turned a
 * quarter turn further, so a rotation loop that wandered off in noise can
 * settle a quarter turn per symbol (4500 Hz) beside the right state and give
 * wrong dibits from then on. The tool's own source is included, its main()
 * renamed, and fed with a signal of its own (no power jump, so no burst
 * start is acquired) with the loop started off in such a place.
 */

#define main tetra_demod_main
#include "../../tools/tetra_demod.c"
#undef main

#define FS 180000.0 /* 10 samples per symbol */
#define NSYM 6000

static uint32_t rng = 12345;

static unsigned rnd2(void)
{
    rng = rng * 1103515245u + 12345u;
    return (rng >> 16) & 3;
}

/*
 * NSYM random dibits as pi/4-DQPSK at FS with a carrier offset of hz,
 * through tetra_demod with its rotation loop started at rot0 Hz. Returns
 * the dibit errors over the last half, at the best alignment.
 */
static long run_case(double hz, double rot0, const char *name)
{
    static const double step[4] = { M_PI / 4, 3 * M_PI / 4, -M_PI / 4, -3 * M_PI / 4 };
    /* b1 b2: 00 +pi/4, 01 +3pi/4, 10 -pi/4, 11 -3pi/4 (emit(): B1 Im<0, B2 Re<0) */
    static uint8_t sent[NSYM], got[NSYM + 64];
    struct demod d;
    double ph = 0, sps = FS / SYMRATE;
    long n = (long)((NSYM + 2 * RRC_SPAN) * sps), ngot, best = -1;
    FILE *f = tmpfile();
    float complex *sym = malloc(sizeof(*sym) * NSYM);

    if (!f || !sym)
        exit(2);
    for (int k = 0; k < NSYM; k++) {
        sent[k] = (uint8_t)rnd2();
        ph += step[sent[k]];
        sym[k] = cexpf(I * (float)ph);
    }
    memset(&d, 0, sizeof(d));
    d.fs = FS;
    d.out = OUT_DIBIT;
    d.fo = f;
    demod_setup(&d, 0);
    d.rot = rot0 / SYMRATE * 2 * M_PI;
    for (long i = 0; i < n; i++) {
        /* RRC pulses at the symbol times, then the carrier offset */
        double t = i / sps - RRC_SPAN;
        float complex s = 0;

        for (long k = (long)ceil(t - RRC_SPAN); k <= (long)floor(t + RRC_SPAN); k++)
            if (k >= 0 && k < NSYM)
                s += sym[k] * (float)rrc(t - k);
        s *= cexpf(I * (float)(2 * M_PI * hz * i / FS));
        push(&d, s);
        if (d.buf_len >= 32768)
            run(&d, 0);
    }
    run(&d, 1);
    rewind(f);
    ngot = (long)fread(got, 1, sizeof(got), f);
    fclose(f);
    free(sym);
    free(d.buf);
    /* the received symbol j is the sent one j + a: without a burst start
     * the timing loop gains or loses some symbols while both loops settle
     * (up to about 30 here), only the dibits after that are compared */
    for (int a = -64; a <= 64; a++) {
        long err = 0;

        for (long j = NSYM / 2; j < NSYM - 16; j++) {
            long k = j + a;

            if (k < 0 || k >= NSYM || j >= ngot)
                err = NSYM;
            else
                err += got[j] != sent[k];
        }
        if (best < 0 || err < best)
            best = err;
    }
    printf("%-40s %5ld wrong of %d, rotation at the end %+.0f Hz, bursts %ld\n", name, best,
           NSYM / 2 - 16, d.rot / (2 * M_PI) * SYMRATE, d.nacq);
    return best;
}

int main(void)
{
    int bad = 0;

    /* no offset, the loop started 4000 Hz off: it must find 0, not -4500 */
    bad |= run_case(0, -4000, "offset 0, loop started at -4000 Hz") > 0;
    bad |= run_case(0, 4000, "offset 0, loop started at +4000 Hz") > 0;
    /* a real offset is still followed */
    bad |= run_case(1500, 0, "offset +1500 Hz, loop started at 0") > 0;
    bad |= run_case(-1500, 0, "offset -1500 Hz, loop started at 0") > 0;
    printf("%s\n", bad ? "FAILED" : "all cases right");
    return bad;
}
