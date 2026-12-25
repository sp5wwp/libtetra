/* SPDX-License-Identifier: GPL-3.0-or-later */

/*
 * DMO air interface encryption, receive side: EN 300 396-6 clauses 8 and 9
 * and annex A, classes DM-2-A and DM-2-B, TEA1 to TEA3.
 *
 * The keystream generator starts at every slot with the time variant
 * parameter (TVP, 29 bits) as its initialisation value, and the key is
 * ECK = TB6(SCK, carrier number, source SSI) (A.3.1). The keystream is
 * applied to the type-1 bits, before the channel coding, and only encrypted
 * bits use it (8.2, tables 8.1 and 8.2):
 *   DM-2-A: the DM-SDU of DMAC-SYNC and DMAC-DATA, from KSS(0)
 *   DM-2-B: the destination address, KSS(0..23), then the DM-SDU, KSS(24..)
 *   DMAC-FRAG and DMAC-END: all bits after the 4 header bits, from KSS(0)
 *   on the second half of a slot (STCH): KSS(216..)
 *   TCH/S: KSS(0..273), the second half alone KSS(216..352)
 *
 * The TVP is sent in every synchronisation burst. It goes up by 1 every
 * slot, but stays the same over the repetitions of DM-SETUP: after it, slot 1
 * of frame Y = (X + F) mod 18 + 1 has TVPS + 1 (X the frame, F the frame
 * countdown and TVPS the TVP of the DM-SETUP, 9.1.1.2). DM-CONNECT ACK and
 * DM-OCCUPIED carry the TVP of their own slot.
 *
 * Fill bits are not encrypted: they are removed before decryption, as in
 * TMO (the MAC adds them after the encryption of the DM-SDU).
 */

#include <string.h>
#include "dmo_int.h"

#if TETRA_ENABLE_CRYPTO
#include "crypto/taa1.h"

#define TVP_MASK 0x1fffffffu
#define KSS_MAX 432

void tetra_dmo_set_key_provider(struct tetra_dmo_rx *rx,
                                tetra_dmo_key_provider provider, void *user)
{
    rx->crypt.provider = provider;
    rx->crypt.user = user;
}

void tetra_dmo_set_carrier(struct tetra_dmo_rx *rx, uint16_t cn)
{
    rx->crypt.cn = (uint16_t)(cn % 4000);
    rx->crypt.have_cn = true;
}

/* ECK = TB6(SCK, CN, SSI) of the key number and KSG of a SYNC PDU */
static bool dmo_eck(struct tetra_dmo_rx *rx, unsigned key_no, unsigned ksg,
                    uint32_t ssi, enum tetra_tea_algorithm *alg,
                    uint8_t eck[TETRA_TEA_KEY_BYTES])
{
    uint8_t ck[TETRA_TEA_KEY_BYTES], cn[2], s[3];
    bool ok;

    if (!rx->crypt.provider || !rx->crypt.have_cn || ksg > 2 || key_no > 29)
        return false;
    *alg = ksg == 0 ? TETRA_TEA1 : ksg == 1 ? TETRA_TEA2 : TETRA_TEA3;
    ok = rx->crypt.provider(rx->crypt.user, key_no + 1, *alg, ck);
    if (ok) {
        cn[0] = (uint8_t)(rx->crypt.cn >> 8);
        cn[1] = (uint8_t)rx->crypt.cn;
        s[0] = (uint8_t)(ssi >> 16);
        s[1] = (uint8_t)(ssi >> 8);
        s[2] = (uint8_t)ssi;
        tb6(ck, cn, s, eck);
    }
    memset(ck, 0, sizeof(ck));
    return ok;
}

/* XOR KSS(off .. off + n - 1) of the slot into the bits start .. start + n - 1 */
static bool dmo_xor(enum tetra_tea_algorithm alg, const uint8_t eck[TETRA_TEA_KEY_BYTES],
                    uint32_t tvp, uint8_t *buf, unsigned start, unsigned n, unsigned off)
{
    uint8_t ks[(KSS_MAX + 7) / 8];

    if (off + n > KSS_MAX)
        return false;
    if (!tetra_tea_generate(alg, tvp & TVP_MASK, eck, (off + n + 7) / 8, ks))
        return false;
    for (unsigned i = 0; i < n; i++)
        if (bit_at(ks, off + i))
            buf[(start + i) >> 3] ^= (uint8_t)(0x80u >> ((start + i) & 7));
    memset(ks, 0, sizeof(ks));
    return true;
}

/*
 * Where the DM-SDU of a message starts: after the message type (5 bits) and
 * the elements of layer 2 (EN 300 396-3 clause 9.4). 0 if not known here.
 */
static unsigned sdu_start(const struct tetra_dmo_hdr *h, const uint8_t *buf,
                          unsigned msg, unsigned end)
{
    unsigned p = msg + 5;

    switch (h->msg_type) {
    case DM_SETUP:
    case DM_CONNECT_ACK:
    case DM_OCCUPIED:
        return p + 21 <= end ? p + 21 : 0;
    case DM_SDS_UDATA:
    case DM_SDS_DATA:
        return p + 8 <= end ? p + 8 : 0;
    case DM_RELEASE:
    case DM_INFO:
        return p;
    case DM_TX_CEASED: { /* as tx_ceased() in dmo_cc.c */
        struct bitrd b;
        br_init(&b, buf, p, end);
        br_skip(&b, 6 + 1);
        br_skip(&b, br_get(&b, 1) ? 1 + 8 : 1);
        br_skip(&b, 1);
        if (br_get(&b, 1))
            br_skip(&b, 12);
        br_skip(&b, 2);
        return b.err ? 0 : b.pos;
    }
    default:
        return 0;
    }
}

bool dmo_decipher(struct tetra_dmo_rx *rx, struct tetra_dmo_hdr *h, uint8_t *buf,
                  unsigned msg, unsigned end, unsigned kss, uint32_t tvp, uint32_t ssi)
{
    enum tetra_tea_algorithm alg;
    uint8_t eck[TETRA_TEA_KEY_BYTES];
    unsigned sdu = sdu_start(h, buf, msg, end), off = kss;
    bool ok = true;

    if (h->clear || (h->aie != 2 && h->aie != 3) || !sdu)
        return h->clear;
    if (!dmo_eck(rx, h->key_no, h->ksg, ssi, &alg, eck))
        return false;
    if (h->aie == 3 && h->dst_pos) { /* DM-2-B: the destination address too */
        struct bitrd b;
        ok = dmo_xor(alg, eck, tvp, buf, h->dst_pos, 24, off);
        br_init(&b, buf, h->dst_pos, h->dst_pos + 24);
        h->dst = br_get(&b, 24);
        off += 24;
    }
    if (ok && end > sdu)
        ok = dmo_xor(alg, eck, tvp, buf, sdu, end - sdu, off);
    memset(eck, 0, sizeof(eck));
    h->clear = ok;
    return ok;
}

/* a DM normal burst: the TVP of its slot */
bool dmo_decipher_slot(struct tetra_dmo_rx *rx, struct tetra_dmo_hdr *h, uint8_t *buf,
                       unsigned msg, unsigned end, unsigned kss, uint32_t ssi)
{
    uint32_t tvp;

    if (h->clear || !dmo_slot_tvp(rx, &tvp))
        return h->clear;
    return dmo_decipher(rx, h, buf, msg, end, kss, tvp, ssi);
}

bool dmo_decipher_frag(struct tetra_dmo_rx *rx, const struct tetra_dmo_hdr *h,
                       uint8_t *buf, unsigned start, unsigned end, unsigned kss)
{
    enum tetra_tea_algorithm alg;
    uint8_t eck[TETRA_TEA_KEY_BYTES];
    uint32_t tvp;
    bool ok;

    if (!dmo_slot_tvp(rx, &tvp) || !dmo_eck(rx, h->key_no, h->ksg, h->src, &alg, eck))
        return false;
    ok = end <= start || dmo_xor(alg, eck, tvp, buf, start, end - start, kss);
    memset(eck, 0, sizeof(eck));
    return ok;
}

bool dmo_slot_tvp(const struct tetra_dmo_rx *rx, uint32_t *tvp)
{
    if (!rx->crypt.tvp_valid)
        return false;
    *tvp = (rx->crypt.tvp + (rx->slots - rx->crypt.tvp_slot)) & TVP_MASK;
    return true;
}

void dmo_crypt_sync(struct tetra_dmo_rx *rx, const struct tetra_dmo_hdr *h)
{
    if (h->aie != 2 && h->aie != 3) {
        /* a call in clear: no TVP of an earlier transmission is used */
        if (h->msg_type == DM_SETUP || h->msg_type == DM_CONNECT_ACK ||
            h->msg_type == DM_OCCUPIED)
            rx->crypt.tvp_valid = false;
        return;
    }
    if (h->msg_type == DM_SETUP) {
        /* the repetitions keep TVPS: slot 1 of frame Y gets TVPS + 1 */
        unsigned x = rx->link_fn, y = (x + h->frame_countdown) % 18 + 1;
        unsigned frames = (y + 18 - x) % 18;
        rx->crypt.tvp = (h->tvp + 1) & TVP_MASK;
        rx->crypt.tvp_slot = rx->slots + frames * 4 + 1 - rx->t.tn;
    } else if (h->msg_type == DM_CONNECT_ACK || h->msg_type == DM_OCCUPIED ||
               h->msg_type == DM_SDS_UDATA || h->msg_type == DM_SDS_DATA) {
        /* the TVP of this slot: for the fragments that follow */
        rx->crypt.tvp = h->tvp;
        rx->crypt.tvp_slot = rx->slots;
    } else {
        return; /* other messages: the TVP of another sender */
    }
    rx->crypt.tvp_valid = true;
    rx->crypt.aie = h->aie;
    rx->crypt.ksg = h->ksg;
    rx->crypt.key_no = h->key_no;
    rx->crypt.ssi = h->src;
}

void dmo_crypt_end(struct tetra_dmo_rx *rx)
{
    rx->crypt.tvp_valid = false;
}

void dmo_crypt_stch(struct tetra_dmo_rx *rx, struct tetra_dmo_hdr *h)
{
    h->ksg = rx->crypt.ksg;
    h->key_no = rx->crypt.key_no;
}

const uint8_t *dmo_crypt_traffic(struct tetra_dmo_rx *rx)
{
    enum tetra_tea_algorithm alg;
    uint8_t eck[TETRA_TEA_KEY_BYTES], ks[(353 + 7) / 8];
    uint32_t tvp;
    bool ok;

    if (!rx->crypt.tvp_valid || !dmo_slot_tvp(rx, &tvp) ||
        !dmo_eck(rx, rx->crypt.key_no, rx->crypt.ksg, rx->crypt.ssi, &alg, eck))
        return NULL;
    ok = tetra_tea_generate(alg, tvp, eck, sizeof(ks), ks);
    memset(eck, 0, sizeof(eck));
    if (!ok)
        return NULL;
    for (unsigned i = 0; i < 353; i++)
        rx->crypt.ks[i] = (uint8_t)bit_at(ks, i);
    memset(ks, 0, sizeof(ks));
    return rx->crypt.ks;
}

#else /* without encryption: nothing is decrypted */

bool dmo_decipher(struct tetra_dmo_rx *rx, struct tetra_dmo_hdr *h, uint8_t *buf,
                  unsigned msg, unsigned end, unsigned kss, uint32_t tvp, uint32_t ssi)
{
    (void)rx; (void)buf; (void)msg; (void)end; (void)kss; (void)tvp; (void)ssi;
    return h->clear;
}

bool dmo_decipher_slot(struct tetra_dmo_rx *rx, struct tetra_dmo_hdr *h, uint8_t *buf,
                       unsigned msg, unsigned end, unsigned kss, uint32_t ssi)
{
    (void)rx; (void)buf; (void)msg; (void)end; (void)kss; (void)ssi;
    return h->clear;
}

bool dmo_decipher_frag(struct tetra_dmo_rx *rx, const struct tetra_dmo_hdr *h,
                       uint8_t *buf, unsigned start, unsigned end, unsigned kss)
{
    (void)rx; (void)h; (void)buf; (void)start; (void)end; (void)kss;
    return false;
}

void dmo_crypt_sync(struct tetra_dmo_rx *rx, const struct tetra_dmo_hdr *h)
{
    (void)rx; (void)h;
}

void dmo_crypt_end(struct tetra_dmo_rx *rx)
{
    (void)rx;
}

void dmo_crypt_stch(struct tetra_dmo_rx *rx, struct tetra_dmo_hdr *h)
{
    (void)rx; (void)h;
}

const uint8_t *dmo_crypt_traffic(struct tetra_dmo_rx *rx)
{
    (void)rx;
    return NULL;
}
#endif
