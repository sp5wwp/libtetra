/* SPDX-License-Identifier: GPL-3.0-or-later */

#include <catch2/catch_test_macros.hpp>
#include <cstring>
#include <string>
#include <vector>

#include <tetra/tetra.h>
#include <tetra/tetra_coding.h>
#include <tetra/tetra_tx.h>
#include "../../tools/dmo_scenario.h"

namespace
{

struct traffic_rec {
    uint8_t fn;
    enum tetra_half half[2];
    std::vector<uint8_t> bits;
    std::vector<uint8_t> ks; /* the cipher keystream, empty without */
};

struct capture {
    struct tetra_dmo_rx rx;
    std::vector<struct tetra_call> calls;
    std::vector<struct tetra_sds> sds;
    std::vector<std::string> texts;
    std::vector<traffic_rec> traffic;
    std::vector<enum tetra_dmo_chan_state> chan;
    std::vector<struct tetra_channel> chan_ev;
    std::vector<struct tetra_presence> presence;
    std::vector<struct tetra_time> presence_time;
    unsigned locks = 0;
    unsigned shift = 0; /* extra noise bits injected once */
    bool shifted = false;
};

void on_event(void *user, const struct tetra_event *ev)
{
    capture *c = static_cast<capture *>(user);

    switch (ev->type) {
    case TETRA_EV_SYNC:
        if (ev->u.sync.locked)
            c->locks++;
        break;
    case TETRA_EV_CALL:
        c->calls.push_back(ev->u.call);
        break;
    case TETRA_EV_CHANNEL:
        c->chan.push_back(ev->u.channel.state);
        c->chan_ev.push_back(ev->u.channel);
        break;
    case TETRA_EV_PRESENCE:
        c->presence.push_back(ev->u.presence);
        c->presence_time.push_back(ev->time);
        break;
    case TETRA_EV_SDS: {
        struct tetra_sds_text t;
        char buf[256];

        c->sds.push_back(ev->u.sds);
        if (tetra_sds_parse_text(&ev->u.sds, &t) == 0 &&
            tetra_sds_text_utf8(&t, buf, sizeof(buf)) >= 0)
            c->texts.push_back(buf);
        break;
    }
    case TETRA_EV_TRAFFIC: {
        traffic_rec r;

        r.fn = ev->time.fn;
        r.half[0] = ev->u.traffic.half[0];
        r.half[1] = ev->u.traffic.half[1];
        for (unsigned i = 0; i < TETRA_TCH_BITS; i++)
            r.bits.push_back(ev->u.traffic.bits[i] > 0);
        if (ev->u.traffic.cipher_keystream)
            r.ks.assign(ev->u.traffic.cipher_keystream, ev->u.traffic.cipher_keystream + 353);
        c->traffic.push_back(r);
        break;
    }
    default:
        break;
    }
}

void on_slot(void *user, const uint8_t bits[510], bool active)
{
    capture *c = static_cast<capture *>(user);

    (void)active;
    tetra_dmo_push_bits(&c->rx, bits, 510);
    /* Optionally shift the timing once, after the call. */
    if (c->shift && !c->shifted && c->chan.size() >= 4) {
        std::vector<uint8_t> noise(c->shift, 1);

        tetra_dmo_push_bits(&c->rx, noise.data(), noise.size());
        c->shifted = true;
    }
}

unsigned run(capture &c, const struct tetra_rx_config &cfg)
{
    struct dmo_scn s;
    struct tetra_rx_config k = cfg;

    k.cb = on_event;
    k.user = &c;
    tetra_dmo_init(&c.rx, &k);
    scn_init(&s, on_slot, &c, 0x1234567);
    return scn_run_reference(&s);
}

struct tetra_rx_config promisc()
{
    struct tetra_rx_config cfg;

    std::memset(&cfg, 0, sizeof(cfg));
    cfg.promiscuous = true;
    return cfg;
}

} // namespace

/* What the reference scenario must give, however it was relayed. */
void check_reference(const capture &c, unsigned sent)
{
    REQUIRE(c.locks == 1);

    /* call control */
    REQUIRE(c.calls.size() == 4);
    REQUIRE(c.calls[0].what == TETRA_CALL_SETUP);
    REQUIRE(c.calls[0].dst_ssi == 1001);
    REQUIRE(c.calls[0].src_ssi == 2002);
    REQUIRE(c.calls[0].group);
    REQUIRE_FALSE(c.calls[0].encrypted);
    REQUIRE(c.calls[0].priority == 1);
    REQUIRE(c.calls[1].what == TETRA_CALL_INFO);
    REQUIRE(c.calls[1].src_ssi == SCN_TPNI_SSI);
    REQUIRE(c.calls[2].what == TETRA_CALL_TX_CEASED);
    REQUIRE(c.calls[2].cause == 1);
    REQUIRE(c.calls[3].what == TETRA_CALL_RELEASE);

    /* channel states */
    REQUIRE(c.chan.size() == 4);
    REQUIRE(c.chan[0] == TETRA_DMO_OCCUPIED);
    REQUIRE(c.chan[1] == TETRA_DMO_RESERVED);
    REQUIRE(c.chan[2] == TETRA_DMO_FREE);
    REQUIRE(c.chan[3] == TETRA_DMO_SDS_OCCUPIED);

    /* traffic: every slot once, content intact */
    REQUIRE(c.traffic.size() == sent);
    unsigned stolen = 0;

    for (auto &t : c.traffic) {
        uint8_t ref[432];

        scn_tch_pattern(ref, t.fn);
        if (t.half[0] == TETRA_HALF_TCH) {
            REQUIRE(std::memcmp(t.bits.data(), ref, 432) == 0);
        } else {
            /* half-slot frame in block 2 */
            stolen++;
            REQUIRE(t.half[0] == TETRA_HALF_STOLEN_C);
            REQUIRE(std::memcmp(t.bits.data() + 216, ref + 216, 216) == 0);
        }
    }
    REQUIRE(stolen == 1);

    /* short data: status, then fragmented text with FCS */
    REQUIRE(c.sds.size() == 2);
    REQUIRE(c.sds[0].type == TETRA_SDS_STATUS);
    REQUIRE(c.sds[0].status == SCN_STATUS);
    REQUIRE(c.sds[0].src_ssi == 3003);
    REQUIRE(c.sds[0].dst_ssi == 2002);
    REQUIRE(c.sds[1].type == TETRA_SDS_UDD4);
    REQUIRE(c.sds[1].complete);
    REQUIRE(c.sds[1].has_fcs);
    REQUIRE(c.sds[1].fcs_ok);
    REQUIRE(c.texts.size() == 1);
    REQUIRE(c.texts[0] == SCN_TEXT);
}

struct slot_rec {
    std::vector<uint8_t> bits;
    bool active;
};

void rec_slot(void *user, const uint8_t bits[510], bool active)
{
    auto *v = static_cast<std::vector<slot_rec> *>(user);

    v->push_back({ std::vector<uint8_t>(bits, bits + 510), active });
}

/* The reference scenario as sent by one transmitter, slot by slot. */
unsigned record(std::vector<slot_rec> &out, uint8_t comm, bool slave,
                bool pseudo)
{
    struct dmo_scn s;

    scn_init(&s, rec_slot, &out, 0x1234567);
    s.comm = comm;
    s.slave_link = slave;
    s.relay = 0x2a5;
    s.pseudo = pseudo;
    return scn_run_reference(&s);
}

/*
 * Through a type 1 repeater: the master's transmissions, and the repeater's
 * copies on the slave link three slots later. drop(t) removes the copy that
 * is sent in slot t, to model fading on either link.
 */
template <typename F>
unsigned run_repeater(capture &c, bool master, bool slave, F drop)
{
    std::vector<slot_rec> m, r;
    struct tetra_rx_config k = promisc();
    unsigned sent = record(m, 1, false, false);

    record(r, 1, true, false);
    k.cb = on_event;
    k.user = &c;
    tetra_dmo_init(&c.rx, &k);
    for (size_t t = 0; t < m.size() + 3; t++) {
        const slot_rec *in = nullptr;

        if (master && t < m.size() && m[t].active && !drop(t))
            in = &m[t];
        else if (slave && t >= 3 && t - 3 < r.size() && r[t - 3].active &&
                 !drop(t))
            in = &r[t - 3];
        if (in) {
            tetra_dmo_push_bits(&c.rx, in->bits.data(), 510);
        } else {
            /* nothing sent: noise */
            std::vector<uint8_t> noise(510);
            uint32_t x = 0x9e3779b9u ^ (uint32_t)(t * 2654435761u);

            for (unsigned i = 0; i < 510; i++) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                noise[i] = x & 1;
            }
            tetra_dmo_push_bits(&c.rx, noise.data(), 510);
        }
    }
    return sent;
}

TEST_CASE("DMO receiver decodes the reference scenario", "[dmo]")
{
    static capture c;
    unsigned sent = run(c, promisc());

    check_reference(c, sent);
    for (auto &ch : c.chan_ev)
        REQUIRE(ch.comm == TETRA_DMO_DIRECT);
}

TEST_CASE("DMO receiver through a type 1A repeater", "[dmo]")
{
    static capture c;
    unsigned sent = run_repeater(c, true, true, [](size_t) { return false; });

    /* each traffic slot heard twice, reported once */
    check_reference(c, sent);
    for (auto &ch : c.chan_ev) {
        REQUIRE(ch.comm == TETRA_DMO_REP);
        REQUIRE(ch.relay_addr == 0x2a5);
    }
    REQUIRE(c.calls[0].comm == TETRA_DMO_REP);
    REQUIRE(c.calls[0].relay_addr == 0x2a5);
}

TEST_CASE("DMO receiver through a type 1B repeater (slave link only)", "[dmo]")
{
    static capture c;
    unsigned sent = run_repeater(c, false, true, [](size_t) { return false; });

    check_reference(c, sent);
}

TEST_CASE("DMO receiver takes the copy that survived", "[dmo]")
{
    static capture c;
    /* lose every other copy of a slot 1 / slot 4 pair, alternating links */
    unsigned sent = run_repeater(c, true, true, [](size_t t) {
        size_t frame = t / 4, tn = t % 4;

        return (tn == 0 && frame % 2 == 0) || (tn == 3 && frame % 2 == 1);
    });

    REQUIRE(c.traffic.size() == sent);
    for (auto &t : c.traffic) {
        uint8_t ref[432];

        scn_tch_pattern(ref, t.fn);
        REQUIRE(std::memcmp(t.bits.data() + 216, ref + 216, 216) == 0);
    }
    REQUIRE(c.calls.size() == 4);
    REQUIRE(c.calls[3].what == TETRA_CALL_RELEASE);
    REQUIRE(c.sds.size() >= 1);
    REQUIRE(c.sds[0].status == SCN_STATUS);
    /* the fragments, taken from whichever link brought each */
    REQUIRE(c.texts.size() == 1);
    REQUIRE(c.texts[0] == SCN_TEXT);
}

TEST_CASE("DMO receiver through a gateway without MNI", "[dmo]")
{
    static capture c;
    std::vector<slot_rec> g;
    struct tetra_rx_config k = promisc();
    unsigned sent = record(g, 2, false, true);

    k.cb = on_event;
    k.user = &c;
    tetra_dmo_init(&c.rx, &k);
    for (auto &sl : g)
        tetra_dmo_push_bits(&c.rx, sl.bits.data(), 510);
    check_reference(c, sent);
    REQUIRE(c.calls[0].comm == TETRA_DMO_GATE);
    REQUIRE(c.calls[0].relay_addr == 0x2a5);
    REQUIRE(c.calls[0].mni == 0);
}

TEST_CASE("DMO receiver reports and locks on a presence signal", "[dmo]")
{
    static capture c;
    struct dmo_scn s;
    struct tetra_rx_config k = promisc();
    std::vector<slot_rec> v;

    scn_init(&s, rec_slot, &v, 99);
    s.comm = 1;
    s.slave_link = true;
    s.relay = 0x155;
    for (unsigned i = 0; i < 9; i++)
        scn_idle(&s);
    /* slave link slot 3 of frame 5: the master link's slot 2 of frame 6 */
    scn_goto(&s, 5, 3);
    scn_dpres(&s, 0, true, 0);
    for (unsigned i = 0; i < 80; i++)
        scn_idle(&s);
    scn_goto(&s, 5, 3);
    scn_dpres(&s, 0, true, 0);
    for (unsigned i = 0; i < 8; i++)
        scn_idle(&s);

    k.cb = on_event;
    k.user = &c;
    tetra_dmo_init(&c.rx, &k);
    for (auto &sl : v)
        tetra_dmo_push_bits(&c.rx, sl.bits.data(), 510);
    REQUIRE(c.locks == 1);
    REQUIRE(c.presence.size() == 2);
    for (size_t i = 0; i < c.presence.size(); i++) {
        const auto &p = c.presence[i];

        REQUIRE(p.comm == TETRA_DMO_REP);
        REQUIRE(p.relay_addr == 0x155);
        REQUIRE(p.mni == ((262u << 14) | 1));
        REQUIRE(p.state == TETRA_DMO_FREE);
        REQUIRE_FALSE(p.master_link);
        REQUIRE(p.two_frequency);
        REQUIRE(p.uplink_spacing == 21);
        REQUIRE(c.presence_time[i].fn == 6);
        REQUIRE(c.presence_time[i].tn == 2);
    }
}

TEST_CASE("DMO receiver follows a timing change", "[dmo]")
{
    static capture c;

    c.shift = 101; /* odd number of bits: also breaks dibit alignment */
    run(c, promisc());
    REQUIRE(c.shifted);
    REQUIRE(c.locks >= 1);
    REQUIRE(c.sds.size() == 2);
    REQUIRE(c.texts.size() == 1);
    REQUIRE(c.texts[0] == SCN_TEXT);
}

TEST_CASE("DMO receiver filters by address when not promiscuous", "[dmo]")
{
    static capture a, b;
    const uint32_t groups[1] = { 1001 };
    struct tetra_rx_config cfg;

    std::memset(&cfg, 0, sizeof(cfg));
    cfg.issi = 9999;
    cfg.groups = groups;
    cfg.ngroups = 1;
    run(a, cfg);
    REQUIRE(a.calls.size() == 4); /* member of group 1001 */
    REQUIRE_FALSE(a.traffic.empty());
    REQUIRE(a.sds.empty()); /* SDS is for 2002 */

    cfg.ngroups = 0;
    cfg.issi = 2002;
    run(b, cfg);
    REQUIRE(b.calls.empty());
    REQUIRE(b.traffic.empty());
    REQUIRE(b.sds.size() == 2);
}

namespace
{

void count_locks(void *user, const struct tetra_event *ev)
{
    if (ev->type == TETRA_EV_SYNC && ev->u.sync.locked)
        ++*static_cast<unsigned *>(user);
}

} // namespace

TEST_CASE("DMO and TMO receivers leave each other's signal alone", "[dmo]")
{
    static struct tetra_tmo_rx tmo;
    static struct tetra_dmo_rx dmo;
    struct tetra_rx_config k = promisc();
    unsigned locks = 0;
    std::vector<slot_rec> v;

    k.cb = count_locks;
    k.user = &locks;
    tetra_tmo_init(&tmo, &k);
    record(v, 0, false, false);
    for (auto &sl : v)
        tetra_tmo_push_bits(&tmo, sl.bits.data(), 510);
    REQUIRE(locks == 0);
    REQUIRE(tetra_tmo_crc_ok(&tmo) == 0);

    /* TMO sync burst: system code 1 */
    uint8_t t1[60] = { 0, 0, 0, 1 }, sb[120], bb[30] = {}, b2[216] = {};
    uint8_t slot[510];

    tetra_encode_sch(TETRA_SCH_S, t1, tetra_scramb_init(0), sb);
    tetra_tmo_build_sb(slot, sb, bb, b2);
    tetra_dmo_init(&dmo, &k);
    for (unsigned i = 0; i < 20; i++)
        tetra_dmo_push_bits(&dmo, slot, 510);
    REQUIRE(locks == 0);
    /* the same with a DMO system code is taken */
    t1[0] = 1;
    tetra_encode_sch(TETRA_SCH_S, t1, tetra_scramb_init(0), sb);
    tetra_tmo_build_sb(slot, sb, bb, b2);
    for (unsigned i = 0; i < 20; i++)
        tetra_dmo_push_bits(&dmo, slot, 510);
    REQUIRE(locks == 1);
}

TEST_CASE("DMO receiver does not hold its lock on a TMO downlink", "[dmo]")
{
    static struct tetra_dmo_rx dmo;
    struct tetra_rx_config k = promisc();
    std::vector<slot_rec> v;
    uint8_t blk[216], bb[30] = {}, slot[510];

    tetra_dmo_init(&dmo, &k);
    record(v, 0, false, false);
    for (auto &sl : v)
        tetra_dmo_push_bits(&dmo, sl.bits.data(), 510);
    REQUIRE(tetra_dmo_locked(&dmo));
    /*
     * Normal and sync downlink bursts, where their training sequences fall
     * on those of DM synchronisation bursts
     */
    tetra_dmo_push_bits(&dmo, v[0].bits.data(), 34);
    for (unsigned i = 0; i < 400; i++) {
        uint8_t t1[60] = { 0, 0, 0, 1 }, sb[120];

        for (unsigned j = 0; j < 216; j++)
            blk[j] = (i * 31 + j * j * 7) >> 3 & 1;
        tetra_encode_sch(TETRA_SCH_S, t1, tetra_scramb_init(0), sb);
        if (i % 8 < 4)
            tetra_tmo_build_sb(slot, sb, bb, blk);
        else
            tetra_tmo_build_ndb(slot, blk, bb, blk, i & 1);
        tetra_dmo_push_bits(&dmo, slot, 510);
    }
    REQUIRE_FALSE(tetra_dmo_locked(&dmo));
}

TEST_CASE("DMO receiver reports gateway messages", "[dmo]")
{
    static capture c;
    struct dmo_scn s;
    struct tetra_rx_config k = promisc();
    std::vector<slot_rec> v;
    /* DM-GSETUP: speech, priority 2, group call to 0x123456 */
    uint8_t l3[16] = {};
    const struct {
        uint32_t v;
        unsigned n;
    } gsetup[] = { { 0, 5 }, { 0, 4 },         { 0, 4 }, { 2, 2 },
                   { 0, 1 }, { 1, 1 },         { 0, 2 }, { 5, 4 },
                   { 0, 1 }, { 0x123456, 24 }, { 0, 4 }, { 0, 1 } };
    unsigned pos = 0;

    for (auto &e : gsetup)
        for (unsigned i = e.n; i--; pos++)
            l3[pos / 8] |= (e.v >> i & 1) << (7 - pos % 8);
    struct scn_msg m = { 25, 0, false, l3, pos };

    scn_init(&s, rec_slot, &v, 7);
    s.comm = 2;
    s.relay = 0x155;
    s.src = 2002;
    s.no_dst = true;
    scn_dsb(&s, &m);
    scn_idle(&s);
    /* DM-GACK at once, then DM-GRELEASE: the same type and addresses */
    uint8_t ack[2] = { 2 << 3, 0 }, rel[2] = { 3 << 3 | 4, 0 };
    uint8_t setup[16];
    struct scn_msg st = { 8, 0, false, setup, 0 };

    st.l3_bits = scn_l3_setup(setup, true, 1);
    s.from_gateway = true;
    s.no_dst = false;
    s.no_src = true;
    m.l3 = ack;
    m.l3_bits = 16;
    scn_dsb(&s, &m);
    scn_idle(&s);
    s.no_src = false;
    scn_dsb(&s, &st);
    s.no_src = true;
    scn_idle(&s);
    m.l3 = rel;
    m.l3_bits = 9;
    scn_dsb(&s, &m);
    for (unsigned i = 0; i < 4; i++)
        scn_idle(&s);

    k.cb = on_event;
    k.user = &c;
    tetra_dmo_init(&c.rx, &k);
    for (auto &sl : v)
        tetra_dmo_push_bits(&c.rx, sl.bits.data(), 510);
    REQUIRE(c.calls.size() == 3);
    REQUIRE(c.calls[0].what == TETRA_CALL_PROCEEDING);
    REQUIRE(c.calls[0].src_ssi == 2002);
    REQUIRE(c.calls[0].dst_ssi == 0x123456);
    REQUIRE(c.calls[0].group);
    REQUIRE(c.calls[0].priority == 2);
    REQUIRE(c.calls[1].what == TETRA_CALL_SETUP);
    REQUIRE(c.calls[2].what == TETRA_CALL_RELEASE);
    REQUIRE(c.calls[2].cause == 8);
    REQUIRE(c.chan.back() == TETRA_DMO_FREE);
}

#if TETRA_ENABLE_CRYPTO
namespace
{

const uint8_t test_sck[10] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23 };
const uint16_t test_cn = 2718; /* a made-up carrier number */

struct keyring {
    const uint8_t *sck;
    unsigned asked; /* SCK number of the last request */
};

bool sck_provider(void *user, unsigned sck_no, enum tetra_tea_algorithm alg,
                  uint8_t ck[TETRA_TEA_KEY_BYTES])
{
    keyring *k = static_cast<keyring *>(user);

    k->asked = sck_no;
    if (sck_no != 1 || alg == TETRA_TEA3 || !k->sck)
        return false;
    std::memcpy(ck, k->sck, TETRA_TEA_KEY_BYTES);
    return true;
}

void crypt_rx(capture &c, keyring &kr)
{
    struct tetra_rx_config k = promisc();

    k.cb = on_event;
    k.user = &c;
    tetra_dmo_init(&c.rx, &k);
    tetra_dmo_set_key_provider(&c.rx, sck_provider, &kr);
    tetra_dmo_set_carrier(&c.rx, test_cn);
}

/* DM-SDS-UDATA in DMAC-SYNC, DM-2-A, twice in two frames, the same TVP */
void send_sds(capture &c, const char *text, uint8_t aie = 2)
{
    struct dmo_scn s;
    uint8_t l3[512];
    struct scn_msg m;

    scn_init(&s, on_slot, &c, 0x1234567);
    scn_set_crypto(&s, 1, 0, test_sck, test_cn); /* TEA2 */
    s.aie = aie;
    s.tvp = 0x1ffffff0; /* it wraps around during the message */
    s.tvp_run = true;
    for (unsigned i = 0; i < 8; i++)
        scn_idle(&s);
    std::memset(&m, 0, sizeof(m));
    m.msg_type = 22; /* DM-SDS UDATA */
    m.l3 = l3;
    m.l3_bits = scn_l3_sds_text(l3, text, true);
    m.sdu_off = 8;   /* SDS time remaining .. FCS flag */
    /* the DMAC-SYNC in slots 1 and 3 of two frames, then SCH/F fragments */
    unsigned used = 0, head = 25, nfrag = (m.l3_bits - head + 263) / 264;
    for (unsigned f = 0; f < 2; f++) {
        m.frame_countdown = (uint8_t)(1 - f);
        while (s.tn != 1)
            scn_idle(&s);
        used = scn_dsb_frag(&s, &m, (uint8_t)nfrag);
        scn_idle(&s);
        scn_dsb_frag(&s, &m, (uint8_t)nfrag);
        scn_idle(&s);
    }
    REQUIRE(used == head);
    for (unsigned f = 0, off = used; f < nfrag; f++) {
        off += scn_schf_frag(&s, &m, off, f == nfrag - 1);
        for (unsigned i = 0; i < 3; i++)
            scn_idle(&s);
    }
    for (unsigned i = 0; i < 8; i++)
        scn_idle(&s);
}

} // namespace

TEST_CASE("DMO receiver decrypts DM-2-A short data", "[dmo][crypto]")
{
    capture c;
    keyring kr = { test_sck, 0 };

    crypt_rx(c, kr);
    send_sds(c, "Hello over DM-2-A, in two fragments of SCH/F, wrapping the TVP");
    REQUIRE(kr.asked == 1);
    REQUIRE(c.texts.size() == 1);
    REQUIRE(c.texts[0] == "Hello over DM-2-A, in two fragments of SCH/F, wrapping the TVP");
    REQUIRE(c.sds[0].fcs_ok);
    REQUIRE(c.sds[0].deciphered);
    REQUIRE(c.sds[0].src_ssi == 2002);
}

TEST_CASE("DMO receiver decrypts the address of DM-2-B short data", "[dmo][crypto]")
{
    capture c;
    keyring kr = { test_sck, 0 };

    crypt_rx(c, kr);
    send_sds(c, "DM-2-B hides the destination", 3);
    REQUIRE(c.texts.size() == 1);
    REQUIRE(c.texts[0] == "DM-2-B hides the destination");
    REQUIRE(c.sds[0].dst_ssi == 1001);
    REQUIRE(c.sds[0].deciphered);
}

TEST_CASE("DMO receiver leaves DM-2-A data alone without the key", "[dmo][crypto]")
{
    capture c;
    const uint8_t wrong[10] = { 0x11 };
    keyring none = { nullptr, 0 }, bad = { wrong, 0 };

    crypt_rx(c, none);
    send_sds(c, "secret");
    REQUIRE(c.texts.empty());

    capture d;
    crypt_rx(d, bad);
    send_sds(d, "secret");
    for (auto &t : d.texts)
        REQUIRE(t != "secret");
}

TEST_CASE("DMO: encrypted call from transmitter to receiver (DM-2-A, TEA1)", "[dmo][crypto]")
{
    capture c;
    keyring kr = { test_sck, 0 };
    struct dmo_scn s;
    uint8_t l3[512], tch[432];
    struct scn_msg m;
    const uint32_t tvps = 0x1234567;

    crypt_rx(c, kr);
    scn_init(&s, on_slot, &c, 0x7654321);
    scn_set_crypto(&s, 0, 0, test_sck, test_cn);
    for (unsigned i = 0; i < 8; i++)
        scn_idle(&s);
    scn_goto(&s, 1, 1);
    /* DM-SETUP in slots 1 and 3 of two frames, all with TVPS */
    std::memset(&m, 0, sizeof(m));
    m.msg_type = 8;
    m.l3 = l3;
    m.l3_bits = scn_l3_setup(l3, true, 1);
    m.sdu_off = 21;
    s.tvp = tvps;
    unsigned setup_fn = 0;
    for (unsigned f = 0; f < 2; f++) {
        m.frame_countdown = (uint8_t)(1 - f);
        while (s.tn != 1)
            scn_idle(&s);
        setup_fn = s.fn;
        scn_dsb(&s, &m);
        scn_idle(&s);
        scn_dsb(&s, &m);
        scn_idle(&s);
    }
    /* traffic in slot 1 of the next frames: frame Y has TVPS + 1 in slot 1 */
    REQUIRE(s.fn == setup_fn % 18 + 1);
    REQUIRE(s.fn < 4); /* the test stays away from frames 6, 12 and 18 */
    /* the transmitter: speech encrypted with the keystream of its slot */
    uint8_t frames[3][2][137];
    for (unsigned k = 0; k < 3; k++) {
        uint8_t kbits[353];

        for (unsigned f = 0; f < 2; f++)
            for (unsigned i = 0; i < 137; i++)
                frames[k][f][i] = (uint8_t)(((i * 7 + k * 31 + f * 13) >> 2) & 1);
        REQUIRE(tetra_tea_keystream_bits(TETRA_TEA1, tvps + 1 + 4 * k, s.eck, 353, kbits));
        tetra_speech_encode_slot_cipher(frames[k][0], frames[k][1], kbits, tch);
        scn_tch(&s, tch);
        for (unsigned i = 0; i < 3; i++)
            scn_idle(&s);
    }
    REQUIRE(c.traffic.size() == 3);
    REQUIRE(c.calls.size() >= 1);
    REQUIRE(c.calls[0].encrypted);
    for (unsigned k = 0; k < 3; k++) {
        uint8_t ks[(353 + 7) / 8];
        uint32_t tvp = tvps + 1 + 4 * k;

        REQUIRE(c.traffic[k].ks.size() == 353);
        REQUIRE(tetra_tea_generate(TETRA_TEA1, tvp, s.eck, sizeof(ks), ks));
        for (unsigned i = 0; i < 353; i++)
            REQUIRE(c.traffic[k].ks[i] == ((ks[i >> 3] >> (7 - (i & 7))) & 1));

        /* and the speech decoder gives the clear frames back */
        static struct tetra_speech_ws sws;
        struct tetra_traffic t{};
        struct tetra_speech sp;
        std::vector<int8_t> soft;
        for (uint8_t bit : c.traffic[k].bits)
            soft.push_back(bit ? 64 : -64);
        t.half[0] = t.half[1] = TETRA_HALF_TCH;
        t.bits = soft.data();
        t.cipher_keystream = c.traffic[k].ks.data();
        REQUIRE(tetra_speech_decode(&sws, &t, &sp) == 2);
        REQUIRE(std::memcmp(sp.bits[0], frames[k][0], 137) == 0);
        REQUIRE(std::memcmp(sp.bits[1], frames[k][1], 137) == 0);
    }
}
#endif

TEST_CASE("DMO receiver keeps its lock across the 32-bit bit counter wrap",
          "[dmo]")
{
    static capture c;
    struct tetra_rx_config k = promisc();

    k.cb = on_event;
    k.user = &c;
    tetra_dmo_init(&c.rx, &k);
    c.rx.locked = true;
    c.rx.t.tn = 1;
    c.rx.t.fn = 1;
    c.rx.t.mn = 1;
    /*
     * Just after a processed slot, with the next slot not due yet. The ring
     * is silent, so if the wrapped slot_start makes slots_due() run it walks
     * the wrapped slots and drops the lock immediately instead of spinning.
     */
    c.rx.core.wr = 0xFFFFFFFEu;
    c.rx.slot_start = 0xFFFFFFF0u;

    const uint8_t bit = 0;

    tetra_dmo_push_bits(&c.rx, &bit, 1);

    REQUIRE(c.rx.core.wr == 0xFFFFFFFFu);
    REQUIRE(tetra_dmo_locked(&c.rx));
    REQUIRE(c.rx.idle_slots == 0);
}

TEST_CASE("DMO receiver decodes the reference scenario across the bit counter wrap",
          "[dmo]")
{
    /* the counter wraps at the start, within a slot, at a slot boundary and
     * in the middle of the scenario */
    const uint32_t before[] = { 1, 300, 510, 5000, 40000, 100000 };

    for (uint32_t b : before) {
        static capture c;
        struct tetra_rx_config k = promisc();
        struct dmo_scn s;

        CAPTURE(b);
        c = capture();
        k.cb = on_event;
        k.user = &c;
        tetra_dmo_init(&c.rx, &k);
        c.rx.core.wr = 0u - b;
        scn_init(&s, on_slot, &c, 0x1234567);
        const unsigned sent = scn_run_reference(&s);
        REQUIRE(c.rx.core.wr < b + 200000u); /* it did wrap */
        check_reference(c, sent);
    }
}
