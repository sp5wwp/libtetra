/* SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef TETRA_DMO_H
#define TETRA_DMO_H

/*
 * DMO (direct mode, EN 300 396) receiver for direct MS-MS operation.
 *
 * Feed it the demodulated bit stream of the DM carrier, including the
 * silence between bursts. It synchronises on DM synchronisation bursts,
 * tracks the channel state and reports calls, short data and traffic
 * through the event callback.
 *
 * Air interface encryption (EN 300 396-6): with TETRA_ENABLE_CRYPTO, the
 * classes DM-2-A and DM-2-B are decrypted on reception when the
 * application gives the static cipher keys (tetra_dmo_set_key_provider) and
 * the carrier number (tetra_dmo_set_carrier): signalling, short data and
 * speech, TEA1 to TEA3, direct MS-MS operation. Not: DM-2-C (encrypted
 * addresses), TEA4, calls through a repeater or gateway.
 */

#include <stddef.h>
#include <stdint.h>
#include <tetra/tetra_common.h>
#include <tetra/tetra_crypto.h>
#include <tetra/tetra_speech.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Context. Allocate statically; fields are private. ---- */

/* Layer 2 header of a DMAC-SYNC or DMAC-DATA PDU. */
struct tetra_dmo_hdr {
    uint8_t comm_type;
    bool master_link;  /* repeater operation: sent on the master link */
    bool from_gateway; /* gateway generated message */
    uint16_t relay;    /* repeater or gateway address */
    uint32_t ckey;     /* colour code key: MNI, or the relay's address */
    uint8_t aie;
    uint8_t frame_countdown;
    uint8_t dst_type;
    uint8_t src_type;
    uint8_t msg_type;
    bool frag;
    uint8_t nfrag;
    uint32_t dst;
    uint32_t src;
    uint32_t mni;
    /* encryption (EN 300 396-6): the TVP of the slot, KSG and key number of
     * the SYNC PDU, and whether the encrypted parts could be decrypted */
    uint32_t tvp;
    uint8_t ksg;     /* 0 TEA1, 1 TEA2, 2 TEA3, 3 TEA4 */
    uint8_t key_no;  /* 0 = SCK 1 */
    bool clear;      /* readable: not encrypted, or decrypted */
    uint16_t dst_pos; /* bit of the destination address in the PDU, 0 none */
};

struct tetra_dmo_frag {
    bool active;
    bool started;    /* a fragment has been appended */
    bool miss;       /* a fragment of this frame did not decode */
    uint8_t count;   /* fragments appended */
    uint8_t done_fn; /* frame of the last one */
    uint8_t idle;    /* frames since */
    struct tetra_dmo_hdr hdr;
    uint32_t dcc;
    uint16_t nbits;
    uint8_t buf[(TETRA_DMO_MAX_SDU_BITS + 7) / 8];
};

struct tetra_dmo_rx {
    struct tetra_rx_config cfg;
    struct tetra_rxcore core;
    struct tetra_lmac_ws ws;
    bool locked;
    bool cand;
    uint16_t idle_slots;
    uint32_t crc_ok; /* blocks that passed their CRC */
    uint32_t slot_start;
    uint32_t cand_start;
    struct tetra_time t;

    /* relay: communication type and address of the current transaction */
    uint8_t comm;
    uint16_t relay;
    bool from_gateway;
    uint16_t rep_frames; /* frames since a repeater link was heard */
    uint8_t chan_comm;   /* relay last reported with the channel state */
    uint16_t chan_relay;
    int burst_corr;  /* training sequence correlation of the burst */
    uint8_t link_fn; /* frame number on the link of the last PDU */

    /* messages of the master link in the last slots, by slot index */
    struct {
        bool valid;
        uint8_t slot; /* 0..71, master link numbering */
        uint8_t msg_type;
        uint32_t src;
        uint32_t dst;
    } orig[4];

    /* channel and call state */
    enum tetra_dmo_chan_state chan;
    uint32_t master_ssi;
    uint32_t master_mni;
    uint8_t priority;
    bool in_call;
    bool call_addressed;
    bool traffic;
    bool call_encrypted;
    bool call_group;
    uint8_t circuit_type;
    uint32_t call_dst;
    uint32_t talker;
    uint32_t dcc;
    bool have_dcc;
    uint16_t frames_no_occupied;
    uint16_t frames_idle;

    /* duplicate suppression */
    struct {
        bool valid;
        uint8_t msg_type;
        uint8_t frames_left;
        uint32_t src;
        uint32_t dst;
    } last;

    uint8_t blk[2][34];
    uint8_t sync_pdu[24]; /* SCH/S + SCH/H, 184 bits */
    uint32_t slots; /* slots since the start, for the TVP */
#if TETRA_ENABLE_CRYPTO
    struct {
        bool (*provider)(void *user, unsigned sck_no, enum tetra_tea_algorithm alg,
                         uint8_t ck[TETRA_TEA_KEY_BYTES]);
        void *user;
        uint16_t cn;  /* carrier number, for TB6 */
        bool have_cn;
        /* the transmission: TVP of slot tvp_slot, key of its SYNC PDUs */
        bool tvp_valid;
        uint32_t tvp;
        uint32_t tvp_slot;
        uint8_t aie, ksg, key_no;
        uint32_t ssi; /* source of DM-SETUP, DM-CONNECT ACK, DM-OCCUPIED */
        uint8_t ks[353]; /* the traffic keystream of a slot */
    } crypt;
#endif
    int8_t tch[TETRA_TCH_BITS];
    /*
     * Fragmented message. Through a repeater each fragment comes on the
     * master link, then on the slave link: the first that decodes counts.
     */
    struct tetra_dmo_frag frag;
    uint8_t link; /* link of the burst being decoded: 0 master, 1 slave */

    /*
     * Through a single-frequency repeater, each traffic slot is heard twice:
     * from the master in slot 1, repeated on the slave link 3 slots later.
     * The first copy waits here and the better one is reported.
     */
    struct {
        bool valid;
        uint8_t fn;
        enum tetra_half half[2];
        int score;
    } pend;
    /* the traffic, or a fragment that did not decode: frame it is of */
    int8_t pend_tch[TETRA_TCH_BITS];
    uint8_t pend_frag_fn;
    struct tetra_speech_ws sws;
};

/**
 * \brief Initialise a DMO receiver.
 *
 * @param rx: receiver context.
 * @param cfg: configuration (copied).
 */
void tetra_dmo_init(struct tetra_dmo_rx *rx, const struct tetra_rx_config *cfg);

/**
 * \brief Feed demodulated symbols as dibits.
 *
 * @param rx: receiver context.
 * @param dibits: one symbol per byte, B(2k-1) << 1 | B(2k).
 * @param n: number of symbols.
 */
void tetra_dmo_push_dibits(struct tetra_dmo_rx *rx, const uint8_t *dibits,
                           size_t n);

/**
 * \brief Feed soft bits.
 *
 * @param rx: receiver context.
 * @param soft: one value per bit, > 0 means '1'.
 * @param n: number of bits.
 */
void tetra_dmo_push_soft(struct tetra_dmo_rx *rx, const int8_t *soft, size_t n);

/**
 * \brief Feed hard bits.
 *
 * @param rx: receiver context.
 * @param bits: one bit per byte (0 or 1).
 * @param n: number of bits.
 */
void tetra_dmo_push_bits(struct tetra_dmo_rx *rx, const uint8_t *bits,
                         size_t n);

/**
 * \brief Current DM channel state.
 *
 * @param rx: receiver context.
 * @return channel state.
 */
enum tetra_dmo_chan_state tetra_dmo_channel(const struct tetra_dmo_rx *rx);

/**
 * \brief Synchronisation state.
 *
 * @param rx: receiver context.
 * @return true while a DM timing reference is held.
 */
bool tetra_dmo_locked(const struct tetra_dmo_rx *rx);

/**
 * \brief Number of blocks that passed their CRC since initialisation.
 *
 * @param rx: receiver context.
 * @return count, wraps around.
 */
uint32_t tetra_dmo_crc_ok(const struct tetra_dmo_rx *rx);

#if TETRA_ENABLE_CRYPTO
/**
 * Application-supplied static cipher key (SCK) selector for DMO.
 *
 * @param user: as given to tetra_dmo_set_key_provider().
 * @param sck_no: the SCK number signalled on the air, 1 to 30.
 * @param alg: the algorithm signalled with it.
 * @param ck: the 80-bit key to fill in. It is copied by the receiver.
 * @return false when there is no such key.
 */
typedef bool (*tetra_dmo_key_provider)(void *user, unsigned sck_no,
                                       enum tetra_tea_algorithm alg,
                                       uint8_t ck[TETRA_TEA_KEY_BYTES]);

/**
 * \brief The SCK selector for decrypting DM-2-A and DM-2-B on reception.
 */
void tetra_dmo_set_key_provider(struct tetra_dmo_rx *rx,
                                tetra_dmo_key_provider provider, void *user);

/**
 * \brief The carrier number of the DM channel, which enters the key (TB6).
 *
 * @param cn: (f - band * 100 MHz - offset) / 25 kHz, 0 to 3999, as the
 * main carrier of TMO (TS 100 392-15).
 */
void tetra_dmo_set_carrier(struct tetra_dmo_rx *rx, uint16_t cn);
#endif

#ifdef __cplusplus
}
#endif

#endif /* TETRA_DMO_H */
