/* SPDX-License-Identifier: GPL-3.0-or-later */

#include <catch2/catch_test_macros.hpp>
#include <cstring>
#include <vector>

#include <tetra/tetra_speech.h>
#include <tetra/tetra_tx.h>

#include "../vectors/osmo_tmo_tch.h"

namespace
{

using bits_t = std::vector<uint8_t>;

bits_t random_bits(unsigned n, uint32_t seed)
{
    bits_t b(n);

    for (unsigned i = 0; i < n; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        b[i] = seed & 1;
    }
    return b;
}

std::vector<int8_t> to_soft(const uint8_t *b, unsigned n)
{
    std::vector<int8_t> s(n);

    for (unsigned i = 0; i < n; i++)
        s[i] = b[i] ? 64 : -64;
    return s;
}

/* Type-4 position of type-3 bit m in a full slot (clause 5.5.3). */
unsigned full_t4(unsigned m)
{
    return (m % 18) * 24 + m / 18;
}

struct tetra_speech_ws ws;

} // namespace

TEST_CASE("Speech slot encode and decode round trip", "[speech]")
{
    for (uint32_t seed = 1; seed < 20; seed++) {
        bits_t a = random_bits(137, seed), b = random_bits(137, seed + 100);
        uint8_t t4[432], da[137], db[137];

        tetra_speech_encode_slot(a.data(), b.data(), t4);
        std::vector<int8_t> soft = to_soft(t4, 432);

        /* errors in the convolutionally coded classes are corrected */
        for (unsigned m = 102 + 7; m < 432; m += 41)
            soft[full_t4(m)] = (int8_t)-soft[full_t4(m)];

        REQUIRE(tetra_speech_decode_slot(&ws, soft.data(), da, db));
        REQUIRE(std::memcmp(da, a.data(), 137) == 0);
        REQUIRE(std::memcmp(db, b.data(), 137) == 0);
    }
}

TEST_CASE("Half-slot speech encode and decode round trip", "[speech]")
{
    for (uint32_t seed = 1; seed < 20; seed++) {
        bits_t a = random_bits(137, seed * 7);
        uint8_t t4[216], da[137];

        tetra_speech_encode_half(a.data(), t4);
        std::vector<int8_t> soft = to_soft(t4, 216);

        REQUIRE(tetra_speech_decode_half(&ws, soft.data(), da));
        REQUIRE(std::memcmp(da, a.data(), 137) == 0);
    }
}

TEST_CASE("Speech CRC flags corrupted class 2 bits", "[speech]")
{
    bits_t a = random_bits(137, 3), b = random_bits(137, 4);
    uint8_t t4[432], da[137], db[137];

    tetra_speech_encode_slot(a.data(), b.data(), t4);
    std::vector<int8_t> soft = to_soft(t4, 432);

    /* wipe out the class 2 part: type-3 bits 270..431 */
    for (unsigned m = 270; m < 432; m += 2)
        soft[full_t4(m)] = (int8_t)-soft[full_t4(m)];
    REQUIRE_FALSE(tetra_speech_decode_slot(&ws, soft.data(), da, db));
}

TEST_CASE("Speech frames of a stolen slot", "[speech]")
{
    bits_t b = random_bits(137, 9);
    int8_t slot[432];
    uint8_t t4[216];
    struct tetra_traffic t;
    struct tetra_speech sp;

    tetra_speech_encode_half(b.data(), t4);
    std::memset(slot, 0, sizeof(slot));
    for (unsigned i = 0; i < 216; i++)
        slot[216 + i] = t4[i] ? 64 : -64;

    std::memset(&t, 0, sizeof(t));
    t.half[0] = TETRA_HALF_STOLEN_C;
    t.half[1] = TETRA_HALF_TCH;
    t.bits = slot;
    REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 1);
    REQUIRE(sp.bfi[0]);
    REQUIRE_FALSE(sp.bfi[1]);
    REQUIRE(std::memcmp(sp.bits[1], b.data(), 137) == 0);

    /* circuit mode data is not speech */
    t.circuit_type = 1;
    REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 0);
    REQUIRE(sp.bfi[0]);
    REQUIRE(sp.bfi[1]);
}

TEST_CASE("Stolen-half speech uses the second-half KSS offset",
          "[speech][encryption]")
{
    bits_t b = random_bits(137, 0x216);
    int8_t slot[432];
    uint8_t t4[216];
    uint8_t keystream[353] = {};
    struct tetra_traffic t{};
    struct tetra_speech sp;

    tetra_speech_encode_half(b.data(), t4);
    std::memset(slot, 0, sizeof(slot));
    for (unsigned i = 0; i < 216; i++)
        slot[216 + i] = t4[i] ? 64 : -64;

    /*
     * The second-half-only TCH/S allocation starts at KSS bit 216.
     * Poison the earlier KSS region: a decoder that starts at bit 137
     * (the second frame's offset in a full slot) will corrupt the frame.
     */
    for (unsigned i = 0; i < 216; i++)
        keystream[i] = 1;

    t.half[0] = TETRA_HALF_STOLEN_C;
    t.half[1] = TETRA_HALF_TCH;
    t.bits = slot;
    t.cipher_keystream = keystream;

    REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 1);
    REQUIRE(sp.bfi[0]);
    REQUIRE_FALSE(sp.bfi[1]);
    REQUIRE(std::memcmp(sp.bits[1], b.data(), 137) == 0);
}

TEST_CASE("Speech decoding of real TMO traffic passes the CRC",
          "[speech][oracle]")
{
    for (unsigned f = 0; f < 5; f++) {
        int8_t soft[432];
        struct tetra_traffic t;
        struct tetra_speech sp;

        for (unsigned i = 0; i < 432; i++)
            soft[i] =
                (osmo_tmo_call_tch[f][i / 8] >> (7 - i % 8)) & 1 ? 64 : -64;
        std::memset(&t, 0, sizeof(t));
        t.bits = soft;
        REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 2);
        REQUIRE_FALSE(sp.bfi[0]);
        REQUIRE_FALSE(sp.bfi[1]);
    }
}

TEST_CASE("Encrypted speech: the receiver removes the transmitter's keystream",
          "[speech][encryption]")
{
    for (uint32_t seed = 1; seed < 10; seed++) {
        bits_t a = random_bits(137, seed), b = random_bits(137, seed + 50);
        bits_t k = random_bits(353, seed * 977);
        uint8_t t4[432];
        struct tetra_traffic t{};
        struct tetra_speech sp;

        tetra_speech_encode_slot_cipher(a.data(), b.data(), k.data(), t4);
        std::vector<int8_t> soft = to_soft(t4, 432);
        t.half[0] = t.half[1] = TETRA_HALF_TCH;
        t.bits = soft.data();

        /* without the keystream: the parity is of the bits as sent
         * (encryption before channel coding, EN 300 392-7 6.7.1.3), so the
         * frames pass, but they are other frames */
        REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 2);
        REQUIRE(std::memcmp(sp.bits[0], a.data(), 137) != 0);

        t.cipher_keystream = k.data();
        REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 2);
        REQUIRE(std::memcmp(sp.bits[0], a.data(), 137) == 0);
        REQUIRE(std::memcmp(sp.bits[1], b.data(), 137) == 0);

        /* the second half alone, first half stolen */
        uint8_t h4[216];
        int8_t slot[432] = {};
        tetra_speech_encode_half_cipher(b.data(), k.data(), h4);
        for (unsigned i = 0; i < 216; i++)
            slot[216 + i] = h4[i] ? 64 : -64;
        t.half[0] = TETRA_HALF_STOLEN_C;
        t.bits = slot;
        REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 1);
        REQUIRE(std::memcmp(sp.bits[1], b.data(), 137) == 0);
        t.cipher_keystream = nullptr;
        REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 1);
        REQUIRE(std::memcmp(sp.bits[1], b.data(), 137) != 0);
    }
}

TEST_CASE("Speech keystream bit k goes on codec bit k of its frame",
          "[speech][encryption]")
{
    /* the upper MAC encrypts the frames as the codec gives them (B1 first),
     * before the channel coder orders the bits (EN 300 392-7 6.7.1.3) */
    bits_t a = random_bits(137, 77), b = random_bits(137, 78);
    const unsigned ks_at[] = { 0, 1, 50, 136, 137, 138, 200, 273 };

    for (unsigned k : ks_at) {
        uint8_t ks[353] = {};
        uint8_t t4c[432], t4p[432];
        bits_t a2 = a, b2 = b;

        ks[k] = 1;
        if (k < 137)
            a2[k] ^= 1;
        else
            b2[k - 137] ^= 1;
        /* TX: the same as the clear coding of the frame with that bit flipped */
        tetra_speech_encode_slot_cipher(a.data(), b.data(), ks, t4c);
        tetra_speech_encode_slot(a2.data(), b2.data(), t4p);
        REQUIRE(std::memcmp(t4c, t4p, sizeof(t4c)) == 0);

        /* RX: the clear slot with that keystream flips exactly that bit */
        uint8_t t4[432];
        struct tetra_traffic t{};
        struct tetra_speech sp;
        tetra_speech_encode_slot(a.data(), b.data(), t4);
        std::vector<int8_t> soft = to_soft(t4, 432);
        t.half[0] = t.half[1] = TETRA_HALF_TCH;
        t.bits = soft.data();
        t.cipher_keystream = ks;
        REQUIRE(tetra_speech_decode(&ws, &t, &sp) == 2);
        REQUIRE(std::memcmp(sp.bits[0], a2.data(), 137) == 0);
        REQUIRE(std::memcmp(sp.bits[1], b2.data(), 137) == 0);
    }

    /* the second half alone: KSS(216 + k) on bit k */
    for (unsigned k : { 0u, 5u, 136u }) {
        uint8_t ks[353] = {}, h4c[216], h4p[216];
        bits_t b2 = b;
        ks[216 + k] = 1;
        b2[k] ^= 1;
        tetra_speech_encode_half_cipher(b.data(), ks, h4c);
        tetra_speech_encode_half(b2.data(), h4p);
        REQUIRE(std::memcmp(h4c, h4p, sizeof(h4c)) == 0);
    }
}
