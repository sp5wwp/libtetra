#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "../../tools/wav.h"

namespace {

typedef std::vector<uint8_t> bytes;

void le(bytes &b, uint32_t v, int n)
{
    for (int i = 0; i < n; i++)
        b.push_back((uint8_t)(v >> (8 * i)));
}

void chunk(bytes &b, const char *id, const bytes &body)
{
    b.insert(b.end(), id, id + 4);
    le(b, (uint32_t)body.size(), 4);
    b.insert(b.end(), body.begin(), body.end());
    if (body.size() & 1)
        b.push_back(0);
}

/* fmt chunk: 16 bytes, 18 with cbSize, or 40 for WAVE_FORMAT_EXTENSIBLE */
bytes fmt(uint16_t tag, uint16_t ch, uint32_t rate, uint16_t bits, int size = 16,
          uint16_t sub = 1)
{
    bytes b;

    le(b, tag, 2);
    le(b, ch, 2);
    le(b, rate, 4);
    le(b, rate * ch * bits / 8, 4);
    le(b, ch * bits / 8, 2);
    le(b, bits, 2);
    if (size >= 18)
        le(b, size == 40 ? 22 : 0, 2);
    if (size == 40) {
        static const uint8_t guid_tail[14] = { 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80,
                                               0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 };
        le(b, bits, 2);
        le(b, 3, 4); /* front left, front right */
        le(b, sub, 2);
        b.insert(b.end(), guid_tail, guid_tail + 14);
    }
    return b;
}

/* the first sample: I = 0x1234, Q = -2 */
bytes data()
{
    bytes b;

    le(b, 0x1234, 2);
    le(b, 0xfffe, 2);
    return b;
}

bytes riff(const std::vector<std::pair<const char *, bytes>> &chunks)
{
    bytes body, b;

    body.insert(body.end(), { 'W', 'A', 'V', 'E' });
    for (const auto &c : chunks)
        chunk(body, c.first, c.second);
    b.insert(b.end(), { 'R', 'I', 'F', 'F' });
    le(b, (uint32_t)body.size(), 4);
    b.insert(b.end(), body.begin(), body.end());
    return b;
}

struct result {
    enum wav_result r;
    double fs;
    int16_t i, q; /* the sample the file is left at */
};

result parse(const bytes &b)
{
    FILE *f = std::tmpfile();
    result res = { WAV_BAD, 0, 0, 0 };
    int16_t s[2] = { 0, 0 };

    REQUIRE(f);
    REQUIRE(std::fwrite(b.data(), 1, b.size(), f) == b.size());
    std::rewind(f);
    res.r = wav_iq_header(f, &res.fs);
    if (res.r == WAV_OK && std::fread(s, sizeof(s[0]), 2, f) == 2) {
        res.i = s[0];
        res.q = s[1];
    }
    std::fclose(f);
    return res;
}

} // namespace

TEST_CASE("WAV: 16-bit stereo PCM in the plain and the extensible format", "[wav]")
{
    SECTION("plain PCM, 16-byte fmt")
    {
        result r = parse(riff({ { "fmt ", fmt(1, 2, 360000, 16) }, { "data", data() } }));
        REQUIRE(r.r == WAV_OK);
        REQUIRE(r.fs == 360000);
        REQUIRE(r.i == 0x1234);
        REQUIRE(r.q == -2);
    }
    SECTION("plain PCM with cbSize")
    {
        result r = parse(riff({ { "fmt ", fmt(1, 2, 2048000, 16, 18) }, { "data", data() } }));
        REQUIRE(r.r == WAV_OK);
        REQUIRE(r.fs == 2048000);
        REQUIRE(r.i == 0x1234);
    }
    SECTION("WAVE_FORMAT_EXTENSIBLE with the PCM subformat, a LIST chunk after it")
    {
        bytes list = { 'I', 'N', 'F', 'O', 'x' }; /* odd: one pad byte */
        result r = parse(riff({ { "fmt ", fmt(0xfffe, 2, 360000, 16, 40) },
                                { "LIST", list },
                                { "data", data() } }));
        REQUIRE(r.r == WAV_OK);
        REQUIRE(r.fs == 360000);
        REQUIRE(r.i == 0x1234);
        REQUIRE(r.q == -2);
    }
}

TEST_CASE("WAV: other sample formats are refused", "[wav]")
{
    /* extensible float, mono, 8 bit, plain float */
    REQUIRE(parse(riff({ { "fmt ", fmt(0xfffe, 2, 360000, 32, 40, 3) }, { "data", data() } })).r ==
            WAV_FORMAT);
    REQUIRE(parse(riff({ { "fmt ", fmt(1, 1, 360000, 16) }, { "data", data() } })).r == WAV_FORMAT);
    REQUIRE(parse(riff({ { "fmt ", fmt(1, 2, 360000, 8) }, { "data", data() } })).r == WAV_FORMAT);
    REQUIRE(parse(riff({ { "fmt ", fmt(3, 2, 360000, 32) }, { "data", data() } })).r == WAV_FORMAT);
    /* extensible without its 22 extra bytes */
    REQUIRE(parse(riff({ { "fmt ", fmt(0xfffe, 2, 360000, 16, 18) }, { "data", data() } })).r ==
            WAV_FORMAT);
}

TEST_CASE("WAV: damaged files", "[wav]")
{
    bytes good = riff({ { "fmt ", fmt(1, 2, 360000, 16) }, { "data", data() } });
    bytes notriff = good;
    bytes cut(good.begin(), good.begin() + 30);

    notriff[0] = 'X';
    REQUIRE(parse(notriff).r == WAV_BAD);
    REQUIRE(parse(cut).r == WAV_BAD);
    REQUIRE(parse(riff({ { "data", data() }, { "fmt ", fmt(1, 2, 360000, 16) } })).r == WAV_BAD);
    REQUIRE(parse(riff({ { "fmt ", bytes(10, 0) }, { "data", data() } })).r == WAV_BAD);
    REQUIRE(parse(bytes()).r == WAV_BAD);
}
