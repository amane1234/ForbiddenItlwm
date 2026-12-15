// The TLV framing of the firmware image (ForbiddenCoreRust fw.rs, used by iwx_read_firmware() in ItlIwx.cpp) against the
// loop it replaced, copied from the C: the same header verdict, the same sequence of (type, value offset, length), the
// same end (done, or "too short" with the same remaining length). Images are generated, then cut and damaged; each is
// in a buffer of exactly its size, so ASan notices a read outside it.
#include <ItlCore.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

typedef std::vector<uint8_t> Bytes;
static uint64_t state = 0x1234567887654321ull;
static uint32_t rnd() { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return uint32_t(state >> 16); }
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }
#define roundup(x, y) ((((x) + ((y)-1)) / (y)) * (y))
static const uint32_t kMagic = 0x0a4c5749, kCmdVersions = 48;

struct Entry { uint32_t type; size_t offset, length; };
struct Walk { std::vector<Entry> entries; int end; size_t remaining; };   // end: 0 done, 1 too short

// The original header check and loop of iwx_read_firmware(), without what each TLV does. The CMD_VERSIONS case shortens
// tlv_len before the skip, as the C does.
static bool refHeader(const uint8_t *raw, uint32_t *ver) {
    uint32_t zero, magic;
    memcpy(&zero, raw, 4); memcpy(&magic, raw + 4, 4); memcpy(ver, raw + 72, 4);
    return !(zero != 0 || magic != kMagic);
}
static Walk refWalk(const uint8_t *raw, size_t size) {
    Walk w; w.end = 0; w.remaining = 0;
    const uint8_t *data = raw + 88;
    size_t len = size - 88;
    struct { uint32_t type, length; } tlv;
    while (len >= sizeof(tlv)) {
        size_t tlv_len;
        memcpy(&tlv, data, sizeof(tlv));
        tlv_len = tlv.length;
        uint32_t tlv_type = tlv.type;
        len -= sizeof(tlv);
        data += sizeof(tlv);
        if (len < tlv_len) { w.end = 1; w.remaining = len; return w; }
        w.entries.push_back({tlv_type, size_t(data - raw), tlv_len});
        if (tlv_type == kCmdVersions && (tlv_len % 12)) { tlv_len /= 12; tlv_len *= 12; }
        if (roundup(tlv_len, 4) > len) break;
        len -= roundup(tlv_len, 4);
        data += roundup(tlv_len, 4);
    }
    return w;
}
static Walk rustWalk(const uint8_t *raw, size_t size) {
    Walk w; w.end = 0; w.remaining = 0;
    const uint8_t *data = raw + ITL_FW_HEADER_SIZE;
    size_t len = size - ITL_FW_HEADER_SIZE;
    for (;;) {
        size_t tlv_len; uint32_t tlv_type;
        int st = itl_fw_tlv_read(&data, &len, &tlv_type, &tlv_len);
        if (st == ITL_FW_TLV_END) break;
        if (st == ITL_FW_TLV_TOO_SHORT) { w.end = 1; w.remaining = len; return w; }
        w.entries.push_back({tlv_type, size_t(data - raw), tlv_len});
        if (tlv_type == kCmdVersions && (tlv_len % 12)) { tlv_len /= 12; tlv_len *= 12; }
        if (!itl_fw_tlv_skip(&data, &len, tlv_len)) break;
    }
    return w;
}

static Bytes makeImage() {
    Bytes b(88, 0);
    for (int i = 8; i < 88; ++i) b[i] = uint8_t(rnd());
    memcpy(&b[4], &kMagic, 4);
    for (unsigned n = below(12); n; --n) {
        static const uint32_t types[] = {1, 2, 3, 4, 19, 20, 21, 22, 48, 48, 0x1000000, 0xffffffff, 0};
        uint32_t type = below(6) ? types[below(sizeof(types) / sizeof(*types))] : rnd();
        uint32_t len = below(5) ? below(70) : below(4000);
        uint32_t declared = len;
        switch (below(12)) { case 0: declared = len + 1 + below(50); break; case 1: declared = 0xffffffffu - below(8); break; case 2: declared = rnd(); break; default: break; }
        b.insert(b.end(), reinterpret_cast<uint8_t *>(&type), reinterpret_cast<uint8_t *>(&type) + 4);
        b.insert(b.end(), reinterpret_cast<uint8_t *>(&declared), reinterpret_cast<uint8_t *>(&declared) + 4);
        for (uint32_t i = 0; i < len; ++i) b.push_back(uint8_t(rnd()));
        if (below(8)) while (b.size() % 4) b.push_back(0);   // sometimes the padding is missing
    }
    switch (below(10)) {
        case 0: b.resize(below(unsigned(b.size() + 1))); break;
        case 1: if (b.size() > 88) b[88 + below(unsigned(b.size() - 88))] ^= uint8_t(1 << below(8)); break;
        case 2: b.resize(b.size() + 1 + below(7), 0); break;
        case 3: if (below(2)) memset(&b[0], 1, 1); else b[4] ^= 1; break;
        default: break;
    }
    return b;
}

int main(int argc, char **argv) {
    unsigned long cases = argc > 1 ? strtoul(argv[1], nullptr, 10) : 300000;
    unsigned long walked = 0, tooShort = 0, entries = 0, badHeader = 0, shortImage = 0, cmd = 0;
    for (unsigned long c = 0; c < cases; ++c) {
        Bytes img = makeImage();
        uint8_t *raw = static_cast<uint8_t *>(malloc(img.size() ? img.size() : 1));
        memcpy(raw, img.data(), img.size());
        uint32_t ver = 0x5a5a5a5a;
        int hr = itl_fw_check_header(raw, img.size(), &ver);
        if (img.size() < 88) { assert(hr != 0 && ver == 0x5a5a5a5a); shortImage++; free(raw); continue; }
        uint32_t rver = 0;
        bool ok = refHeader(raw, &rver);
        assert((hr == 0) == ok);
        if (!ok) { badHeader++; free(raw); continue; }
        assert(ver == rver);
        Walk a = refWalk(raw, img.size()), b = rustWalk(raw, img.size());
        assert(a.end == b.end && a.remaining == b.remaining && a.entries.size() == b.entries.size());
        for (size_t i = 0; i < a.entries.size(); ++i) {
            assert(a.entries[i].type == b.entries[i].type && a.entries[i].offset == b.entries[i].offset && a.entries[i].length == b.entries[i].length);
            cmd += a.entries[i].type == kCmdVersions;
        }
        walked++; tooShort += a.end; entries += a.entries.size();
        free(raw);
    }
    printf("firmware TLV framing: %lu images, 0 differences (walked %lu, ending too short %lu, %lu TLVs, %lu command versions, bad header %lu, shorter than the header %lu)\n",
           cases, walked, tooShort, entries, cmd, badHeader, shortImage);
    assert(walked > cases / 4 && tooShort > 1000 && entries > 10000 && cmd > 100 && badHeader > 100 && shortImage > 100);
}
