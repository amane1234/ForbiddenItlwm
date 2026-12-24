// 802.11r fast transition (-itlwmft) for networks with a password (WPA2-Personal, FT-PSK): when the Mac moves to another
// access point of the network, the keys come with the two authentication and two association frames, without the four-way
// handshake after them.
//
// The key hierarchy: the network's key gives PMK-R0, which belongs to the access point the Mac first joined (R0KH) for the
// whole mobility domain; from it comes a PMK-R1 for each access point (R1KH), and from that the session keys. PMK-R0 is not
// kept: with a password it can be computed again whenever it is needed.
//
// Not for networks with 802.1X: macOS hands over the first half of the master key, and this needs the second. WPA3 (FT-SAE)
// isn't covered either. IEEE 802.11-2020 12.7.1.6 and 13; checked against hostapd's code. Host-tested (tests/ft.cpp).
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <crypto/sha2.h>
#include <crypto/aes.h>
#include <crypto/cmac.h>
#include <crypto/key_wrap.h>

// ieee80211_crypto.c: the KDF of 802.11 with SHA-256
void ieee80211_kdf(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t);

namespace ItlFt {

constexpr uint16_t kAuthAlgorithm = 2;
constexpr uint8_t kMobilityDomain = 54, kFastTransition = 55, kRsn = 48;
constexpr size_t kMdeSize = 5, kFteFixed = 82, kNameSize = 16, kKeySize = 32;
constexpr unsigned kMaxRequest = kMdeSize + 2 + kFteFixed + 2 + 6 + 2 + 48;     // what add*() below append at most

struct Domain {
    uint8_t mde[kMdeSize];      // its Mobility Domain element, mde[0] 0: none
    bool same(const Domain &o) const { return mde[0] && o.mde[0] && memcmp(mde + 2, o.mde + 2, 2) == 0; }
};

// The holder of PMK-R0 and the names that go into it.
struct Holder {
    uint8_t length;             // 1 to 48, 0: none
    uint8_t id[48];
};

struct Keys {
    uint8_t r0Name[kNameSize], r1Name[kNameSize];
    uint8_t ptk[48];            // KCK, KEK, TK
};

struct GroupKey {
    bool present;
    uint8_t id;
    uint8_t sequence[8];
    uint8_t length;
    uint8_t key[32];
};

struct Element {                // of a frame, checked to be whole
    const uint8_t *data;        // from its ID on
    size_t size;                // with ID and length, 0: absent
};

inline Element find(const uint8_t *elements, size_t length, uint8_t id)
{
    while (length >= 2 && size_t(elements[1]) + 2 <= length) {
        if (elements[0] == id)
            return {elements, size_t(elements[1]) + 2};
        length -= size_t(elements[1]) + 2;
        elements += size_t(elements[1]) + 2;
    }
    return {nullptr, 0};
}

inline bool readDomain(const uint8_t *elements, size_t length, Domain *out)
{
    const Element e = find(elements, length, kMobilityDomain);
    memset(out, 0, sizeof(*out));
    if (e.size != kMdeSize)
        return false;
    memcpy(out->mde, e.data, kMdeSize);
    return true;
}

// A Fast Transition element.
struct Fast {
    unsigned protectedCount;    // elements the MIC covers
    const uint8_t *mic, *anonce, *snonce;
    Holder r0;
    bool hasR1;
    uint8_t r1[6];
    Element group, integrity;   // the GTK and IGTK subelements' bodies, `size` 0: absent
};

inline bool readFast(const Element &e, Fast *out)
{
    memset(out, 0, sizeof(*out));
    if (e.size < 2 + kFteFixed || e.data[0] != kFastTransition)
        return false;
    out->protectedCount = e.data[3];
    out->mic = e.data + 4;
    out->anonce = e.data + 20;
    out->snonce = e.data + 52;
    const uint8_t *at = e.data + 2 + kFteFixed;
    size_t left = e.size - 2 - kFteFixed;
    while (left >= 2 && size_t(at[1]) + 2 <= left) {
        const uint8_t *body = at + 2;
        const uint8_t size = at[1];
        switch (at[0]) {
        case 1:
            if (size != 6)
                return false;
            memcpy(out->r1, body, 6);
            out->hasR1 = true;
            break;
        case 2:
            out->group = {body, size};
            break;
        case 3:
            if (size < 1 || size > sizeof(out->r0.id))
                return false;
            out->r0.length = size;
            memcpy(out->r0.id, body, size);
            break;
        case 4:
            out->integrity = {body, size};
            break;
        }
        left -= size_t(size) + 2;
        at += size_t(size) + 2;
    }
    return left == 0;
}

inline void sha256(const char *label, const uint8_t *a, size_t aSize, const uint8_t *b, size_t bSize, const uint8_t *c,
                   size_t cSize, uint8_t out[kNameSize])
{
    SHA2_CTX ctx;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256Init(&ctx);
    SHA256Update(&ctx, reinterpret_cast<const uint8_t *>(label), strlen(label));
    SHA256Update(&ctx, a, aSize);
    if (bSize)
        SHA256Update(&ctx, b, bSize);
    if (cSize)
        SHA256Update(&ctx, c, cSize);
    SHA256Final(digest, &ctx);
    memcpy(out, digest, kNameSize);
}

inline void kdf(const uint8_t key[kKeySize], const char *label, const uint8_t *context, size_t contextSize, uint8_t *out,
                size_t size)
{
    ieee80211_kdf(key, kKeySize, reinterpret_cast<const uint8_t *>(label), strlen(label), context, contextSize, out, size);
}

// PMK-R0 and its name.
inline void deriveR0(const uint8_t psk[kKeySize], const uint8_t *ssid, size_t ssidSize, const Domain &domain,
                     const Holder &holder, const uint8_t own[6], uint8_t r0[kKeySize], uint8_t name[kNameSize])
{
    uint8_t context[1 + 32 + 2 + 1 + 48 + 6], data[48];
    size_t n = 0;
    if (ssidSize > 32)
        ssidSize = 32;
    context[n++] = uint8_t(ssidSize);
    memcpy(context + n, ssid, ssidSize); n += ssidSize;
    memcpy(context + n, domain.mde + 2, 2); n += 2;
    context[n++] = holder.length;
    memcpy(context + n, holder.id, holder.length); n += holder.length;
    memcpy(context + n, own, 6); n += 6;
    kdf(psk, "FT-R0", context, n, data, sizeof(data));
    memcpy(r0, data, kKeySize);
    sha256("FT-R0N", data + kKeySize, 16, nullptr, 0, nullptr, 0, name);
    explicit_bzero(data, sizeof(data));
}

// PMK-R1's name and the session keys for the access point `bssid`, whose R1KH is `r1Holder`.
inline void deriveSession(const uint8_t r0[kKeySize], const uint8_t r1Holder[6], const uint8_t own[6], const uint8_t bssid[6],
                          const uint8_t anonce[32], const uint8_t snonce[32], Keys *keys)
{
    uint8_t context[76], r1[kKeySize];
    memcpy(context, r1Holder, 6);
    memcpy(context + 6, own, 6);
    kdf(r0, "FT-R1", context, 12, r1, sizeof(r1));
    sha256("FT-R1N", keys->r0Name, kNameSize, r1Holder, 6, own, 6, keys->r1Name);
    memcpy(context, snonce, 32);
    memcpy(context + 32, anonce, 32);
    memcpy(context + 64, bssid, 6);
    memcpy(context + 70, own, 6);
    kdf(r1, "FT-PTK", context, sizeof(context), keys->ptk, sizeof(keys->ptk));
    explicit_bzero(r1, sizeof(r1));
}

// The MIC of a reassociation request (sequence 5) or response (6) over its RSN, MD and FT elements.
inline void mic(const uint8_t kck[16], const uint8_t own[6], const uint8_t bssid[6], uint8_t sequence, const Element &rsn,
                const Element &mde, const Element &fte, uint8_t out[16])
{
    static const uint8_t zero[16] = {};
    AES_CMAC_CTX ctx;
    AES_CMAC_Init(&ctx);
    AES_CMAC_SetKey(&ctx, kck);
    AES_CMAC_Update(&ctx, own, 6);
    AES_CMAC_Update(&ctx, bssid, 6);
    AES_CMAC_Update(&ctx, &sequence, 1);
    AES_CMAC_Update(&ctx, rsn.data, u_int(rsn.size));
    AES_CMAC_Update(&ctx, mde.data, u_int(mde.size));
    AES_CMAC_Update(&ctx, fte.data, 4);
    AES_CMAC_Update(&ctx, zero, sizeof(zero));
    AES_CMAC_Update(&ctx, fte.data + 20, u_int(fte.size - 20));
    AES_CMAC_Final(out, &ctx);
    explicit_bzero(&ctx, sizeof(ctx));
}

// Appends the MD element and, after it, an FT element: for the authentication request with `anonce` and `r1` null, for the
// reassociation request with both. The MIC is left 0. Returns the end.
inline uint8_t *add(uint8_t *at, const Domain &domain, const uint8_t *anonce, const uint8_t snonce[32], const Holder &holder,
                    const uint8_t *r1)
{
    memcpy(at, domain.mde, kMdeSize);
    at += kMdeSize;
    uint8_t *const element = at;
    memset(at, 0, 2 + kFteFixed);
    at[0] = kFastTransition;
    if (anonce) {
        at[3] = 3;
        memcpy(at + 20, anonce, 32);
    }
    memcpy(at + 52, snonce, 32);
    at += 2 + kFteFixed;
    if (r1) {
        *at++ = 1;
        *at++ = 6;
        memcpy(at, r1, 6);
        at += 6;
    }
    *at++ = 3;
    *at++ = holder.length;
    memcpy(at, holder.id, holder.length);
    at += holder.length;
    element[1] = uint8_t(at - element - 2);
    return at;
}

// Where an RSN element's list of PMKIDs is. False: it ends before that field, or is cut short.
inline bool pmkids(const Element &rsn, size_t *countAt, unsigned *count)
{
    size_t at = 2 + 2 + 4;
    if (rsn.size < at)
        return false;
    for (int list = 0; list < 2; list++) {
        if (rsn.size < at + 2)
            return false;
        at += 2 + size_t(rsn.data[at] | rsn.data[at + 1] << 8) * 4;
    }
    at += 2;                                    // capabilities
    if (rsn.size < at + 2)
        return false;
    *countAt = at;
    *count = unsigned(rsn.data[at] | rsn.data[at + 1] << 8);
    return size_t(*count) * kNameSize + at + 2 <= rsn.size;
}

inline bool names(const Element &rsn, const uint8_t name[kNameSize])
{
    size_t at;
    unsigned count;
    return pmkids(rsn, &at, &count) && count == 1 && memcmp(rsn.data + at + 2, name, kNameSize) == 0;
}

// Whether `rsn` is the access point's own element from its beacon with nothing but PMK-R1's name added.
inline bool sameButName(const Element &rsn, const Element &beacon, const uint8_t name[kNameSize])
{
    size_t at, beaconAt;
    unsigned count, beaconCount;
    if (!names(rsn, name) || !pmkids(rsn, &at, &count) || beacon.size < 2 || rsn.data[0] != beacon.data[0])
        return false;
    const uint8_t *rest = rsn.data + at + 2 + kNameSize;
    const size_t restSize = rsn.size - (at + 2 + kNameSize);
    if (pmkids(beacon, &beaconAt, &beaconCount))
        return beaconAt == at && beaconCount == 0 && memcmp(rsn.data + 2, beacon.data + 2, at - 2) == 0 &&
            beacon.size - (at + 2) == restSize && memcmp(rest, beacon.data + at + 2, restSize) == 0;
    // It ended with the capabilities, or before them: then two empty octets came in.
    if (restSize != 0 || (beacon.size != at && beacon.size != at - 2) ||
        memcmp(rsn.data + 2, beacon.data + 2, beacon.size - 2) != 0)
        return false;
    return beacon.size == at || (rsn.data[at - 2] == 0 && rsn.data[at - 1] == 0);
}

inline bool unwrap(const uint8_t kek[16], const uint8_t *wrapped, size_t size, uint8_t length, uint8_t *out)
{
    uint8_t clear[40];
    aes_key_wrap_ctx ctx;
    if (size < 24 || size > sizeof(clear) + 8 || size % 8 || length > size - 8 || length > 32)
        return false;
    aes_key_wrap_set_key(&ctx, kek, 16);
    const bool ok = aes_key_unwrap(&ctx, wrapped, clear, (size - 8) / 8) == 0;
    if (ok)
        memcpy(out, clear, length);
    explicit_bzero(clear, sizeof(clear));
    explicit_bzero(&ctx, sizeof(ctx));
    return ok;
}

inline bool readGroup(const Element &e, const uint8_t kek[16], GroupKey *out)
{
    if (e.size < 11)
        return false;
    out->id = e.data[0] & 3;
    out->length = e.data[2];
    memcpy(out->sequence, e.data + 3, 8);
    return out->present = unwrap(kek, e.data + 11, e.size - 11, out->length, out->key);
}

inline bool readIntegrity(const Element &e, const uint8_t kek[16], GroupKey *out)
{
    if (e.size < 9 || e.data[1] || (e.data[0] != 4 && e.data[0] != 5) || e.data[8] != 16)
        return false;
    out->id = e.data[0];
    out->length = 16;
    memcpy(out->sequence, e.data + 2, 6);
    return out->present = unwrap(kek, e.data + 9, e.size - 9, 16, out->key);
}

// What the Mac knows about the mobility domain, and the move in progress.
struct State {
    bool enabled;               // -itlwmft
    // From the association with the first access point
    bool known;
    Domain domain;
    Holder holder;
    uint8_t own[6], ssidSize, ssid[32];
    // The move
    bool moving;                // the next join is one (ieee80211_node_switch_bss)
    bool fast;                  // it goes by fast transition
    bool ready;                 // the reassociation was answered: the keys wait to be installed
    uint8_t from[6];
    uint8_t snonce[32], anonce[32], r1[6];
    Keys keys;
    GroupKey group, integrity;
    // The access point's MD and FT elements of the association, which message 2 of a four-way handshake repeats
    uint8_t echo[kMdeSize + 257];
    uint16_t echoSize;
    uint32_t tries, moves, refusals;

    void forget() { known = false; end(); }
    void end()
    {
        moving = fast = ready = false;
        explicit_bzero(&keys, sizeof(keys));
        explicit_bzero(&group, sizeof(group));
        explicit_bzero(&integrity, sizeof(integrity));
    }
    bool sameNetwork(const uint8_t *name, size_t size, const uint8_t address[6]) const
    {
        return known && size == ssidSize && memcmp(name, ssid, size) == 0 && memcmp(address, own, 6) == 0;
    }
    void deriveName(const uint8_t *psk, uint8_t r0[kKeySize])
    {
        deriveR0(psk, ssid, ssidSize, domain, holder, own, r0, keys.r0Name);
    }
    void derive(const uint8_t *psk, const uint8_t bssid[6])
    {
        uint8_t r0[kKeySize];
        deriveName(psk, r0);
        deriveSession(r0, r1, own, bssid, anonce, snonce, &keys);
        explicit_bzero(r0, sizeof(r0));
    }

    // The association response of a first association: who holds the keys. `elements` are the frame's.
    bool associated(const uint8_t *elements, size_t length, const Domain &beacon, const uint8_t *name, size_t size,
                    const uint8_t address[6])
    {
        Domain d;
        Fast f;
        const Element fte = find(elements, length, kFastTransition);
        known = false;
        if (size > sizeof(ssid) || !readDomain(elements, length, &d) || !d.same(beacon) || !readFast(fte, &f) || !f.r0.length ||
            !f.hasR1)
            return false;
        domain = d;
        holder = f.r0;
        memcpy(r1, f.r1, sizeof(r1));
        memcpy(own, address, 6);
        ssidSize = uint8_t(size);
        memcpy(ssid, name, size);
        keep(d, fte);
        return known = true;
    }
    void keep(const Domain &d, const Element &fte)
    {
        memcpy(echo, d.mde, kMdeSize);
        memcpy(echo + kMdeSize, fte.data, fte.size);
        echoSize = uint16_t(kMdeSize + fte.size);
    }

    // The new access point's answer to the authentication request.
    bool answered(const uint8_t *elements, size_t length, const uint8_t *psk, const uint8_t bssid[6])
    {
        Domain d;
        Fast f;
        if (!fast || !readDomain(elements, length, &d) || !d.same(domain) ||
            !names(find(elements, length, kRsn), keys.r0Name) || !readFast(find(elements, length, kFastTransition), &f) ||
            memcmp(f.snonce, snonce, sizeof(snonce)) != 0 || f.r0.length != holder.length ||
            memcmp(f.r0.id, holder.id, holder.length) != 0 || !f.hasR1)
            return false;
        memcpy(anonce, f.anonce, sizeof(anonce));
        memcpy(r1, f.r1, sizeof(r1));
        derive(psk, bssid);
        return true;
    }

    // Its answer to the reassociation request. `integrityWanted`: management frames are protected.
    bool reassociated(const uint8_t *elements, size_t length, const uint8_t bssid[6], size_t groupKeySize, bool integrityWanted)
    {
        Domain d;
        Fast f;
        uint8_t expected[16];
        const Element rsn = find(elements, length, kRsn), mde = find(elements, length, kMobilityDomain),
            fte = find(elements, length, kFastTransition);
        ready = false;
        if (!fast || !readDomain(elements, length, &d) || !d.same(domain) || !names(rsn, keys.r1Name) || !readFast(fte, &f) ||
            f.protectedCount != 3)
            return false;
        mic(keys.ptk, own, bssid, 6, rsn, mde, fte, expected);
        if (timingsafe_bcmp(expected, f.mic, sizeof(expected)) != 0 || memcmp(f.anonce, anonce, sizeof(anonce)) != 0 ||
            memcmp(f.snonce, snonce, sizeof(snonce)) != 0 || f.r0.length != holder.length ||
            memcmp(f.r0.id, holder.id, holder.length) != 0 || !f.hasR1 || memcmp(f.r1, r1, sizeof(r1)) != 0)
            return false;
        if (!readGroup(f.group, keys.ptk + 16, &group) || group.length != groupKeySize ||
            (integrityWanted && !readIntegrity(f.integrity, keys.ptk + 16, &integrity)))
            return false;
        keep(d, fte);
        return ready = true;
    }
};

}  // namespace ItlFt
