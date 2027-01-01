#!/usr/bin/env python3
"""802.11r with a password (ItlFt.hpp), with the driver's own crypto: the key hierarchy and the MICs against values computed
apart from it, whole moves with a model of an access point, and answers that were cut, changed or made up."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
net = root / "itl80211/openbsd/net80211"
crypto = (net / "ieee80211_crypto.c").read_text()
at = crypto.index("\nieee80211_kdf(const u_int8_t *key") + 1
kdf = "void\n" + crypto[at:crypto.index("\n}\n", at) + 3]
# In the driver: the switch says it is a move, the first frame goes out as fast transition, a refusal ends in the usual
# authentication, the reassociation names the old access point, and the port opens in the RUN state only.
node, out, proto, inp, pae = ((net / ("ieee80211_" + n)).read_text() for n in ("node.c", "output.c", "proto.c", "input.c", "pae_input.c"))
assert node.index("ic->ic_ft.moving = true;") < node.index("ieee80211_node_join_bss(ic, selbs); /* frees arg")
assert node.index("ieee80211_choose_rsnparams(ic);\n    else") < node.index("    ieee80211_ft_begin(ic, ni);\n")
assert "ic->ic_ft.fast ? ic->ic_ft.from : ic->ic_bss->ni_bssid" in out
refused = proto[proto.index("\nieee80211_auth_ft("):]
assert refused.index("ft->end();") < refused.index("IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH, IEEE80211_AUTH_OPEN_REQUEST)")
assert proto.count("ieee80211_ft_install(ic, ni)") == 1
assert proto.index("case IEEE80211_S_ASSOC:		/* infra mode */") < proto.index("ieee80211_ft_install(ic, ni)")
assert inp.index("ic->ic_ft.enabled) {\n        ieee80211_auth_ft(") < inp.index("/* only \"open\" auth mode is supported */")
assert pae.count("ieee80211_sta_derive_ptk(ic, ni,") == 2

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
#include <vector>
#include <sys/types.h>
#include <crypto/sha1.h>
#include <crypto/hmac.h>
#define htole16(x) uint16_t(x)
#define NBBY 8
#include <ItlFt.hpp>
@KDF@
using namespace ItlFt;
typedef std::vector<uint8_t> Bytes;
static Bytes hex(const char *s) { Bytes b; for (; *s; s += 2) { unsigned v; sscanf(s, "%2x", &v); b.push_back(uint8_t(v)); } return b; }
static std::mt19937 rng(5);
static void put(Bytes &b, const Bytes &a) { b.insert(b.end(), a.begin(), a.end()); }
static void put(Bytes &b, const uint8_t *p, size_t n) { b.insert(b.end(), p, p + n); }

static const uint8_t own[6] = {2, 0, 0, 0, 0, 0x11}, holder1[6] = {2, 0, 0, 0, 0, 0x22}, bssid[6] = {2, 0, 0, 0, 0, 0x33};
static const char ssid[] = "Forbidden 11r", r0kh[] = "nas1.example";
static const size_t ssidSize = sizeof(ssid) - 1, r0khSize = sizeof(r0kh) - 1;
static Bytes psk;

static Bytes rsn(const uint8_t *name, bool pmf = true) {
    Bytes b = {48, 0, 1, 0, 0, 0xf, 0xac, 4, 1, 0, 0, 0xf, 0xac, 4, 1, 0, 0, 0xf, 0xac, 4, uint8_t(pmf ? 0x80 : 0), 0};
    if (name) { b.push_back(1); b.push_back(0); put(b, name, 16); } else if (pmf) { b.push_back(0); b.push_back(0); }
    if (pmf) put(b, {0, 0xf, 0xac, 6});
    b[1] = uint8_t(b.size() - 2);
    return b;
}
static const Bytes mde = {54, 3, 0xa1, 0xb2, 1};

// The access point: it has PMK-R0 only from the first association's keys, and makes everything itself.
struct AccessPoint {
    uint8_t bssid[6], r1[6], anonce[32], snonce[32], r0Name[16], r1Name[16], ptk[48], gtk[16], igtk[16];
    Bytes fte(const uint8_t *mic, unsigned count, const Bytes &extra) {
        Bytes b = {55, 0, 0, uint8_t(count)};
        static const uint8_t zero[16] = {};
        put(b, mic ? mic : zero, 16); put(b, anonce, 32); put(b, snonce, 32);
        put(b, {1, 6}); put(b, r1, 6); put(b, {3, uint8_t(r0khSize)}); put(b, reinterpret_cast<const uint8_t *>(r0kh), r0khSize);
        put(b, extra); b[1] = uint8_t(b.size() - 2); return b;
    }
    void keys() {
        Keys k; uint8_t r0[32]; Domain d; memcpy(d.mde, mde.data(), 5); Holder h = {uint8_t(r0khSize), {}}; memcpy(h.id, r0kh, r0khSize);
        deriveR0(psk.data(), reinterpret_cast<const uint8_t *>(ssid), ssidSize, d, h, own, r0, k.r0Name);
        deriveSession(r0, r1, own, bssid, anonce, snonce, &k);
        memcpy(r0Name, k.r0Name, 16); memcpy(r1Name, k.r1Name, 16); memcpy(ptk, k.ptk, 48);
    }
    static Bytes wrap(const uint8_t *kek, const uint8_t *key) { aes_key_wrap_ctx c; aes_key_wrap_set_key_wrap_only(&c, kek, 16); Bytes w(24); aes_key_wrap(&c, key, 2, w.data()); return w; }
    Bytes authentication() { keys(); Bytes b = rsn(r0Name); put(b, mde); put(b, fte(nullptr, 0, {})); return b; }
    Bytes groupKeys() {
        Bytes b = {2, 35, 1, 0, 16, 9, 8, 7, 6, 5, 4, 0, 0}; put(b, wrap(ptk + 16, gtk));
        put(b, {4, 33, 4, 0, 1, 2, 3, 0, 0, 0, 16}); put(b, wrap(ptk + 16, igtk)); return b;
    }
    Bytes reassociation(unsigned count = 3, const Bytes *keysIn = nullptr) {
        const Bytes r = rsn(r1Name), f = fte(nullptr, count, keysIn ? *keysIn : groupKeys());
        uint8_t m[16]; mic(ptk, own, bssid, 6, {r.data(), r.size()}, {mde.data(), mde.size()}, {f.data(), f.size()}, m);
        Bytes b = r; put(b, mde); put(b, fte(m, count, keysIn ? *keysIn : groupKeys())); return b;
    }
};
static AccessPoint accessPoint(uint8_t n) {
    AccessPoint a; for (auto p : {a.bssid, a.r1}) { p[0] = 2; for (int i = 1; i < 6; i++) p[i] = n; }
    a.r1[1] ^= 0x40;
    for (auto &b : a.anonce) b = uint8_t(rng()); for (auto &b : a.gtk) b = uint8_t(rng()); for (auto &b : a.igtk) b = uint8_t(rng());
    return a;
}

int main() {
    psk = hex("fcc42269e96b118b7df4e685f55dd80d0f7cd4fe223ab79e064aa839cb1ebe0b");     // PBKDF2 of "correct horse" and the SSID
    uint8_t an[32], sn[32], r0[32];
    for (int i = 0; i < 32; i++) { an[i] = uint8_t(i * 7 + 1); sn[i] = uint8_t(i * 5 + 3); }
    Domain domain; memcpy(domain.mde, mde.data(), 5);
    Holder holder = {uint8_t(r0khSize), {}}; memcpy(holder.id, r0kh, r0khSize);
    Keys keys;
    deriveR0(psk.data(), reinterpret_cast<const uint8_t *>(ssid), ssidSize, domain, holder, own, r0, keys.r0Name);
    deriveSession(r0, holder1, own, bssid, an, sn, &keys);
    const auto is = [](const uint8_t *p, const char *h) { const Bytes b = hex(h); return memcmp(p, b.data(), b.size()) == 0; };
    assert(is(r0, "5b9bdfb3bae3be1afc7299c93f4e1724611d4a512bae3d62a382c689d1db880b"));
    assert(is(keys.r0Name, "904542b9af4e61d2c71289928f824fc9") && is(keys.r1Name, "212845ca0c87a5aa7a9bba10214d3388"));
    assert(is(keys.ptk, "f7c2c9571773c7667393b92e520e4fe0577cbe5cb5c8bcfc4a41b285093f12aba73b3dc07aa72554baff5e3ac131e27f"));
    // The reassociation request as the driver writes it
    const Bytes r = rsn(keys.r1Name);
    uint8_t frame[kMaxRequest], m[16];
    const size_t size = size_t(add(frame, domain, an, sn, holder, holder1) - frame);
    assert(size == 5 + 2 + 82 + 8 + 2 + r0khSize && frame[6] == size - 7);
    mic(keys.ptk, own, bssid, 5, {r.data(), r.size()}, {frame, 5}, {frame + 5, size - 5}, m);
    assert(is(m, "61640a8e8c021fe7d001bfd4020d2b8b"));
    memcpy(frame + 5 + 4, m, 16);       // what is in the field doesn't matter
    mic(keys.ptk, own, bssid, 6, {r.data(), r.size()}, {frame, 5}, {frame + 5, size - 5}, m);
    assert(is(m, "70d2e1469eb112cbd77fb70cd16bb475"));
    const Bytes wrapped = hex("a1f2285db91421b30356f58fca8260fa6979809a410a2648");
    uint8_t key[32];
    assert(unwrap(keys.ptk + 16, wrapped.data(), 24, 16, key)); for (int i = 0; i < 16; i++) assert(key[i] == (i ^ 0x5a));
    assert(!unwrap(keys.ptk, wrapped.data(), 24, 16, key) && !unwrap(keys.ptk + 16, wrapped.data(), 24, 17, key) && !unwrap(keys.ptk + 16, wrapped.data(), 23, 16, key));

    // The first association, then moves from one access point to the next.
    State state = {}; state.enabled = true;
    AccessPoint first = accessPoint(1); memset(first.anonce, 0, 32); memset(first.snonce, 0, 32);
    Bytes answer = {1, 1, 0x8c}; put(answer, mde); put(answer, first.fte(nullptr, 0, {}));
    const uint8_t *name = reinterpret_cast<const uint8_t *>(ssid);
    Domain other = domain; other.mde[2] ^= 1;
    assert(!state.associated(answer.data(), answer.size(), other, name, ssidSize, own) && !state.known);
    assert(!state.associated(answer.data(), 8, domain, name, ssidSize, own));
    assert(state.associated(answer.data(), answer.size(), domain, name, ssidSize, own) && state.echoSize == answer.size() - 3 &&
           memcmp(state.echo, &answer[3], state.echoSize) == 0);
    assert(state.sameNetwork(name, ssidSize, own) && !state.sameNetwork(name, ssidSize - 1, own) && !state.sameNetwork(name, ssidSize, bssid));
    // Its four-way handshake
    memcpy(state.anonce, an, 32); memcpy(state.snonce, sn, 32); state.derive(psk.data(), first.bssid);
    memcpy(first.anonce, an, 32); memcpy(first.snonce, sn, 32); first.keys();
    assert(!memcmp(first.ptk, state.keys.ptk, 48) && !memcmp(first.r1Name, state.keys.r1Name, 16));

    for (int move = 0; move < 60; move++) {
        AccessPoint ap = accessPoint(uint8_t(2 + move));
        const auto begin = [&] { state.end(); state.fast = true; for (auto &b : state.snonce) b = uint8_t(rng()); uint8_t s[32]; state.deriveName(psk.data(), s); memcpy(ap.snonce, state.snonce, 32); };
        begin();
        // what the access point reads in the first frame
        uint8_t request[kMaxRequest]; const size_t n = size_t(add(request, state.domain, nullptr, state.snonce, state.holder, nullptr) - request);
        Fast f; assert(readFast(find(request, n, 55), &f) && f.protectedCount == 0 && !f.hasR1 && f.r0.length == r0khSize && !memcmp(f.snonce, state.snonce, 32));
        const Bytes good = ap.authentication();
        assert(!memcmp(ap.r0Name, state.keys.r0Name, 16));
        for (int bad = 0; bad < 200; bad++) {       // a changed octet: refused, or it was one that says nothing
            Bytes b = good; const size_t i = rng() % b.size(); b[i] ^= uint8_t(1 << rng() % 8); if (rng() % 4 == 0) b.resize(rng() % b.size());
            State s = state; Bytes exact(b);
            if (s.answered(exact.data(), exact.size(), psk.data(), ap.bssid)) assert(!memcmp(s.snonce, state.snonce, 32) && s.domain.same(state.domain));
        }
        assert(state.answered(good.data(), good.size(), psk.data(), ap.bssid));
        assert(!memcmp(state.keys.ptk, ap.ptk, 48) && !memcmp(state.keys.r1Name, ap.r1Name, 16));
        const Bytes end = ap.reassociation();
        for (int bad = 0; bad < 300; bad++) {       // every octet is covered by the MIC, but the ones of no element
            Bytes b = end; const size_t i = rng() % b.size(); b[i] ^= uint8_t(1 << rng() % 8); if (rng() % 4 == 0) b.resize(rng() % b.size());
            State s = state; assert(!s.reassociated(b.data(), b.size(), ap.bssid, 16, true) && !s.ready);
        }
        { State s = state; assert(!s.reassociated(end.data(), end.size(), bssid, 16, true)); }                 // for another address
        { State s = state; const Bytes b = ap.reassociation(2); assert(!s.reassociated(b.data(), b.size(), ap.bssid, 16, true)); }
        { State s = state; const Bytes none; const Bytes b = ap.reassociation(3, &none); assert(!s.reassociated(b.data(), b.size(), ap.bssid, 16, false)); }
        { State s = state; Bytes g = ap.groupKeys(); g.resize(37); const Bytes b = ap.reassociation(3, &g);     // no IGTK
          assert(!s.reassociated(b.data(), b.size(), ap.bssid, 16, true) && s.reassociated(b.data(), b.size(), ap.bssid, 16, false) && !s.integrity.present); }
        assert(state.reassociated(end.data(), end.size(), ap.bssid, 16, true) && state.ready);
        assert(state.group.id == 1 && !memcmp(state.group.key, ap.gtk, 16) && state.group.sequence[0] == 9 && state.integrity.id == 4 && !memcmp(state.integrity.key, ap.igtk, 16) && state.integrity.sequence[2] == 3);
        State again = state; again.fast = false; assert(!again.reassociated(end.data(), end.size(), ap.bssid, 16, true));
        assert(state.known);
    }
    state.end(); assert(!state.fast && !state.ready && state.known); state.forget(); assert(!state.known);

    // Message 3: the beacon's element with the key's name, as the access point writes it, for each kind of element
    const uint8_t *nm = keys.r1Name;
    const Bytes caps0 = {48, 20, 1, 0, 0, 0xf, 0xac, 4, 1, 0, 0, 0xf, 0xac, 4, 1, 0, 0, 0xf, 0xac, 4, 0, 0};
    const Bytes none(caps0.begin(), caps0.end() - 2);
    for (int kind = 0; kind < 4; kind++) {
        Bytes beacon = kind == 0 ? caps0 : kind == 1 ? rsn(nullptr) : kind == 2 ? none : rsn(nullptr, false), three = kind == 1 ? rsn(nm) : rsn(nm, false);
        beacon[1] = uint8_t(beacon.size() - 2);
        const auto same = [&](const Bytes &a) { return sameButName({a.data(), a.size()}, {beacon.data(), beacon.size()}, nm); };
        assert(same(three) && !same(beacon));
        for (size_t i = 0; i < three.size(); i++) { if (i == 1) continue; Bytes b = three; b[i] ^= 1; assert(!same(b)); }
        for (size_t i = 2; i < three.size(); i++) { Bytes b(three.begin(), three.begin() + long(i)); b[1] = uint8_t(i - 2); assert(!same(b)); }
    }
    puts("802.11r with a password: passed (host only)");
}
"""
shims = {"sys/param.h": "", "sys/systm.h": "#pragma once\n#include <string.h>\n#include <strings.h>\n#include <stdint.h>\n#include <sys/types.h>\n",
         "sys/endian.h": "", "sys/_endian.h": "", "IOKit/IOLib.h": "", "types.h": ""}
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-ft-") as directory:
    base = Path(directory)
    for name, text in shims.items():
        (base / name).parent.mkdir(parents=True, exist_ok=True)
        (base / name).write_text(text or "#pragma once\n#include <sys/systm.h>\n")
    # The SDK's <sys/wait.h> needs the byte order from this one (Xcode 16.2's declares both layouts without it).
    (base / "sys/_endian.h").write_text("#include_next <sys/_endian.h>\n")
    (base / "extra.h").write_text("""#pragma once
#include <string.h>
#include <stdint.h>
#include <sys/types.h>
#ifndef __APPLE__
#include <endian.h>
#endif
typedef uint8_t u8;
#undef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#ifndef _OSSwapInt64
#define _OSSwapInt64(x) __builtin_bswap64(x)
#define _OSSwapInt32(x) __builtin_bswap32(x)
#endif
#ifndef htobe64
#define htobe64(x) __builtin_bswap64(x)
#endif
#ifndef __bounded__
#define __bounded__(...)
#endif
#ifndef __packed
#define __packed __attribute__((packed))
#endif
static inline void itlTestZero(void *p, size_t n) { memset(p, 0, n); }
#define explicit_bzero itlTestZero
""")
    (base / "compare.cpp").write_text("#include <stddef.h>\nint timingsafe_bcmp(const void *a, const void *b, size_t n) { const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b; int r = 0; while (n--) r |= *x++ ^ *y++; return r != 0; }\n")
    test, output = base / "test.cpp", base / "test"
    test.write_text(program.replace("@KDF@", kdf))
    sources = [str(root / "itl80211/openbsd/crypto" / (n + ".c")) for n in ("aes", "cmac", "key_wrap", "sha2", "hmac", "sha1", "md5")]
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-x", "c++", "-include", str(base / "extra.h"), "-I" + str(base),
                    "-I" + str(root / "include"), "-I" + str(root / "itl80211/openbsd"), "-fsanitize=address,undefined",
                    "-fno-sanitize=alignment,shift", str(test), str(base / "compare.cpp"), *sources, "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
