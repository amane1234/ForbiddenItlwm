// Compares ForbiddenCoreRust's net80211 parsers with the C they replaced (verbatim copies: tests/RsnReference.hpp and
// the key data loops below) on generated and damaged input, under ASan/UBSan: the RSN element parser
// (itl_rsn_parse_body) and the key data walk of the EAPOL-Key handlers (itl_keydata_scan).
#include "IeReference.hpp"
#include <ItlCore.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <vector>

static uint64_t state = 0x2545f4914f6cdd1dull;
static uint32_t rnd() { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return uint32_t(state >> 16); }
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }
typedef std::vector<uint8_t> Bytes;
static void put16(Bytes &b, unsigned v) { b.push_back(uint8_t(v)); b.push_back(uint8_t(v >> 8)); }
static void suite(Bytes &b) {
    // mostly real suites, sometimes junk
    static const uint8_t oui[3][3] = {{0x00, 0x0f, 0xac}, {0x00, 0x50, 0xf2}, {0x12, 0x34, 0x56}};
    const uint8_t *o = oui[below(10) < 6 ? 0 : (below(4) ? 1 : 2)];
    b.push_back(o[0]); b.push_back(o[1]); b.push_back(o[2]);
    b.push_back(below(5) ? uint8_t(below(10)) : uint8_t(rnd()));
}

static unsigned long checks, success, failures[64];
static ieee80211_cipher enum_sentinel() { return ieee80211_cipher(0x15); }

// ---------- RSN element ----------
static Bytes randomRsn() {
    Bytes b;
    put16(b, below(40) ? 1 : below(4));
    if (below(10) == 0) return b;
    suite(b);
    if (below(10) == 0) return b;
    unsigned m = below(8) ? below(4) : below(70000);
    put16(b, m);
    for (unsigned i = 0; i < (m > 6 ? below(8) : m); ++i) suite(b);
    if (below(10) == 0) return b;
    unsigned n = below(8) ? below(4) : below(70000);
    put16(b, n);
    for (unsigned i = 0; i < (n > 6 ? below(8) : n); ++i) suite(b);
    if (below(10) == 0) return b;
    put16(b, rnd());
    if (below(10) == 0) return b;
    unsigned s = below(6) ? below(4) : (below(2) ? 256 + below(4) : below(70000));
    put16(b, s);
    for (unsigned i = 0; i < (s > 6 ? below(8) : s); ++i) for (int j = 0; j < 16; ++j) b.push_back(uint8_t(rnd()));
    if (below(10) == 0) return b;
    suite(b);
    if (below(3) == 0) for (unsigned i = below(10); i; --i) b.push_back(uint8_t(rnd()));
    return b;
}

static void testRsn() {
    Bytes b = randomRsn();
    if (below(4) == 0) b.resize(below(unsigned(b.size() + 1)));
    if (below(5) == 0 && !b.empty()) b[below(unsigned(b.size()))] = uint8_t(rnd());
    if (b.size() < 2) b.resize(2, 0);   // the C reads two bytes of version unconditionally; callers guarantee them
    uint8_t *frm = static_cast<uint8_t *>(malloc(b.size()));
    memcpy(frm, b.data(), b.size());
    ieee80211_rsnparams a, c;
    // a sentinel in every field (valid enum values only, so the sanitizer accepts reading them back)
    memset(&a, 0x5a, sizeof(a));
    a.rsn_groupcipher = a.rsn_groupmgmtcipher = enum_sentinel();
    a.rsn_pmkids = nullptr;
    c = a;
    ieee80211com ic;
    int ra = ieee80211_parse_rsn_body(&ic, frm, u_int(b.size()), &a);
    int rb = itl_rsn_parse_body({frm, uint32_t(b.size())}, reinterpret_cast<itl_rsn_params *>(&c));
    assert(ra == rb);
    // every field, including the ones the parse did not reach (those keep the caller's value in both)
    assert(a.rsn_nakms == c.rsn_nakms && a.rsn_akms == c.rsn_akms && a.rsn_nciphers == c.rsn_nciphers &&
           a.rsn_ciphers == c.rsn_ciphers && a.rsn_groupcipher == c.rsn_groupcipher &&
           a.rsn_groupmgmtcipher == c.rsn_groupmgmtcipher && a.rsn_caps == c.rsn_caps &&
           a.rsnxe_caps == c.rsnxe_caps && a.rsn_npmkids == c.rsn_npmkids && a.rsn_pmkids == c.rsn_pmkids);
    if (a.rsn_pmkids) assert(a.rsn_pmkids >= frm && a.rsn_pmkids + a.rsn_npmkids * 16u <= frm + b.size());
    free(frm);
    ++checks;
    if (ra == 0) ++success;
    ++failures[ra & 63];
}

// ---------- key data ----------
// The loops of ieee80211_recv_4way_msg1(), ieee80211_recv_4way_msg3() and ieee80211_recv_rsn_group_msg1(),
// verbatim, on a plain buffer.
#define IEEE80211_ELEMID_VENDOR 221
#define IEEE80211_ELEMID_RSN 48
#define IEEE80211_ELEMID_RSNXE 244
#define IEEE80211_KDE_GTK 1
#define IEEE80211_KDE_PMKID 4
#define IEEE80211_KDE_IGTK 9
struct Found { const u_int8_t *pmkid, *rsnie1, *rsnie2, *rsnxe, *gtk, *igtk; };
static Found refMsg1(const u_int8_t *frm, const u_int8_t *efrm) {
    Found f = {};
    const u_int8_t *pmkid = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm)
            break;
        switch (frm[0]) {
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4)
                    break;
                if (memcmp(&frm[2], IEEE80211_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case IEEE80211_KDE_PMKID:
                            pmkid = frm;
                            break;
                    }
                }
                break;
        }
        frm += 2 + frm[1];
    }
    f.pmkid = pmkid;
    return f;
}
static Found refMsg3(const u_int8_t *frm, const u_int8_t *efrm, bool rsnProto, bool wpaProto, bool mfp) {
    const u_int8_t *rsnie1, *rsnie2, *rsnxe, *gtk, *igtk;
    rsnie1 = rsnie2 = rsnxe = gtk = igtk = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm)
            break;
        switch (frm[0]) {
            case IEEE80211_ELEMID_RSN:
                if (!rsnProto)
                    break;
                if (rsnie1 == NULL)
                    rsnie1 = frm;
                else if (rsnie2 == NULL)
                    rsnie2 = frm;
                /* ignore others if more than two RSN IEs */
                break;
            case IEEE80211_ELEMID_RSNXE:
                rsnxe = frm;
                break;
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4)
                    break;
                if (memcmp(&frm[2], IEEE80211_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case IEEE80211_KDE_GTK:
                            gtk = frm;
                            break;
                        case IEEE80211_KDE_IGTK:
                            if (mfp)
                                igtk = frm;
                            break;
                    }
                } else if (memcmp(&frm[2], MICROSOFT_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case 1:    /* WPA */
                            if (!wpaProto)
                                break;
                            rsnie1 = frm;
                            break;
                    }
                }
                break;
        }
        frm += 2 + frm[1];
    }
    return Found{NULL, rsnie1, rsnie2, rsnxe, gtk, igtk};
}
static Found refGroup1(const u_int8_t *frm, const u_int8_t *efrm, bool mfp) {
    const u_int8_t *gtk, *igtk;
    gtk = igtk = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm)
            break;
        switch (frm[0]) {
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4)
                    break;
                if (memcmp(&frm[2], IEEE80211_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case IEEE80211_KDE_GTK:
                            gtk = frm;
                            break;
                        case IEEE80211_KDE_IGTK:
                            if (mfp)
                                igtk = frm;
                            break;
                    }
                }
                break;
        }
        frm += 2 + frm[1];
    }
    return Found{NULL, NULL, NULL, NULL, gtk, igtk};
}

static Bytes randomKeyData() {
    Bytes b;
    for (unsigned n = below(8); n; --n) {
        static const uint8_t ids[] = {221, 221, 221, 48, 48, 244, 0, 3, 255};
        uint8_t id = below(8) ? ids[below(sizeof(ids))] : uint8_t(rnd());
        Bytes body;
        if (id == 221 && below(8)) {
            static const uint8_t oui[3][3] = {{0x00, 0x0f, 0xac}, {0x00, 0x50, 0xf2}, {0x00, 0x0f, 0xad}};
            const uint8_t *o = oui[below(10) < 5 ? 0 : (below(3) ? 1 : 2)];
            body.assign(o, o + 3);
            static const uint8_t types[] = {1, 4, 9, 1, 2, 0};
            body.push_back(below(6) ? types[below(sizeof(types))] : uint8_t(rnd()));
        }
        for (unsigned k = below(30); k; --k) body.push_back(uint8_t(rnd()));
        b.push_back(id);
        unsigned declared = below(15) ? unsigned(body.size()) : (below(2) ? unsigned(body.size()) + below(40) : below(256));
        b.push_back(uint8_t(declared));
        b.insert(b.end(), body.begin(), body.end());
    }
    if (below(3) == 0) b.resize(below(unsigned(b.size() + 1)));
    if (below(8) == 0) for (unsigned i = below(6); i; --i) b.push_back(uint8_t(rnd()));
    return b;
}

static void testKeyData() {
    Bytes b = randomKeyData();
    uint8_t *data = static_cast<uint8_t *>(malloc(b.size() ? b.size() : 1));
    memcpy(data, b.data(), b.size());
    const u_int8_t *end = data + b.size();
    bool rsnProto = below(2), wpaProto = !rsnProto && below(2), mfp = below(2);
    auto off = [&](const u_int8_t *p) { return p ? uint32_t(p - data) : ITL_KEYDATA_NONE; };
    itl_keydata kd;
    itl_keydata_scan({data, b.size()}, rsnProto, wpaProto, mfp, &kd);
    Found m1 = refMsg1(data, end), m3 = refMsg3(data, end, rsnProto, wpaProto, mfp), g1 = refGroup1(data, end, mfp);
    assert(kd.pmkid == off(m1.pmkid));
    assert(kd.rsnie1 == off(m3.rsnie1) && kd.rsnie2 == off(m3.rsnie2) && kd.rsnxe == off(m3.rsnxe));
    assert(kd.gtk == off(m3.gtk) && kd.igtk == off(m3.igtk));
    // the group handshake picks the same GTK and IGTK as the 4-way one (same allowances for them)
    assert(kd.gtk == off(g1.gtk) && kd.igtk == off(g1.igtk));
    // msg1 does not look at RSN elements, so the flags must not change what it sees
    itl_keydata plain;
    itl_keydata_scan({data, b.size()}, false, false, false, &plain);
    assert(plain.pmkid == off(m1.pmkid));
    free(data);
    ++checks;
}

// ---------- information elements of beacons, probe and association responses ----------
static Bytes randomIes() {
    Bytes b;
    for (unsigned n = below(14); n; --n) {
        static const uint8_t ids[] = {0, 1, 3, 5, 12, 37, 42, 45, 48, 50, 61, 191, 192, 221, 221, 221, 244, 255, 255, 255, 7, 0xdd};
        uint8_t id = below(10) ? ids[below(sizeof(ids))] : uint8_t(rnd());
        Bytes body;
        if (id == 221 && below(10)) {
            static const uint8_t oui[3][3] = {{0x00, 0x50, 0xf2}, {0x00, 0x0f, 0xac}, {0x00, 0x50, 0xf3}};
            const uint8_t *o = oui[below(10) < 7 ? 0 : (below(2) ? 1 : 2)];
            body.assign(o, o + 3);
            static const uint8_t types[] = {1, 2, 2, 1, 0, 4};
            body.push_back(below(6) ? types[below(sizeof(types))] : uint8_t(rnd()));
            body.push_back(below(2) ? 1 : uint8_t(below(3)));
        } else if (id == 255 && below(10)) {
            static const uint8_t exts[] = {35, 36, 38, 37, 39, 59, 34, 55, 0};
            body.push_back(below(8) ? exts[below(sizeof(exts))] : uint8_t(rnd()));
        }
        unsigned fill = id == 255 && !body.empty() && body[0] == 38 ? (below(3) ? 13 : below(20)) : (id == 61 && below(2) ? 21 + below(4) : below(30));
        for (unsigned k = fill; k; --k) body.push_back(uint8_t(rnd()));
        b.push_back(id);
        unsigned declared = below(14) ? unsigned(body.size()) : (below(2) ? unsigned(body.size()) + below(40) : below(256));
        b.push_back(uint8_t(declared));
        b.insert(b.end(), body.begin(), body.end());
    }
    if (below(3) == 0) b.resize(below(unsigned(b.size() + 1)));
    if (below(8) == 0) for (unsigned i = below(6); i; --i) b.push_back(uint8_t(rnd()));
    return b;
}

static unsigned long ieToosmall, ieChan, ieHe;
static void testIes() {
    Bytes b = randomIes();
    uint8_t *data = static_cast<uint8_t *>(malloc(b.size() ? b.size() : 1));
    memcpy(data, b.data(), b.size());
    const u_int8_t *end = data + b.size();
    auto off = [&](const u_int8_t *p) { return p ? uint32_t(p - data) : ITL_IE_NONE; };
    uint8_t bchan = uint8_t(rnd());
    for (int beacon = 0; beacon < 2; ++beacon) {
        IeRef ref = beacon ? refProbeResp(data, end, bchan) : refAssocResp(data, end);
        struct itl_ie_scan s;
        itl_ie_collect({data, b.size()}, beacon, beacon ? bchan : 0, &s);
        assert(s.ssid == off(ref.ssid) && s.csa == off(ref.csa) && s.rates == off(ref.rates) && s.xrates == off(ref.xrates));
        assert(s.rsn == off(ref.rsnie) && s.rsnxe == off(ref.rsnxeie) && s.edca == off(ref.edcaie));
        assert(s.htcaps == off(ref.htcaps) && s.htop == off(ref.htop) && s.vhtcap == off(ref.vhtcap) && s.vhtopmode == off(ref.vhtopmode));
        assert(s.wpa == off(ref.wpaie) && s.wmm == off(ref.wmmie) && s.hecap == off(ref.hecap) && s.heopmode == off(ref.heopmode));
        assert(s.he_mu_edca == off(ref.he_mu_edca));
        if (beacon) assert(s.chan == ref.chan && s.erp == ref.erp && s.dtim_count == ref.dtim_count && s.dtim_period == ref.dtim_period);
        assert(s.toosmall == ref.toosmall);
        ieToosmall += s.toosmall != 0;
        ieChan += beacon && ref.chan != bchan;
        ieHe += s.he_mu_edca != ITL_IE_NONE;
    }
    free(data);
    ++checks;
}

int main(int argc, char **argv) {
    unsigned long cases = argc > 1 ? strtoul(argv[1], nullptr, 10) : 300000;
    for (unsigned long i = 0; i < cases; ++i) testRsn();
    unsigned long rsnChecks = checks, rsnOk = success;
    checks = 0;
    for (unsigned long i = 0; i < cases; ++i) testKeyData();
    checks = 0;
    for (unsigned long i = 0; i < cases; ++i) testIes();
    printf("net80211 IE collectors: %lu frame bodies x 2 loops, 0 differences (too small: %lu, channel changed: %lu, HE MU EDCA: %lu)\n", checks, ieToosmall, ieChan, ieHe);
    assert(ieToosmall > 1000 && ieChan > 1000 && ieHe > 1000);
    checks = rsnChecks;
    printf("net80211 parsers: %lu RSN elements (%lu parsed ok; status 40: %lu, 41: %lu, 42: %lu, 44: %lu), %lu key data walks (x4 loops), 0 differences\n",
           rsnChecks, rsnOk, failures[40], failures[41], failures[42], failures[44], cases);
    assert(rsnOk > rsnChecks / 10 && failures[40] > 100 && failures[41] > 100 && failures[42] > 10 && failures[44] > 100);
}
