// BTLEAdvSetup.hpp: Linux's defaults for the Intel controller, when they go out and what bluetoothd sees of them.
#include <BTLEAdvSetup.hpp>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <vector>
using namespace BTLEAdv;
typedef std::vector<uint8_t> Bytes;
static const uint64_t t0 = 9000000000ULL;
static SetupState s;
static void command(Bytes b) { setupCommand(s, b.data(), b.size()); }
static bool event(Bytes &b, uint64_t now = t0) {
    size_t n = b.size();
    const bool changed = setupEvent(s, b.data(), &n, now);
    b.resize(n);
    return changed;
}
static Bytes complete(unsigned op, uint8_t status, Bytes more = {}) {
    Bytes b = {0x0e, uint8_t(4 + more.size()), 1, uint8_t(op), uint8_t(op >> 8), status};
    b.insert(b.end(), more.begin(), more.end());
    return b;
}
int main() {
    const Bytes reset = {3, 0x0c, 0}, scan = {0x42, 0x20, 6, 1, 0, 0, 0, 0, 0}, scanOff = {0x42, 0x20, 6, 0, 0, 0, 0, 0, 0};
    assert(setupDue(scan.data(), 9) && !setupDue(scanOff.data(), 9) && !setupDue(reset.data(), 3));
    const Bytes pageScan = {0x1a, 0x0c, 1, 2}, noScan = {0x1a, 0x0c, 1, 0};
    assert(setupDue(pageScan.data(), 4) && !setupDue(noScan.data(), 4) && !setupDue(pageScan.data(), 2) && !setupDue(nullptr, 9));
    for (unsigned i = 0; i < kSetupCommands; ++i) assert(kSetupLength[i] == 3 + kSetupCommand[i][2]);
    assert(setupOpcode(0) == 0x2024 && setupOpcode(1) == 0x2031 && setupOpcode(2) == 0x080f && setupOpcode(3) == 0x0c16);

    // all four, one after the other's answer; bluetoothd gets an empty Command Complete with the credits
    setupStart(s, true, 0x0026);
    command(reset);
    for (int i = 0; i < 4; ++i) {
        assert(setupNext(s, t0) == i && setupNext(s, t0) == -1);
        Bytes other = complete(0x2005, 0); assert(!event(other) && other.size() == 6 && s.waiting);
        Bytes a = complete(setupOpcode(unsigned(i)), i == 2 ? 0x11 : 0);
        assert(event(a) && a == (Bytes{0x0e, 3, 1, 0, 0}) && !s.waiting && s.status[i] == (i == 2 ? 0x11 : 0));
    }
    assert(setupNext(s, t0) == -1);
    Bytes theirs = complete(0x2024, 0); assert(!event(theirs) && theirs.size() == 6);    // not ours any more
    command(reset); assert(setupNext(s, t0) == 0);                                        // and again after a reset
    Bytes status = {0x0f, 4, 0x01, 1, 0x24, 0x20}; assert(event(status) && status == (Bytes{0x0e, 3, 1, 0, 0}) && s.status[0] == 1);
    // what bluetoothd set itself stays
    command(reset); command({0x31, 0x20, 3, 0, 2, 2}); command({0x0f, 0x08, 2, 7, 0});
    assert(setupNext(s, t0) == 0); setupSendFailed(s); assert(setupNext(s, t0) == 3 && s.theirs == 6);
    // an answer that never came is given up after a second
    Bytes none = {0x05, 4, 0, 1, 0, 0x13}; event(none, t0 + kSetupExpiryNs); assert(s.waiting);
    none = {0x05, 4, 0, 1, 0, 0x13}; event(none, t0 + kSetupExpiryNs + 1); assert(!s.waiting);
    // off: nothing is sent or hidden
    setupStart(s, false, 0x0026); assert(setupNext(s, t0) == -1 && !s.hideCoded);

    // LE Coded PHY, feature bit 11, only on the controllers where it doesn't work
    for (int product : {0x0025, 0x0026, 0x0029, 0x0aaa, 0x0032, 0x0033, -1}) {
        setupStart(s, true, product);
        const bool broken = product > 0 && product != 0x0032 && product != 0x0033;
        Bytes f = complete(0x2003, 0, {0xff, 0xff, 1, 0, 0, 0, 0, 0});
        assert(event(f) == broken && f.size() == 14 && f[7] == (broken ? 0xf7 : 0xff) && f[6] == 0xff && f[8] == 1);
        Bytes refused = complete(0x2003, 1, {0xff, 0xff, 1, 0, 0, 0, 0, 0}); assert(!event(refused));
        Bytes shorter = complete(0x2003, 0, {0xff, 0xff}); assert(!event(shorter));
    }
    setupStart(s, true, 0x0026);
    command({0x41, 0x20, 8, 0, 0, 5}); command({0x31, 0x20, 3, 0, 4, 1}); command({0x41, 0x20, 8, 0, 0, 1}); command({0x31, 0x20, 3, 0, 3, 3});
    Bytes connect = {0x43, 0x20, 26, 0, 1, 0, 1, 2, 3, 4, 5, 6, 4}; command(connect); connect[12] = 3; command(connect);
    assert(s.codedCommands == 3);

    // and out of the commands, on those controllers: the PHY and its parameters, nothing else
    const auto strip = [](Bytes b) { uint8_t out[kCodedCommandMax]; size_t n = 0; b.shrink_to_fit(); return withoutCoded(b.data(), b.size(), out, &n) ? Bytes(out, out + n) : Bytes(); };
    assert(strip({0x41, 0x20, 13, 1, 0, 5, 0, 16, 0, 16, 0, 1, 48, 0, 48, 0}) == (Bytes{0x41, 0x20, 8, 1, 0, 1, 0, 16, 0, 16, 0}));
    assert(strip({0x41, 0x20, 8, 1, 0, 4, 1, 48, 0, 48, 0}).empty() && strip({0x41, 0x20, 8, 1, 0, 1, 0, 16, 0, 16, 0}).empty());   // only it, not it
    assert(strip({0x41, 0x20, 13, 1, 0, 5, 0, 16, 0, 16, 0, 1, 48, 0, 48}).empty() && strip({0x41, 0x20, 8, 1, 0, 5, 0, 16, 0, 16, 0}).empty());
    Bytes both = {0x43, 0x20, 58, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7}; for (int i = 0; i < 48; ++i) both.push_back(uint8_t(i / 16 + 1));
    Bytes less(both.begin(), both.end() - 16); less[2] = 42; less[12] = 3; assert(strip(both) == less);
    assert(strip({0x31, 0x20, 3, 0, 7, 4}) == (Bytes{0x31, 0x20, 3, 0, 3, 1}) && strip({0x31, 0x20, 3, 0, 3, 3}).empty());
    assert(strip({0x32, 0x20, 7, 0x40, 0, 0, 6, 4, 2, 0}) == (Bytes{0x32, 0x20, 7, 0x40, 0, 0, 2, 1, 2, 0}) && strip({0x32, 0x20, 7, 0x40, 0, 2, 0, 4, 0, 0}) == (Bytes{0x32, 0x20, 7, 0x40, 0, 2, 0, 1, 0, 0}));
    { Bytes adv(28, 0); adv[0] = 0x36; adv[1] = 0x20; adv[2] = 25; adv[23] = 3; assert(strip(adv).empty()); }

    // the values the controller told go into the made-up events of the same link
    Bytes real = {0x3e, 11, 7, 0x40, 0x00, 0xfb, 0, 0x48, 8, 0xfb, 0, 0x48, 8}; const Bytes realWas = real;
    assert(!event(real) && real == realWas);
    Bytes phy = {0x3e, 6, 0x0c, 0, 0x40, 0x00, 1, 2}; assert(!event(phy));
    DataLengthState d = {};
    const uint8_t read[5] = {0x16, 0x20, 2, 0x40, 0x00}, readOther[5] = {0x16, 0x20, 2, 0x41, 0x00};
    assert(extraRemoteReads(d, read, 5, t0) == 2 && extraRemoteReads(d, readOther, 5, t0) == 2);
    const auto fake = [&](uint8_t handle) {
        uint8_t e[32] = {0x3e, 12, 4, 0, handle, 0, 0xff};
        const size_t n = rewriteEvent(d, e, 14);
        if (n != 14) setupRealValues(s, e, n);
        return Bytes(e, e + n);
    };
    assert(fake(0x40).size() == 14 && fake(0x40) == phy && fake(0x40) == realWas);
    assert(fake(0x41).size() == 14 && fake(0x41) == (Bytes{0x3e, 6, 0x0c, 0, 0x41, 0, 2, 2}) &&
           fake(0x41) == (Bytes{0x3e, 11, 7, 0x41, 0, 0x1b, 0, 0x48, 1, 0x1b, 0, 0x48, 1}));
    // a link that ended, and a new one with its handle, start without
    Bytes gone = {5, 4, 0, 0x40, 0, 0x13}; event(gone); assert(!setupLink(s, 0x40, false));
    event(real); Bytes again = {0x3e, 0x1f, 0x0a, 0, 0x40, 0, 0, 0}; event(again); assert(!setupLink(s, 0x40, false));
    for (unsigned h = 1; h < 30; ++h) { real[3] = uint8_t(h); event(real); assert(setupLink(s, uint16_t(h), false)->haveLength); }

    Bytes error = {0x10, 1, 0x0c}; assert(!event(error) && s.hardwareErrors == 1 && s.lastHardwareError == 0x0c);
    // cut and odd events: nothing is read past the end (sanitizers)
    for (unsigned kind = 0; kind < 256; ++kind)
        for (unsigned sub : {1, 4, 7, 10, 12, 13})
            for (size_t n = 0; n <= 16; ++n) {
                Bytes b(n, 0); if (n) b[0] = uint8_t(kind); if (n > 2) b[2] = uint8_t(sub);
                b.shrink_to_fit(); size_t length = n; setupEvent(s, b.data(), &length, t0); assert(length == n);
            }

    // the LE event mask gets the two events, and what the other options add
    State h = {};
    const uint8_t mask[11] = {0x01, 0x20, 8, 0x1f, 0, 0, 0, 0, 0, 0, 0}, whole[11] = {0x01, 0x20, 8, 0x5f, 8, 0, 0, 0, 0, 0, 0};
    Action a = onCommand(h, mask, 11, false, false, true); assert(a.sendEventMask && a.output[3] == 0x5f && a.output[4] == 8 && a.outputLength == 11);
    a = onCommand(h, mask, 11, true, true, true); assert(a.sendEventMask && a.output[3] == 0x5f && a.output[4] == 0x1a);
    a = onCommand(h, mask, 11, true, false); assert(a.sendEventMask && a.output[3] == 0x1f && a.output[4] == 0x10);
    assert(!onCommand(h, whole, 11, false, false, true).sendEventMask && !onCommand(h, mask, 11, false).sendEventMask);
    puts("Linux's defaults for the Bluetooth controller: passed (host only)");
}
