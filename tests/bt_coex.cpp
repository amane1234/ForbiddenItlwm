// ItlBtCoex.hpp: what the driver does about a busy Bluetooth, against iwlwifi's rules.
#include <ItlBtCoex.hpp>
#include <initializer_list>
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace ItlBtCoex;

int main()
{
    {   // The notification: lengths, and each field at its place.
        uint8_t p[kNotifLength];
        for (unsigned i = 0; i < sizeof(p); ++i)
            p[i] = uint8_t(i);
        Notif n{};
        assert(!parse(nullptr, 100, n) && !parse(p, kNotifLength - 1, n) && n.activity == 0);
        assert(parse(p, sizeof(p), n));
        assert(n.primaryLut == 0x1b1a1918 && n.secondaryLut == 0x1f1e1d1c && n.activity == 0x23222120 && n.rrcStatus == 37);
    }
    {   // SM power save.
        const Smps schema1[] = {Smps::Off, Smps::Off, Smps::Dynamic, Smps::Static, Smps::Static};
        const Smps schema2[] = {Smps::Off, Smps::Off, Smps::Dynamic, Smps::Dynamic, Smps::Static};
        for (uint32_t a = 0; a < 5; ++a) {
            Notif n{a, 0, 0, 0};
            assert(wantedSmps(n, true, false, 0) == schema1[a] && wantedSmps(n, true, true, 0) == schema2[a]);
            assert(wantedSmps(n, false, true, 0) == Smps::Off);         // 5 GHz, one chain, not associated
            n.rrcStatus = 0x02;                                         // the firmware does it for PHY 1 only
            assert(wantedSmps(n, true, true, 0) == schema2[a] && wantedSmps(n, true, true, 1) == Smps::Off);
            assert(wantedSmps(n, true, true, 40) == schema2[a]);
        }
        // Without -itlwmnosmps the power management wants one antenna while idle; Bluetooth's wish goes first.
        assert(withPowerSave(Smps::Off, true) == Smps::Dynamic && withPowerSave(Smps::Off, false) == Smps::Off);
        assert(withPowerSave(Smps::Static, true) == Smps::Static && withPowerSave(Smps::Dynamic, false) == Smps::Dynamic);
        struct { Smps mode; uint8_t idle, active, wantIdle, wantActive; } c[] = {
            {Smps::Off, 2, 2, 2, 2}, {Smps::Dynamic, 2, 2, 1, 2}, {Smps::Static, 2, 2, 1, 1},
            {Smps::Static, 1, 1, 1, 1}, {Smps::Dynamic, 1, 1, 1, 1}, {Smps::Dynamic, 1, 2, 1, 2}};
        for (auto &x : c) {
            chainsFor(x.mode, x.idle, x.active);
            assert(x.idle == x.wantIdle && x.active == x.wantActive);
        }
    }
    {   // Transmit power: hysteresis, and never in loose coexistence, on 5 GHz or with Bluetooth off.
        const Notif n{kLowTraffic, 0, 0, 0}, off{kOff, 0, 0, 0};
        assert(reducedTxPower(n, kTight, true, -61, false) && !reducedTxPower(n, kTight, true, -66, true));
        for (int rssi = -65; rssi <= -62; ++rssi)
            assert(reducedTxPower(n, kTight, true, rssi, true) && !reducedTxPower(n, kTight, true, rssi, false));
        assert(reducedTxPower(n, kTxDisallowed, true, -40, false));
        assert(!reducedTxPower(n, kLoose, true, -40, true) && !reducedTxPower(n, kInvalidLut, true, -40, true));
        assert(!reducedTxPower(n, kTight, false, -40, true) && !reducedTxPower(off, kTight, true, -40, true));
    }
    {   // The channel table: a run of bits around the channel, 40 MHz a superset, nothing outside 1-14.
        for (unsigned ch = 1; ch <= 14; ++ch) {
            const uint64_t m = channelMask(ch, 0);
            assert(m && m < (1ULL << 40));
            const uint64_t run = m / (m & -m);
            assert((run & (run + 1)) == 0);
            for (unsigned side = 1; side < 3; ++side)
                assert(channelMask(ch, side) == 0 || (channelMask(ch, side) & m) == m);
        }
        assert(channelMask(6, 0) == 0x0003fffc00ULL && channelMask(6, 1) == 0x0003ffffffULL && channelMask(6, 2) == 0x0ffffffc00ULL);
        assert(!channelMask(0, 0) && !channelMask(15, 0) && !channelMask(36, 0) && !channelMask(6, 3));
    }
    {   // Telling the access point: the chains change on its acknowledgement only.
        SmpsLink l;
        const uint64_t t = 100000;
        assert(!l.next(Smps::Off, t));
        assert(l.next(Smps::Static, t) && l.pending == Smps::Static && l.applied == Smps::Off);
        assert(!l.next(Smps::Static, t + 10) && !l.next(Smps::Static, t - 10));     // one at a time; an older clock
        assert(!l.onResult(uint8_t(Smps::Dynamic), true) && l.inFlight);            // another frame's status
        assert(l.onResult(uint8_t(Smps::Static), true) && l.applied == Smps::Static);
        assert(!l.onResult(uint8_t(Smps::Static), true));                           // not twice
        assert(!l.next(Smps::Static, t + 5000));
        assert(l.next(Smps::Off, t + 6000) && l.onResult(0, true) && l.applied == Smps::Off);

        // The wish changes while a frame is out: that one is finished first.
        assert(l.next(Smps::Dynamic, t) && !l.next(Smps::Off, t + 1));
        assert(l.onResult(3, true) && l.applied == Smps::Dynamic && l.next(Smps::Off, t + 2) && l.onResult(0, true));

        // Not acknowledged: three tries, then only for something else.
        for (int i = 0; i < 3; ++i)
            assert(l.next(Smps::Static, t + i) && !l.onResult(1, false) && l.applied == Smps::Off);
        assert(!l.next(Smps::Static, t + 10000) && l.next(Smps::Dynamic, t + 10001));

        // No status at all: tried again after a second.
        l.reset();
        assert(l.next(Smps::Static, t) && !l.next(Smps::Static, t + 1000) && l.next(Smps::Static, t + 1001));
        assert(l.next(Smps::Static, t + 3000) && !l.next(Smps::Static, t + 5000) && !l.inFlight);
        assert(!l.onResult(uint8_t(Smps::Static), true) && l.applied == Smps::Off);  // too late

        // Another access point starts from nothing, and an old frame's status changes nothing.
        l.reset();
        assert(!l.inFlight && l.applied == Smps::Off && !l.onResult(1, true) && l.applied == Smps::Off);
    }
    {   // A firmware that fails right after these commands, again and again, isn't sent them any more.
        FaultGuard g;
        uint32_t faults = 7;            // from before: not ours, whatever the first look finds
        g.stopped(faults, 1000);
        assert(g.hits == 0);
        for (int i = 0; i < 5; ++i) {   // ordinary stops: sleep, Wi-Fi off, a reconnect
            g.sent(2000);
            g.stopped(faults, 2100);
        }
        g.stopped(++faults, 2200);      // a fault with nothing sent since the start
        g.sent(3000);
        g.stopped(++faults, 3000 + FaultGuard::kWindowMs + 1);      // a fault long after
        assert(g.hits == 0 && !g.tripped());
        g.sent(20000);
        g.stopped(++faults, 20000 + FaultGuard::kWindowMs);
        assert(g.hits == 1);
        g.stopped(faults, 25001);       // iwx_stop and the next start both come here
        g.sent(30000);
        g.stopped(++faults, 29999);     // an older clock
        assert(g.hits == 2 && !g.tripped());
        g.sent(40000);
        g.stopped(++faults, 40010);
        assert(g.tripped());
        for (int i = 0; i < 300; ++i) { // and it stays that way
            g.sent(50000);
            g.stopped(++faults, 50001);
            assert(g.tripped());
        }
    }
    // The antenna: the Wi-Fi one from "high traffic" on, on 2.4 GHz, with both antennas
    for (uint32_t activity = kOff; activity <= kVeryHighTraffic; ++activity)
        for (int band = 0; band < 2; ++band)
            for (uint8_t valid : {1, 2, 3, 7})
                for (uint8_t usual : {1, 2}) {
                    Notif n = {};
                    n.activity = activity;
                    const bool avoid = band && activity >= kHighTraffic && (valid & 3) == 3;
                    assert(txAntenna(n, band != 0, valid, usual) == (avoid ? 2 : usual));
                }
    puts("bt_coex: notification, SM power save, transmit power, channel table, antenna and acknowledgement passed");
}
