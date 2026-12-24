// ItlTraffic.hpp: how busy the link is, what a scan may do then, calls, and send queues that stopped.
#include <ItlTraffic.hpp>
#include <assert.h>
#include <stdio.h>

int main()
{
    using namespace ItlTraffic;
    Monitor m;
    uint64_t now = 1000000;
    const auto half = [&](uint32_t airtimeUS, uint8_t tid, uint32_t packets) {
        m.onAir(airtimeUS, tid, packets);
        now += 500000;
        m.step(now);
    };
    const auto is = [&](uint32_t out, uint32_t back, bool fragmented, bool can = true) {
        const ScanTiming t = scanTiming(m, can);
        return t.outTU == out && t.backTU == back && t.fragmented == fragmented;
    };
    m.onAir(400000, 6, 500);
    m.step(now);                                    // the first call only starts the clock
    assert(m.load == Load::Low && !m.lowLatency && is(120, 30, false));
    half(50000, 0, 40); assert(m.load == Load::Low);
    half(55001, 0, 40); assert(m.load == Load::Medium && is(120, 120, false));
    half(255001, 0, 400); assert(m.load == Load::High && is(44, 95, true) && is(120, 120, false, false));
    m.onAir(499999, 0, 1); m.step(now + 499999); assert(m.load == Load::High);  // not before the half second is over
    m.airtimeUS = 0; half(0, 0, 0); assert(m.load == Load::Low);

    // A call: 50 packets a second each way. On as soon as there were more than 100, off after ten seconds without.
    m.reset(); m.step(now);
    half(1000, 6, 50); half(1000, 6, 50); assert(!m.lowLatency);
    half(1000, 5, 1); assert(m.lowLatency && m.load == Load::Low && is(44, 95, true));
    for (int i = 0; i < 17; i++) { half(0, 0, 100); assert(m.lowLatency); }     // to the end of the first ten seconds
    unsigned more = 0;
    while (m.lowLatency) { half(0, 0, 100); ++more; }
    assert(more <= 20);
    half(0, 3, 1000); half(0, 8, 1000); assert(!m.lowLatency);                   // best effort, and no TID
    for (int i = 0; i < 100; i++) { half(0, 4, 5); assert(!m.lowLatency); }      // 100 in ten seconds are not more than 100
    m.step(1); assert(m.airtimeUS == 0);                                          // a clock that went back

    Stall s;
    const uint64_t second = 1000000;
    now = 77 * second;
    assert(!s.stuck(true, 5, now));
    for (int i = 0; i < 39; i++) assert(!s.stuck(true, 5, now += second / 4));    // by the clock, not by how often it looks
    assert(s.stuck(true, 5, now += second / 4));
    assert(!s.stuck(true, 6, now));                                               // it moved
    assert(!s.stuck(true, 6, now += 9 * second));
    assert(!s.stuck(false, 6, now += second) && !s.stuck(true, 6, now += second)); // empty in between
    assert(!s.stuck(true, 6, now + 9 * second) && s.stuck(true, 6, now + 10 * second));
    assert(!s.stuck(true, 6, 1) && !s.stuck(true, 6, 9 * second) && s.stuck(true, 6, 11 * second));   // a clock that went back
    puts("traffic monitor: passed (host only)");
}
