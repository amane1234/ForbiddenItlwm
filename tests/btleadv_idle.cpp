// BTLEAdvIdle.hpp: when the Bluetooth controller's USB port may sleep.
#include <BTLEAdvIdle.hpp>
#include <assert.h>
#include <stdio.h>
#include <vector>
using namespace BTLEAdv;
typedef std::vector<uint8_t> Bytes;
static IdleLinks l;
static void event(Bytes b) { b.shrink_to_fit(); idleEvent(l, b.data(), b.size()); }
int main() {
    // classic, voice and LE connections; failed ones and repeated reports don't count
    assert(idleNow(l));
    event({3, 11, 0, 0x01, 0x01}); event({0x2c, 17, 0, 0x02, 0x01}); event({0x3e, 0x1f, 0x0a, 0, 0x40, 0});
    event({0x3e, 0x13, 1, 0, 0x41, 0}); event({0x3e, 0x22, 0x29, 0, 0x42, 0}); event({0x3e, 0x1f, 0x0a, 0, 0x40, 0});
    event({3, 11, 4, 0x09, 0x01}); event({0x3e, 0x13, 1, 0x3e, 0x50, 0}); event({0x3e, 0x20, 0x0d, 0, 0x51, 0});
    assert(l.count == 5 && !idleNow(l));
    event({5, 4, 0x0c, 0x01, 0x01, 0x16}); event({5, 4, 0, 0x99, 0x01, 0x16}); assert(l.count == 5);     // refused, unknown
    for (unsigned h : {0x101, 0x102, 0x40, 0x41}) { event({5, 4, 0, uint8_t(h), uint8_t(h >> 8), 0x13}); assert(!idleNow(l)); }
    event({5, 4, 0, 0x42, 0x20, 0x13}); assert(idleNow(l));                                               // flag bits in the handle
    for (unsigned h = 1; h <= kIdleLinks + 1; ++h) event({3, 11, 0, uint8_t(h), 0});
    for (unsigned h = 1; h <= kIdleLinks + 1; ++h) event({5, 4, 0, uint8_t(h), 0, 0x13});
    assert(!l.count && l.lost && !idleNow(l));      // more than it can follow: awake until the reset
    l = IdleLinks{};
    for (unsigned kind = 0; kind < 256; ++kind) for (size_t n = 0; n < 6; ++n) { Bytes b(n, 0); if (n) b[0] = uint8_t(kind); event(b); }
    l = IdleLinks{};

    IdlePipes p = {};
    int events = 0, bulk = 0, other = 0, interface = 0;
    uint32_t policy = 77; void *with = nullptr;
    const auto step = [&](int &pipe) { policy = 77; with = nullptr; return idleBeforeRead(p, l, &pipe, &policy, &with); };
    idleAdd(p, &events, &interface, true); idleAdd(p, &bulk, &interface, false);
    assert(step(other) == IdleStep::Nothing && step(events) == IdleStep::Ask && step(events) == IdleStep::Ask);
    idleAsked(p, &events, 0); idleAsked(p, &bulk, 0);
    assert(step(events) == IdleStep::Set && policy == kIdlePipeMS && with == &interface && step(events) == IdleStep::Nothing);
    assert(step(bulk) == IdleStep::Set && policy == kIdlePipeMS && step(bulk) == IdleStep::Nothing);
    // a connection: the event pipe keeps the port awake, until the last one ends
    event({3, 11, 0, 1, 0});
    assert(step(events) == IdleStep::Set && policy == 0 && !with && step(events) == IdleStep::Nothing && step(bulk) == IdleStep::Nothing);
    event({5, 4, 0, 1, 0, 0x13}); assert(step(events) == IdleStep::Set && policy == kIdlePipeMS && step(events) == IdleStep::Nothing);
    // what macOS set, or refused, stays
    idleAdd(p, &events, &interface, true); assert(step(events) == IdleStep::Ask); idleAsked(p, &events, 500); assert(step(events) == IdleStep::Nothing);
    idleRefused(p, &bulk); event({3, 11, 0, 1, 0}); assert(step(bulk) == IdleStep::Nothing);
    idleForget(p, &events); assert(step(events) == IdleStep::Nothing);
    int many[9]; for (int &m : many) { idleAdd(p, &m, &interface, true); assert(step(m) == IdleStep::Ask); }
    puts("USB idle suspend for the Bluetooth controller: passed (host only)");
}
