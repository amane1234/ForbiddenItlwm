// ItlTxLimit.hpp: how much may wait in the card for the router.
#include <ItlTxLimit.hpp>
#include <assert.h>
#include <stdio.h>
#include <deque>

using namespace ItlTxLimit;

static uint32_t rate(unsigned type, unsigned width, unsigned streams, unsigned mcs, unsigned gi, unsigned more = 0)
{
    return type << 8 | width << 11 | (streams - 1) << 4 | mcs | gi << 20 | more;
}
static bool near(uint32_t value, uint32_t want) { return value + 60 >= want && value <= want + 60; }

int main()
{
    // the rates of the 802.11 tables
    assert(rateKbps(rate(1, 0, 1, 0, 0)) == 6000 && rateKbps(rate(1, 0, 1, 7, 0)) == 54000);
    assert(near(rateKbps(rate(2, 0, 1, 7, 0)), 65000) && near(rateKbps(rate(2, 1, 2, 7, 1)), 300000));
    assert(near(rateKbps(rate(3, 2, 2, 9, 1)), 866700) && near(rateKbps(rate(3, 3, 2, 9, 1)), 1733300));
    assert(near(rateKbps(rate(3, 2, 1, 0, 0)), 29300));
    assert(near(rateKbps(rate(4, 2, 2, 11, 0)), 1201000) && near(rateKbps(rate(4, 3, 2, 11, 0)), 2402000));
    assert(near(rateKbps(rate(4, 0, 1, 0, 3)), 7300) && near(rateKbps(rate(4, 0, 1, 0, 0, 1u << 18)), 4300));
    // what the word doesn't say: CCK, multi-user HE, 320 MHz, numbers past the tables
    assert(!rateKbps(rate(0, 0, 1, 3, 0)) && !rateKbps(rate(4, 2, 2, 11, 0, 2u << 23)) && !rateKbps(rate(4, 4, 2, 11, 0)));
    assert(!rateKbps(rate(3, 2, 2, 12, 0)) && !rateKbps(rate(4, 2, 2, 12, 0)) && !rateKbps(0xffffffff) && !rateKbps(0));

    assert(limitMs(false, 7) == 12 && limitMs(true, 0) == 0 && limitMs(true, 1) == 4 && limitMs(true, 30) == 30 && limitMs(true, 9999) == 200);

    Limit l;
    l.ms = 12;
    assert(!l.full(0xffffffff) && l.room(0xffffffff));   // no rate yet: no limit
    l.sentAt(0);
    assert(!l.bytes);
    l.sentAt(400000);
    assert(l.bytes == 600000 && !l.full(600000) && l.full(600001) && !l.room(450001) && l.room(450000));
    l.sentAt(6000);                                      // one slow group
    assert(l.kbps == 350750);
    for (int i = 0; i < 100; ++i) l.sentAt(6000);
    assert(l.bytes == kFloorBytes && l.room(0));         // never closed for an empty queue
    for (int i = 0; i < 200; ++i) l.sentAt(2402000);
    assert(l.bytes > 3500000);
    l.reset();
    assert(!l.full(5000000) && l.ms == 12);
    Limit off;
    off.sentAt(1000000);
    assert(!off.bytes && !off.full(0xffffffff));

    // A saturated queue at 40 Mbit/s with 11 KB frames: a ping waits 12 ms and a frame at most, not 500, and the link
    // never runs dry while there is more to send.
    Limit slow;
    slow.ms = 12;
    slow.sentAt(40000);
    std::deque<uint32_t> card;
    uint32_t bytes = 0, worst = 0;
    bool stopped = false;
    for (int sent = 0; sent < 10000; ++sent) {
        while (!stopped && card.size() < 224) {
            card.push_back(11000);
            bytes += 11000;
            stopped = slow.full(bytes);
        }
        if (bytes > worst) worst = bytes;
        assert(!card.empty());
        bytes -= card.front();
        card.pop_front();
        if (stopped && slow.room(bytes)) stopped = false;
        assert(!card.empty());
    }
    assert(worst <= slow.bytes + 11000);
    assert(worst * 8 / 40000 <= 15);
    puts("transmit queue limit: passed (host only)");
}
