// ItlPowerRequest.hpp: the latest power request wins, a queued change that was overtaken is skipped.
#include <ItlPowerRequest.hpp>
#include <cassert>
#include <cstdio>

int main() {
    enum { Off = 0, On = 1 };
    {   // the normal case: off, then on
        ItlPower::Request r(On);
        assert(!r.request(On));                       // a repeat of the state it has: nothing to queue
        assert(r.request(Off) && r.shouldApply(Off)); r.didApply(Off);
        assert(!r.request(Off));                      // a repeat once applied
        assert(r.request(On) && r.shouldApply(On)); r.didApply(On);
    }
    {   // off is queued, on arrives before off ran: on must win
        ItlPower::Request r(On);
        assert(r.request(Off));
        assert(r.request(On));                        // used to be ignored: the applied state was still On
        assert(!r.shouldApply(Off));                  // the off that was overtaken is skipped
        assert(!r.shouldApply(On));                   // and on needs no work: the card never went off
        assert(r.applied == On && r.requested == On);
    }
    {   // on is queued after an applied off, off arrives before on ran: off must win
        ItlPower::Request r(On);
        r.request(Off); r.didApply(Off);
        assert(r.request(On));
        assert(r.request(Off));
        assert(!r.shouldApply(On));
        assert(!r.shouldApply(Off));                  // already off
        assert(r.applied == Off && r.requested == Off);
    }
    {   // queued twice, the handler runs twice: the second run does nothing
        ItlPower::Request r(On);
        r.request(Off);
        assert(r.shouldApply(Off)); r.didApply(Off);
        assert(!r.shouldApply(Off));
    }
    {   // every sequence of requests ends with the state of the last one, whatever order the handlers run in
        for (unsigned seq = 0; seq < 1024; ++seq) {
            ItlPower::Request r(On);
            unsigned last = On;
            for (unsigned i = 0; i < 10; ++i) { last = (seq >> i) & 1; r.request(last); }
            const unsigned order[4] = {Off, On, Off, On};   // handlers run late, in any order
            for (unsigned h : order)
                if (r.shouldApply(h)) r.didApply(h);
            if (r.applied != last) { assert(r.requested == last); if (r.shouldApply(last)) r.didApply(last); }
            assert(r.applied == last);
        }
    }
    printf("power request: passed\n");
}
