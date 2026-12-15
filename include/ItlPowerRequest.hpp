// Which power state macOS asked for last, apart from the one the driver has applied. setPowerState() only queues the
// change (a thread call runs it later, inside the command gate), so for a while the applied state is the old one. If a
// second request arrives in that time (the power manager gives up waiting for the first one's acknowledgement after
// five seconds and goes on), comparing it with the applied state ignores it, and the queued first request then wins:
// macOS wants the card on and it is off. Here the latest request is what counts: a queued change that was overtaken is
// skipped (it is still acknowledged), and one that is already applied is not done twice.
#pragma once

namespace ItlPower {

struct Request {
    unsigned requested, applied;

    explicit Request(unsigned state) : requested(state), applied(state) {}

    // setPowerState(): true when a change has to be queued. A repeat of the last request is not queued again.
    bool request(unsigned state) {
        const bool again = state == requested && state == applied;
        requested = state;
        return !again;
    }
    // The queued change for `state` is running: false when a later request replaced it, or when it was applied before.
    bool shouldApply(unsigned state) const { return requested == state && applied != state; }
    void didApply(unsigned state) { applied = state; }
};

}  // namespace ItlPower
