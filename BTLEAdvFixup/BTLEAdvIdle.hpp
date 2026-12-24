// USB idle suspend for the Bluetooth controller (-btleadvusbidle), kept free of kernel types for host tests.
//
// Linux's btusb lets the USB port of an idle controller sleep (autosuspend, on by default): after 2 seconds without traffic,
// never while a device is connected, and an event from the controller wakes it. The USB controller of the PC can then rest
// as well. macOS has the same thing (IOUSBHostFamily.h, "Idle suspend" and "Pausing IO"), but only for a driver that asks for
// it on its interface and on the pipes that always have a read waiting.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "BTLEAdvHci.hpp"
namespace BTLEAdv {
// A second until a waiting read counts as idle, and one more until the port sleeps: Linux's 2 seconds (usbcore).
static constexpr uint32_t kIdlePipeMS = 1000, kIdleInterfaceMS = 1000;
enum : unsigned { kIdleLinks = 16, kIdlePipes = 4 };

// The connections there are, classic and LE, from the controller's events.
struct IdleLinks {
    uint16_t handles[kIdleLinks];
    uint8_t count;
    bool lost;          // more than fit: busy until the next reset
};
inline bool idleNow(const IdleLinks &s) { return !s.count && !s.lost; }
inline void idleEvent(IdleLinks &s, const uint8_t *e, size_t length) {
    if (!e || length < 5) return;
    uint16_t handle = 0;
    bool made = false;
    if (e[0] == 0x03 || e[0] == 0x2c) {                 // Connection Complete, Synchronous Connection Complete
        if (e[2]) return;
        handle = dataLengthHandle(e[3], e[4]);
        made = true;
    } else if (e[0] == kEvtLeMeta) {                    // LE Connection Complete, enhanced, enhanced version 2
        if (length < 6 || (e[2] != 0x01 && e[2] != 0x0a && e[2] != 0x29) || e[3]) return;
        handle = dataLengthHandle(e[4], e[5]);
        made = true;
    } else if (e[0] == kEvtDisconnectionComplete) {
        if (e[2]) return;
        handle = dataLengthHandle(e[3], e[4]);
    } else {
        return;
    }
    unsigned at = 0;
    while (at < s.count && s.handles[at] != handle) ++at;
    if (made && at == s.count) {
        if (s.count < kIdleLinks) s.handles[s.count++] = handle;
        else s.lost = true;
    } else if (!made && at < s.count) {
        s.handles[at] = s.handles[--s.count];
    }
}

// The controller's pipes for events and data to the Mac. Only compared, never used from here.
struct IdlePipe { const void *pipe; void *interface; bool events, asked, leave; uint32_t policy; };
struct IdlePipes { IdlePipe slots[kIdlePipes]; uint8_t next; };
inline void idleForget(IdlePipes &p, const void *pipe) {
    for (auto &s : p.slots) if (s.pipe == pipe) s = IdlePipe{};
}
inline void idleAdd(IdlePipes &p, const void *pipe, void *interface, bool events) {
    idleForget(p, pipe);
    IdlePipe *slot = nullptr;
    for (auto &s : p.slots) if (!s.pipe && !slot) slot = &s;
    if (!slot) slot = &p.slots[p.next++ % kIdlePipes];
    *slot = IdlePipe{};
    slot->pipe = pipe;
    slot->interface = interface;
    slot->events = events;
}
// Before a read on a pipe. Ask: find out what macOS set and call idleAsked(). Set: give the pipe `policy`; *interface is then
// the interface that needs its own, once. The event pipe alone keeps the port awake while something is connected: its read
// is made again after every event, so it always knows.
enum class IdleStep { Nothing, Ask, Set };
inline IdleStep idleBeforeRead(IdlePipes &p, const IdleLinks &links, const void *pipe, uint32_t *policy, void **interface) {
    for (auto &s : p.slots) {
        if (s.pipe != pipe || !pipe) continue;
        if (s.leave) return IdleStep::Nothing;
        if (!s.asked) return IdleStep::Ask;
        const uint32_t want = s.events && !idleNow(links) ? 0 : kIdlePipeMS;
        if (want == s.policy) return IdleStep::Nothing;
        *interface = s.policy ? nullptr : s.interface;
        s.policy = *policy = want;
        return IdleStep::Set;
    }
    return IdleStep::Nothing;
}
// A pipe that macOS gave a policy keeps it.
inline void idleAsked(IdlePipes &p, const void *pipe, uint32_t policy) {
    for (auto &s : p.slots) if (s.pipe == pipe) { s.asked = true; s.leave = policy != 0; }
}
inline void idleRefused(IdlePipes &p, const void *pipe) {
    for (auto &s : p.slots) if (s.pipe == pipe) s.leave = true;
}
}
