// Moving to a better access point of the same network, with the access points' help (-itlwmroam):
// 802.11k neighbor reports name the channels to look at, 802.11v BSS transition requests ask the Mac to move.
// Host-tested; net80211 (ieee80211_node.c) does the scanning and joining.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(ITL_RUST)
#include <ItlCore.h> // the readers are in ForbiddenCoreRust (roam.rs); the C++ stays under #else
#endif

namespace ItlRoam {

constexpr uint8_t kCategoryRadio = 5, kNeighborRequest = 4, kNeighborReport = 5;
constexpr uint8_t kCategoryWnm = 10, kTransitionRequest = 7, kTransitionResponse = 8;
constexpr uint8_t kElementNeighbor = 52, kElementRmCapabilities = 70;
constexpr uint8_t kAccept = 0, kReject = 1, kNoCandidates = 7;   // BSS transition status codes
constexpr unsigned kMaxCandidates = 16;
constexpr unsigned kNoPreference = 256;   // a candidate without one; above every preference it can have

struct Candidate {
    uint8_t bssid[6];
    uint8_t channel;       // 0: a band this card hasn't, or none given
    uint16_t preference;   // 0 excluded, 1 to 255, or kNoPreference
};

struct Request {
    uint8_t token;
    bool listed;      // the request carries a list of candidates
    bool onlyListed;  // "abridged": access points that aren't in the list count as excluded
    bool leaving;     // the access point is about to disconnect the Mac
    unsigned count;
    Candidate candidates[kMaxCandidates];
};

#if defined(ITL_RUST)
static_assert(sizeof(Candidate) == sizeof(itl_roam_candidate) && offsetof(Candidate, channel) == offsetof(itl_roam_candidate, channel) &&
              offsetof(Candidate, preference) == offsetof(itl_roam_candidate, preference) && sizeof(Request) == sizeof(itl_roam_request) &&
              offsetof(Request, listed) == offsetof(itl_roam_request, listed) &&
              offsetof(Request, onlyListed) == offsetof(itl_roam_request, only_listed) &&
              offsetof(Request, leaving) == offsetof(itl_roam_request, leaving) && offsetof(Request, count) == offsetof(itl_roam_request, count) &&
              offsetof(Request, candidates) == offsetof(itl_roam_request, candidates) && sizeof(bool) == 1 &&
              sizeof(unsigned) == sizeof(uint32_t) && kMaxCandidates == 16 && kNoPreference == 256, "ItlRoam layouts (itl_core ABI)");
inline bool parseRequest(const uint8_t *body, size_t length, Request *out)
{
    return itl_roam_request_read({body, length}, reinterpret_cast<itl_roam_request *>(out));
}
// `out` has room for kMaxCandidates.
inline bool parseReport(const uint8_t *body, size_t length, uint8_t token, Candidate *out, unsigned *count)
{
    return itl_roam_report_read({body, length}, token, reinterpret_cast<itl_roam_candidate *>(out), count);
}
// Whether an access point answers neighbor report requests: bit 1 of the RM Enabled Capabilities in its beacon.
inline bool reportsNeighbors(const uint8_t *elements, size_t length) { return itl_roam_reports_neighbors({elements, length}); }
#else
// The neighbor report elements in `data`; the BSS transition request and the neighbor report have the same ones.
inline unsigned neighbors(const uint8_t *data, size_t length, Candidate *out, unsigned room)
{
    unsigned count = 0;
    while (length >= 2 && size_t(data[1]) + 2 <= length) {
        const uint8_t *body = data + 2;
        const unsigned size = data[1];
        if (data[0] == kElementNeighbor && size >= 13 && count < room) {
            Candidate c = {};
            memcpy(c.bssid, body, 6);
            // Operating classes 131 to 137 are the 6 GHz band, whose channel numbers mean something else.
            c.channel = body[10] >= 131 && body[10] <= 137 ? 0 : body[11];
            c.preference = kNoPreference;
            for (unsigned at = 13; at + 2 <= size && at + 2 + body[at + 1] <= size; at += 2 + body[at + 1])
                if (body[at] == 3 && body[at + 1] >= 1)
                    c.preference = body[at + 2];
            if (!(c.bssid[0] & 1))
                out[count++] = c;
        }
        data += size_t(size) + 2;
        length -= size_t(size) + 2;
    }
    return count;
}

// A frame body from its category on. False: not a request, or cut short.
inline bool parseRequest(const uint8_t *body, size_t length, Request *out)
{
    if (length < 7 || body[0] != kCategoryWnm || body[1] != kTransitionRequest)
        return false;
    Request r = {};
    const uint8_t mode = body[3];
    size_t at = 7;
    r.token = body[2];
    r.listed = mode & 1;
    r.onlyListed = r.listed && (mode & 2);
    r.leaving = (mode & (4 | 8 | 16)) != 0;   // disassociation imminent, BSS termination, ESS disassociation imminent
    if (mode & 8)
        at += 12;                             // BSS termination duration
    if (at > length)
        return false;
    if (mode & 16) {                          // session information URL
        if (at >= length || at + 1 + body[at] > length)
            return false;
        at += 1 + size_t(body[at]);
    }
    if (r.listed)
        r.count = neighbors(body + at, length - at, r.candidates, kMaxCandidates);
    *out = r;
    return true;
}

inline bool parseReport(const uint8_t *body, size_t length, uint8_t token, Candidate *out, unsigned *count)
{
    if (length < 3 || body[0] != kCategoryRadio || body[1] != kNeighborReport || body[2] != token)
        return false;
    *count = neighbors(body + 3, length - 3, out, kMaxCandidates);
    return true;
}

// Whether an access point answers neighbor report requests: bit 1 of the RM Enabled Capabilities in its beacon.
inline bool reportsNeighbors(const uint8_t *elements, size_t length)
{
    while (length >= 2 && size_t(elements[1]) + 2 <= length) {
        if (elements[0] == kElementRmCapabilities && elements[1] >= 5)
            return elements[2] & 2;
        length -= size_t(elements[1]) + 2;
        elements += size_t(elements[1]) + 2;
    }
    return false;
}
#endif

constexpr size_t kResponseSize = 11, kNeighborRequestSize = 3;
inline size_t response(uint8_t *out, uint8_t token, uint8_t status, const uint8_t *target)
{
    out[0] = kCategoryWnm;
    out[1] = kTransitionResponse;
    out[2] = token;
    out[3] = status;
    out[4] = 0;   // termination delay
    if (status != kAccept)
        return 5;
    memcpy(out + 5, target, 6);
    return kResponseSize;
}
inline size_t neighborRequest(uint8_t *out, uint8_t token)
{
    out[0] = kCategoryRadio;
    out[1] = kNeighborRequest;
    out[2] = token;
    return kNeighborRequestSize;
}

// What a request says about an access point: 0 is "don't".
inline unsigned preference(const Request *request, const uint8_t *bssid)
{
    if (!request || !request->listed)
        return kNoPreference;
    for (unsigned i = 0; i < request->count; i++)
        if (!memcmp(request->candidates[i].bssid, bssid, 6))
            return request->candidates[i].preference;
    return request->onlyListed ? 0 : 1;
}

// How much stronger (dB) another access point has to be. On its own the Mac moves only for a clear gain, or it would go
// back and forth between two equal ones. Asked to move it accepts a little less, about to be disconnected anything.
constexpr int kGain = 8, kAskedLoss = 8;
inline bool worthIt(const Request *request, int current, int candidate)
{
    if (request && request->leaving)
        return true;
    return candidate >= (request ? current - kAskedLoss : current + kGain);
}

// The first of two candidates: the network's preference, then the signal.
inline bool before(unsigned preferenceA, int signalA, unsigned preferenceB, int signalB)
{
    return preferenceA != preferenceB ? preferenceA > preferenceB : signalA > signalB;
}

struct State {
    bool enabled;
    bool asked;         // `request` is being answered
    bool holdLink;      // a move is under way that macOS isn't told about (WCL)
    bool narrow;        // this scan covers only `channels`
    bool full;          // the next one covers all: the last narrow one found nothing
    uint8_t token;      // of the last neighbor report request, 0 none
    uint8_t held;       // seconds of holdLink
    uint8_t target[6];  // where the answer says the Mac goes
    int64_t searched;   // when the last search on request began (seconds)
    uint8_t channels[32];
    Request request;
    uint32_t requests, reports, moves;

    bool knows(unsigned channel) const { return channel < 256 && (channels[channel / 8] >> channel % 8 & 1); }
    void add(unsigned channel) { if (channel && channel < 256) channels[channel / 8] |= uint8_t(1 << channel % 8); }
    void newAccessPoint()
    {
        asked = holdLink = narrow = full = false;
        held = 0;
        searched = 0;
        memset(channels, 0, sizeof(channels));
        memset(&request, 0, sizeof(request));
    }
};

}  // namespace ItlRoam
