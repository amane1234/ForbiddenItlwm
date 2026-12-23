// What the extracted driver code needs from the kernel, for the tests of tests/rust_port_diff.py. The functions note what
// they are asked to do in `trace`; the two versions of the code must leave the same trace.
#pragma once
#include <ItlCore.h>
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <string>
#include <sys/time.h>
#include <sys/types.h>
#include <vector>

#undef letoh16
#undef le16toh
#undef le32toh
#undef htole16
#undef htole32
#define letoh16(x) ((uint16_t)(x))
#define le16toh(x) ((uint16_t)(x))
#define le32toh(x) ((uint32_t)(x))
#define htole16(x) ((uint16_t)(x))
#define htole32(x) ((uint32_t)(x))
#define le16_to_cpup(p) (*(const uint16_t *)(p))
#define le32_to_cpup(p) (*(const uint32_t *)(p))
#undef __packed
#define __packed __attribute__((packed))
#ifndef nitems
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#endif
#undef roundup
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#undef howmany
#define howmany(x, y) (((x) + ((y) - 1)) / (y))
#undef NBBY
#define NBBY 8
#undef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define ETHER_ADDR_LEN 6
#define IEEE80211_ADDR_LEN 6
#define ETHER_IS_MULTICAST(a) (*(a) & 1)
#define DEVNAME(sc) "itlwm"
#define DPRINTF(x)
#define _KASSERT(x) assert(x)
#define splnet() 0
#define splx(s) ((void)(s))
typedef uint8_t u8;

struct Random {
    uint64_t state;
    explicit Random(uint64_t seed) : state(seed * 0x9e3779b97f4a7c15ull | 1) { for (int i = 0; i < 8; i++) next(); }
    uint32_t next() { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return uint32_t(state >> 16); }
    uint32_t below(uint32_t n) { return n ? next() % n : 0; }
    bool chance(uint32_t percent) { return below(100) < percent; }
};

typedef std::vector<uint64_t> Trace;
static Trace trace;
static void note(std::initializer_list<uint64_t> values) { trace.insert(trace.end(), values); }
static void noteBytes(const void *p, size_t n) {
    for (size_t i = 0; i < n; i++) trace.push_back(((const uint8_t *)p)[i]);
}
static void noteText(const char *s) { note({'t', strlen(s)}); noteBytes(s, strlen(s)); }
__attribute__((format(printf, 1, 2))) static void XYLog(const char *format, ...) {
    char text[512];
    if (!strncmp(format, "SEVERE", 6)) return noteText(format); // its line number differs
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    noteText(text);
}
static void panic(const char *, ...) { abort(); }

static timeval gNow;
static void getmicrouptime(timeval *t) { *t = gNow; }
#undef USEC_TO_TIMEVAL
#define USEC_TO_TIMEVAL(usec, tv) do { (tv)->tv_sec = (usec) / 1000000; (tv)->tv_usec = (usec) % 1000000; } while (0)

// A timer that is only noted. Two versions of a program must not differ in more than the address of the CTimeout.
struct CTimeout { int id; bool pending; };
static void timeout_add_usec(CTimeout **t, uint64_t usec) { note({'+', uint64_t((*t)->id), usec}); (*t)->pending = true; }
static void timeout_add_msec(CTimeout **t, uint64_t msec) { timeout_add_usec(t, msec * 1000); }
static void timeout_del(CTimeout **t) { note({'-', uint64_t((*t)->id)}); (*t)->pending = false; }
static bool timeout_pending(CTimeout **t) { return (*t)->pending; }

// Frames: `bytes` has the exact size, so ASan notices a read after the end
// of its contiguous part. The rest of a chain is in `rest`.
struct mbuf { uint8_t *bytes; size_t size; uint64_t id; mbuf *next; std::vector<uint8_t> rest; };
typedef mbuf *mbuf_t;
static int gFrames;
static mbuf_t newFrame(const uint8_t *bytes, size_t size, uint64_t id) {
    mbuf_t m = new mbuf{(uint8_t *)malloc(size ? size : 1), size, id, nullptr};
    if (size) memcpy(m->bytes, bytes, size);
    gFrames++;
    return m;
}
static void releaseFrame(mbuf_t m) { free(m->bytes); delete m; gFrames--; }
static bool gNoteFrees = true;
static void mbuf_freem(mbuf_t m) { if (!m) return; if (gNoteFrees) note({'x', m->id}); releaseFrame(m); }
static size_t mbuf_len(mbuf_t m) { return m->size; }
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->size + m->rest.size(); }
#define mtod(m, t) ((t)(m)->bytes)
static mbuf_t newChain(const uint8_t *bytes, size_t size, size_t contiguous, uint64_t id) {
    mbuf_t m = newFrame(bytes, contiguous, id);
    m->rest.assign(bytes + contiguous, bytes + size);
    return m;
}
static std::vector<uint8_t> allBytes(mbuf_t m) {
    std::vector<uint8_t> all(m->bytes, m->bytes + m->size);
    all.insert(all.end(), m->rest.begin(), m->rest.end());
    return all;
}
static void setBytes(mbuf_t m, const uint8_t *bytes, size_t size, size_t contiguous) {
    uint8_t *front = (uint8_t *)malloc(contiguous ? contiguous : 1);
    if (contiguous) memcpy(front, bytes, contiguous);
    std::vector<uint8_t> rest(bytes + contiguous, bytes + size);
    free(m->bytes);
    m->bytes = front; m->size = contiguous; m->rest.swap(rest);
}
static void mbuf_adj(mbuf_t m, int n) {
    std::vector<uint8_t> all = allBytes(m);
    const size_t strip = std::min(size_t(n < 0 ? -n : n), all.size());
    if (n >= 0) setBytes(m, all.data() + strip, all.size() - strip, m->size > strip ? m->size - strip : 0);
    else setBytes(m, all.data(), all.size() - strip, std::min(m->size, all.size() - strip));
}
// As in the kernel: a packet that is too short is freed
static int mbuf_pullup(mbuf_t *m, size_t n) {
    if (mbuf_pkthdr_len(*m) < n) { mbuf_freem(*m); *m = nullptr; return ENOBUFS; }
    std::vector<uint8_t> all = allBytes(*m);
    setBytes(*m, all.data(), all.size(), std::max(n, (*m)->size));
    return 0;
}
static int mbuf_split(mbuf_t m, size_t at, int, mbuf_t *tail) {
    std::vector<uint8_t> all = allBytes(m);
    const size_t front = m->size;
    *tail = newChain(all.data() + at, all.size() - at, front > at ? front - at : 0, m->id + 1);
    setBytes(m, all.data(), at, std::min(front, at));
    return 0;
}
static void noteFrame(uint64_t what, mbuf_t m) {
    std::vector<uint8_t> all = allBytes(m);
    note({what, m->id, all.size()});
    noteBytes(all.data(), all.size());
}

struct mbuf_list { mbuf *first, **last; unsigned length; };
#define MBUF_LIST_INITIALIZER() { nullptr, nullptr, 0 }
static bool ml_empty(const mbuf_list *l) { return l->first == nullptr; }
static void ml_enqueue(mbuf_list *l, mbuf_t m) {
    m->next = nullptr;
    mbuf **p = &l->first;
    while (*p) p = &(*p)->next;
    *p = m;
    l->length++;
}
static mbuf_t ml_dequeue(mbuf_list *l);
static void ml_purge(mbuf_list *l) { while (mbuf_t m = ml_dequeue(l)) mbuf_freem(m); }
static mbuf_t ml_dequeue(mbuf_list *l) {
    mbuf_t m = l->first;
    if (m) { l->first = m->next; l->length--; }
    return m;
}

static void compare(const Trace &original, const Trace &rust, const char *what, uint64_t seed) {
    if (original == rust) return;
    size_t i = 0;
    while (i < original.size() && i < rust.size() && original[i] == rust[i]) i++;
    fprintf(stderr, "%s: seed %llu differs at %zu of %zu (C) and %zu (Rust)\n", what, (unsigned long long)seed, i,
            original.size(), rust.size());
    for (const Trace *t : {&original, &rust}) {
        for (size_t k = i > 12 ? i - 12 : 0; k < t->size() && k < i + 12; k++) {
            uint64_t v = (*t)[k];
            fprintf(stderr, v > 32 && v < 127 ? "%s%llu'%c' " : "%s%llu ", k == i ? ">" : "", (unsigned long long)v, int(v));
        }
        fprintf(stderr, "\n");
        for (size_t k = 0; k + 1 < t->size(); k++) // the log lines
            if ((*t)[k] == 't' && (*t)[k + 1] < 200 && k + 2 + (*t)[k + 1] <= t->size() && k + 2 + (*t)[k + 1] > i)
                { fprintf(stderr, "  log: %s\n", std::string(t->begin() + k + 2, t->begin() + k + 2 + (*t)[k + 1]).c_str()); break; }
    }
    exit(1);
}
